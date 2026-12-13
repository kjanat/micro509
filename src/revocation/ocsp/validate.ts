/**
 * Coordinate OCSP signature, responder, freshness and request coverage checks.
 *
 * @module
 */

import { DECODE_REFUSAL_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
import { resolveSignatureVerifiers } from '#micro509/internal/crypto/sig-verify';
import { DELTA_CRL_ATTEMPTS_PER_CALL } from '#micro509/revocation/crl/delta';
import { certIdIssuerKey, serializeCertId } from '#micro509/revocation/ocsp/cert-id';
import { validateOcspResponseFailureResult } from '#micro509/revocation/ocsp/errors';
import { validateOcspResponseFreshness } from '#micro509/revocation/ocsp/freshness';
import type {
	OcspCallerVerification,
	OcspIssuer,
	OcspRequestSource,
	OcspValidationOptions,
	ParsedOcspRequest,
	ParsedOcspResponse,
	ParsedOcspSingleResponse,
	ValidateOcspResponseFailureBranch,
	ValidateOcspResponseInput,
	ValidateOcspResponseResult,
} from '#micro509/revocation/ocsp/model';
import { normalizeOcspRequest } from '#micro509/revocation/ocsp/request';
import {
	classifyOcspResponder,
	normalizeOcspValidationInput,
	ocspKeyOf,
	responderWorkingParameters,
	validateOcspResponderAuthorization,
} from '#micro509/revocation/ocsp/responder';
import { normalizeOcspResponse } from '#micro509/revocation/ocsp/response';
import { verifyOcspResponseSignatureByKey } from '#micro509/revocation/ocsp/signature';
import { assertClockSkew, assertCrlMaxAge } from '#micro509/revocation/options';
import { anchorWorkingKey, certificateWorkingKey } from '#micro509/verify/path/working-key';

/**
 * Full OCSP response validation: response status check, signature verification,
 * responder ID binding (byName or byKeyHash), delegated-responder chain and
 * ocspSigning EKU checks, `producedAt`/`thisUpdate`/`nextUpdate` freshness,
 * nonce match, and request-coverage completeness.
 *
 * @example
 * ```ts
 * import { validateOcspResponse } from 'micro509';
 *
 * const result = await validateOcspResponse({
 *   response: ocspResponseDer,
 *   issuerCertificate: caPem,
 *   request: ocspRequestDer,
 * });
 * if (result.ok) {
 *   const entry = result.value.responses?.[0];
 *   console.log(entry?.certStatus); // 'good' | 'revoked' | 'unknown'
 * }
 * ```
 */
export async function validateOcspResponse(
	input: ValidateOcspResponseInput,
): Promise<ValidateOcspResponseResult> {
	return await validateOcspResponseWith(input, {
		verifiers: resolveSignatureVerifiers(input.signatureVerifiers),
	});
}

/**
 * {@linkcode validateOcspResponse} with resolved caller verifiers and the
 * issuer's working key.
 *
 * @internal
 */
export async function validateOcspResponseWith(
	input: ValidateOcspResponseInput,
	context: OcspCallerVerification,
): Promise<ValidateOcspResponseResult> {
	return await validateOcspResponseBy(
		input,
		{ kind: 'certificate', certificate: input.issuerCertificate },
		context,
	);
}

/**
 * {@linkcode validateOcspResponse} for a certificate that `issuer` issued,
 * which may be a bare trust anchor.
 *
 * @internal
 */
export async function validateOcspResponseBy(
	callerInput: OcspValidationOptions,
	issuerInput: OcspIssuer,
	context: OcspCallerVerification,
): Promise<ValidateOcspResponseResult> {
	const input = { ...callerInput, at: callerInput.at ?? new Date() };
	assertCrlMaxAge(input.responderRevocationCrlMaxAgeMs);
	assertClockSkew(input.clockSkewMs);
	let parsedResponse: ParsedOcspResponse;
	try {
		parsedResponse = normalizeOcspResponse(input.response);
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? validateOcspResponseFailureResult('malformed', 'OCSP response signed content is malformed')
			: validateOcspResponseFailureResult(refusal.code, refusal.message);
	}
	if (parsedResponse.responseStatus !== 'successful') {
		return validateOcspResponseFailureResult(
			'response_status_invalid',
			`OCSP response status is ${parsedResponse.responseStatus}`,
		);
	}
	const normalized = await normalizeOcspValidationInput(input, issuerInput, parsedResponse);
	if (!normalized.ok) {
		return normalized;
	}
	const { issuer, trustedResponders, signer } = normalized;
	const issuerWorkingKey =
		context.issuerWorkingKey ??
		(issuer.kind === 'certificate'
			? certificateWorkingKey(issuer.certificate)
			: anchorWorkingKey(issuer.trustAnchor));
	const resolvedContext = {
		...context,
		issuerWorkingKey,
		deltaBudget: context.deltaBudget ?? { remaining: DELTA_CRL_ATTEMPTS_PER_CALL },
	};
	const responder = await classifyOcspResponder(
		input,
		parsedResponse,
		issuer,
		signer,
		trustedResponders,
		resolvedContext,
	);
	const signature = await verifyOcspResponseSignatureByKey(parsedResponse, ocspKeyOf(signer), {
		verifiers: context.verifiers,
		workingParameters: { parametersDer: responderWorkingParameters(responder, issuerWorkingKey) },
	});
	if (!signature.ok) {
		return validateOcspResponseFailureResult(signature.code, signature.message);
	}
	const responderAuthorization = await validateOcspResponderAuthorization(
		input,
		parsedResponse,
		responder,
		resolvedContext,
	);
	if (responderAuthorization !== undefined) return responderAuthorization;
	const at = input.at ?? new Date();
	const skew = input.clockSkewMs ?? 0;
	const freshness = await validateOcspResponseFreshness(parsedResponse, certIdIssuerKey(issuer), {
		at,
		skew,
		profile: input.profile ?? 'rfc6960',
	});
	if (freshness !== undefined) return freshness;
	if (hasDuplicateOcspResponseCertificateSerial(parsedResponse.responses ?? [])) {
		return validateOcspResponseFailureResult(
			'signature_invalid',
			'OCSP response contains multiple status entries for the same certificate',
		);
	}
	if (input.request !== undefined) {
		const requestMatch = validateOcspRequestCoverage(input.request, parsedResponse);
		if (requestMatch !== undefined) return requestMatch;
	}
	return { ok: true, value: parsedResponse };
}

function validateOcspRequestCoverage(
	requestSource: OcspRequestSource,
	parsedResponse: ParsedOcspResponse,
): ValidateOcspResponseFailureBranch | undefined {
	let request: ParsedOcspRequest;
	try {
		request = normalizeOcspRequest(requestSource);
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? validateOcspResponseFailureResult('malformed', 'OCSP request input is malformed')
			: validateOcspResponseFailureResult(refusal.code, refusal.message);
	}
	if (request.nonce !== undefined && request.nonce !== parsedResponse.nonce) {
		return validateOcspResponseFailureResult(
			'nonce_mismatch',
			'OCSP response nonce does not match request nonce',
		);
	}
	const requestIds = new Set(request.requests.map((entry) => serializeCertId(entry)));
	const responseIds = new Set(
		(parsedResponse.responses ?? []).map((response) => serializeCertId(response.certId)),
	);
	return validateOcspRequestIdCoverage(requestIds, responseIds, parsedResponse.responses ?? []);
}

function validateOcspRequestIdCoverage(
	requestIds: ReadonlySet<string>,
	responseIds: ReadonlySet<string>,
	responses: readonly ParsedOcspSingleResponse[],
): ValidateOcspResponseFailureBranch | undefined {
	for (const response of responses) {
		if (!requestIds.has(serializeCertId(response.certId))) {
			return validateOcspResponseFailureResult(
				'request_mismatch',
				'OCSP response includes a certId not present in request',
			);
		}
	}
	for (const requestId of requestIds) {
		if (!responseIds.has(requestId)) {
			return validateOcspResponseFailureResult(
				'request_mismatch',
				'OCSP response does not cover every requested certId',
			);
		}
	}
	return undefined;
}

function hasDuplicateOcspResponseCertificateSerial(
	responses: readonly ParsedOcspSingleResponse[],
): boolean {
	const seen = new Set<string>();
	for (const response of responses) {
		const serial = response.certId.serialNumberHex.toLowerCase();
		if (seen.has(serial)) {
			return true;
		}
		seen.add(serial);
	}
	return false;
}
