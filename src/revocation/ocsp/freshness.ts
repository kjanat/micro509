/**
 * Check the issuing key and timestamps of each OCSP status entry in response order.
 *
 * @module
 */

import { buildParsedOcspCertId } from '#micro509/revocation/ocsp/cert-id';
import { validateOcspResponseFailureResult } from '#micro509/revocation/ocsp/errors';
import type {
	OcspIssuerKey,
	ParsedOcspCertId,
	ParsedOcspResponse,
	ParsedOcspSingleResponse,
	ValidateOcspResponseFailureBranch,
	ValidateOcspResponseInput,
} from '#micro509/revocation/ocsp/model';

interface OcspFreshnessContext {
	readonly at: Date;
	readonly skew: number;
	readonly profile: NonNullable<ValidateOcspResponseInput['profile']>;
}

/** Checks response-level and per-certificate OCSP timestamps against the validation time. */
export async function validateOcspResponseFreshness(
	parsedResponse: ParsedOcspResponse,
	issuer: OcspIssuerKey,
	context: OcspFreshnessContext,
): Promise<ValidateOcspResponseFailureBranch | undefined> {
	if (
		parsedResponse.producedAt !== undefined &&
		parsedResponse.producedAt.getTime() - context.skew > context.at.getTime()
	) {
		return validateOcspResponseFailureResult(
			'stale_response',
			'OCSP response producedAt is later than requested time',
		);
	}
	for (const response of parsedResponse.responses ?? []) {
		const responseFreshness = await validateOcspSingleResponseFreshness(
			response,
			parsedResponse.producedAt,
			issuer,
			context,
		);
		if (responseFreshness !== undefined) return responseFreshness;
	}
	return undefined;
}

async function validateOcspSingleResponseFreshness(
	response: ParsedOcspSingleResponse,
	producedAt: Date | undefined,
	issuer: OcspIssuerKey,
	context: OcspFreshnessContext,
): Promise<ValidateOcspResponseFailureBranch | undefined> {
	let expected: ParsedOcspCertId;
	try {
		expected = await buildParsedOcspCertId(
			response.certId.hashAlgorithmOid,
			issuer,
			response.certId.serialNumberHex,
		);
	} catch {
		return validateOcspResponseFailureResult(
			'signature_invalid',
			'OCSP response CertID hash algorithm is unsupported',
		);
	}
	if (
		response.certId.issuerNameHashHex !== expected.issuerNameHashHex ||
		response.certId.issuerKeyHashHex !== expected.issuerKeyHashHex
	) {
		return validateOcspResponseFailureResult(
			'issuer_mismatch',
			'OCSP response certId does not match issuer certificate',
		);
	}
	return validateOcspSingleResponseTimes(response, producedAt, context);
}

function validateOcspSingleResponseTimes(
	response: ParsedOcspSingleResponse,
	producedAt: Date | undefined,
	{ at, skew, profile }: OcspFreshnessContext,
): ValidateOcspResponseFailureBranch | undefined {
	if (profile === 'rfc9919' && response.nextUpdate === undefined) {
		return validateOcspResponseFailureResult(
			'next_update_missing',
			'OCSP response omits nextUpdate, which the RFC 9919 profile requires',
		);
	}
	if (
		response.thisUpdate.getTime() - skew > at.getTime() ||
		(response.nextUpdate !== undefined && response.nextUpdate.getTime() + skew < at.getTime())
	) {
		return validateOcspResponseFailureResult(
			'stale_response',
			'OCSP response is not valid at requested time',
		);
	}
	if (
		producedAt !== undefined &&
		response.nextUpdate !== undefined &&
		producedAt.getTime() - skew > response.nextUpdate.getTime()
	) {
		return validateOcspResponseFailureResult(
			'stale_response',
			'OCSP response producedAt is later than nextUpdate',
		);
	}
	return undefined;
}
