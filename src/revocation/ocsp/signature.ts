/**
 * Verify signatures over the original OCSP ResponseData using the resolved key.
 *
 * @module
 */

import { verifySignedDataDetailed } from '#micro509/crypto/verify';
import { DECODE_REFUSAL_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
import type { CallerVerification } from '#micro509/internal/crypto/sig-verify';
import { callerVerification } from '#micro509/internal/crypto/sig-verify';
import type { DecodeFailureCode, ErrorResult } from '#micro509/result/result';
import { failureResult } from '#micro509/result/result';
import type {
	OcspCertificateSource,
	OcspIssuerKey,
	ParsedOcspResponse,
	VerifyOcspResponseSignatureFailure,
	VerifyOcspResponseSignatureOptions,
	VerifyOcspResponseSignatureResult,
} from '#micro509/revocation/ocsp/model';
import { normalizeOcspResponse } from '#micro509/revocation/ocsp/response';
import { normalizeCertificate } from '#micro509/revocation/source';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';

/**
 * Verifies the OCSP response signature against the given signer certificate.
 *
 * Does **not** check responder binding, freshness, or nonce — use
 * {@linkcode validateOcspResponse} for full validation.
 */
export async function verifyOcspResponseSignature(
	response: string | Uint8Array | ParsedOcspResponse,
	signerCertificate: OcspCertificateSource,
	options: VerifyOcspResponseSignatureOptions = {},
): Promise<VerifyOcspResponseSignatureResult> {
	return await verifyOcspResponseSignatureWith(
		response,
		signerCertificate,
		callerVerification(options.signatureVerifiers),
	);
}

async function verifyOcspResponseSignatureWith(
	response: string | Uint8Array | ParsedOcspResponse,
	signerCertificate: OcspCertificateSource,
	verification: CallerVerification,
): Promise<VerifyOcspResponseSignatureResult> {
	let parsed: ParsedOcspResponse;
	try {
		parsed = normalizeOcspResponse(response);
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? verifyOcspResponseFailureResult('malformed', 'OCSP response signed content is malformed')
			: verifyOcspResponseFailureResult(refusal.code, refusal.message);
	}
	if (
		parsed.responseDataDer === undefined ||
		parsed.signatureAlgorithmOid === undefined ||
		parsed.signatureValue === undefined
	) {
		return verifyOcspResponseFailureResult('signature_invalid', 'OCSP response is not signed');
	}
	let signer: ParsedCertificate;
	try {
		signer = normalizeCertificate(signerCertificate);
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? verifyOcspResponseFailureResult('malformed', 'OCSP signer certificate input is malformed')
			: verifyOcspResponseFailureResult(refusal.code, refusal.message);
	}
	return await verifyOcspResponseSignatureByKey(parsed, signer, verification);
}

/** Verifies the signature of a parsed OCSP response with `signer`'s public key. */
export async function verifyOcspResponseSignatureByKey(
	parsed: ParsedOcspResponse,
	signer: OcspIssuerKey,
	verification: CallerVerification,
): Promise<VerifyOcspResponseSignatureResult> {
	if (
		parsed.responseDataDer === undefined ||
		parsed.signatureAlgorithmOid === undefined ||
		parsed.signatureValue === undefined
	) {
		return verifyOcspResponseFailureResult('signature_invalid', 'OCSP response is not signed');
	}
	let verifiedResult: Awaited<ReturnType<typeof verifySignedDataDetailed>>;
	try {
		verifiedResult = await verifySignedDataDetailed(
			parsed.signatureAlgorithmOid,
			parsed.signatureAlgorithmParametersDer,
			signer.publicKeyAlgorithmOid,
			signer.publicKeyParametersOid,
			signer.subjectPublicKeyInfoDer,
			parsed.signatureValue,
			parsed.signatureValueUnusedBits ?? 0,
			parsed.responseDataDer,
			verification,
		);
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? verifyOcspResponseFailureResult(
					'signature_invalid',
					'OCSP response signature verification failed',
				)
			: verifyOcspResponseFailureResult(refusal.code, refusal.message);
	}
	if (!verifiedResult.ok) {
		if (verifiedResult.code === 'verification_error') {
			return verifyOcspResponseFailureResult(
				'signature_invalid',
				'OCSP response signature verification failed',
			);
		}
		return verifyOcspResponseFailureResult(
			'signature_invalid',
			'OCSP response signature uses unsupported algorithm parameters',
		);
	}
	return verifiedResult.valid
		? { ok: true, value: parsed }
		: verifyOcspResponseFailureResult(
				'signature_invalid',
				'OCSP response signature does not verify',
			);
}

/** Builds a `VerifyOcspResponseSignatureFailureResult`. */
function verifyOcspResponseFailureResult(
	code: 'signature_invalid' | DecodeFailureCode,
	message: string,
): ErrorResult<
	'signature_invalid' | DecodeFailureCode,
	Record<never, never>,
	VerifyOcspResponseSignatureFailure
> {
	return failureResult(code, message);
}
