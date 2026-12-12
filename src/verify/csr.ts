/**
 * PKCS#10 certificate signing request verification.
 *
 * @module
 */

import { verifySignedDataDetailed } from '#micro509/crypto/verify';
import { DECODE_REFUSAL_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
import type { SignatureVerifiers } from '#micro509/internal/crypto/sig-verify';
import { callerVerification } from '#micro509/internal/crypto/sig-verify';
import type { DecodeFailureCode, ErrorResult, Micro509Error } from '#micro509/result/result';
import { errorResult, micro509Error } from '#micro509/result/result';
import { detail } from '#micro509/verify/errors';
import type { VerifyFailureDetails } from '#micro509/verify/model';
import type { ParsedCertificateSigningRequest } from '#micro509/x509/csr/model';
import {
	parseCertificateSigningRequestDerOrThrow,
	parseCertificateSigningRequestPemOrThrow,
} from '#micro509/x509/csr/read';

/** PEM string or DER bytes for a certificate signing request. */
export type CsrSource = string | Uint8Array;

/** Failure from {@linkcode verifyCertificateSigningRequest}. */
export interface VerifyRequestFailure
	extends Micro509Error<
		'signature_invalid' | 'unsupported_signature_algorithm_parameters' | DecodeFailureCode,
		VerifyFailureDetails
	> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/** Result of {@linkcode verifyCertificateSigningRequest}. On success, contains the parsed CSR. */
export type VerifyRequestResult =
	| {
			readonly ok: true;
			readonly value: ParsedCertificateSigningRequest;
	  }
	| ErrorResult<
			'signature_invalid' | 'unsupported_signature_algorithm_parameters' | DecodeFailureCode,
			VerifyFailureDetails,
			VerifyRequestFailure
	  >;

/** Options for {@linkcode verifyCertificateSigningRequest}. */
export interface VerifyCertificateSigningRequestOptions {
	/**
	 * Caller verifiers for signature algorithms micro509 does not verify through
	 * WebCrypto, keyed by dotted-decimal signature algorithm OID. One runs only
	 * where the result would otherwise be
	 * `unsupported_signature_algorithm_parameters`. A key that micro509 verifies
	 * natively, a key that is no OID, or a value that is no function throws
	 * `RangeError`.
	 */
	readonly signatureVerifiers?: SignatureVerifiers;
}

/**
 * Verifies the self-signature of a PKCS#10 certificate signing request.
 *
 * Parses the CSR from PEM or DER, then checks that its signature is valid
 * against its own embedded public key.
 *
 * @example
 * ```ts
 * import { verifyCertificateSigningRequest } from 'micro509';
 *
 * const result = await verifyCertificateSigningRequest(csrPem);
 * if (result.ok) {
 *   console.log('subject:', result.value.subject.values.commonName);
 * }
 * ```
 */
export async function verifyCertificateSigningRequest(
	input: CsrSource,
	options: VerifyCertificateSigningRequestOptions = {},
): Promise<VerifyRequestResult> {
	const verification = callerVerification(options.signatureVerifiers);
	let parsed: ParsedCertificateSigningRequest;
	try {
		parsed =
			typeof input === 'string'
				? parseCertificateSigningRequestPemOrThrow(input)
				: parseCertificateSigningRequestDerOrThrow(new Uint8Array(input));
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		if (refusal !== undefined) {
			return verifyRequestFailureResult(
				refusal.code,
				refusal.message,
				detail({ actual: refusal.message }),
			);
		}
		return verifyRequestFailureResult(
			'malformed',
			'certificate request input is malformed',
			detail({
				actual: error instanceof Error ? error.message : 'certificate request input is malformed',
			}),
		);
	}
	const signatureResult = await verifySignedDataDetailed(
		parsed.signatureAlgorithmOid,
		parsed.signatureAlgorithmParametersDer,
		parsed.publicKeyAlgorithmOid,
		parsed.publicKeyParametersOid,
		parsed.subjectPublicKeyInfoDer,
		parsed.signatureValue,
		parsed.signatureValueUnusedBits,
		parsed.certificationRequestInfoDer,
		verification,
	);
	if (!signatureResult.ok) {
		const code =
			signatureResult.code === 'verification_error' ? 'signature_invalid' : signatureResult.code;
		return verifyRequestFailureResult(
			code,
			signatureResult.reason,
			detail({
				subjectCommonName: parsed.subject.values.commonName,
				actual: signatureResult.reason,
			}),
		);
	}
	if (!signatureResult.valid) {
		return verifyRequestFailureResult(
			'signature_invalid',
			'certificate request signature does not verify',
			detail({ subjectCommonName: parsed.subject.values.commonName }),
		);
	}
	return { ok: true, value: parsed };
}

/** Constructs a CSR verification failure result. */
function verifyRequestFailureResult(
	code: VerifyRequestFailure['code'],
	message: string,
	details?: VerifyFailureDetails,
): ErrorResult<
	'signature_invalid' | 'unsupported_signature_algorithm_parameters' | DecodeFailureCode,
	VerifyFailureDetails,
	VerifyRequestFailure
> {
	const error: VerifyRequestFailure = {
		ok: false,
		...micro509Error(code, message, details),
	};
	return errorResult(error);
}
