/**
 * Issuer checks shared by candidate search and path validation.
 *
 * @module
 */

import { verifySignedDataDetailed } from '#micro509/crypto/verify';
import { DECODE_LIMIT_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
import type {
	CallerVerification,
	SignatureVerifier,
	VerifySignedDataResult,
} from '#micro509/internal/crypto/sig-verify';
import { explicitParameters, NO_CALLER_VERIFICATION } from '#micro509/internal/crypto/sig-verify';
import type { TrustAnchor } from '#micro509/verify/anchors';
import type { WorkingParameters } from '#micro509/verify/path/working-key';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';

/** Outcome of verifying one certificate's signature against its issuer's key. */
export type VerifyCertificateSignatureResult =
	| { readonly ok: true; readonly valid: boolean }
	| {
			readonly ok: false;
			readonly code:
				| 'signature_invalid'
				| 'unsupported_signature_algorithm_parameters'
				| 'limit_exceeded';
			readonly reason: string;
	  };

/**
 * The signature checks {@linkcode buildChainInternal} performs, injected per
 * call. A caller can wrap them to observe how much cryptographic work path
 * building costs; replacing a global would leak across concurrent searches.
 */
export interface VerifyPathSignatureChecks {
	/**
	 * Verifies a certificate against a candidate issuer certificate.
	 * `workingParameters` replaces the issuer's own key parameters for a
	 * caller verifier.
	 */
	readonly certificate: (
		certificate: ParsedCertificate,
		issuer: ParsedCertificate,
		workingParameters?: WorkingParameters,
	) => Promise<VerifyCertificateSignatureResult>;
	/** Verifies a certificate against a bare trust anchor. */
	readonly trustAnchor: (
		certificate: ParsedCertificate,
		anchor: TrustAnchor,
	) => Promise<VerifyCertificateSignatureResult>;
	/**
	 * Whether a caller verifier checks `certificate` under an `issuer` key whose
	 * parameters are absent or NULL, so they come from the path above `issuer`.
	 */
	readonly inheritsParameters: (
		certificate: ParsedCertificate,
		issuer: ParsedCertificate,
	) => boolean;
}

/** Returns `true` if `at` falls within the certificate's notBefore/notAfter window (inclusive). */
export function isWithinValidity(certificate: ParsedCertificate, at: Date): boolean {
	return (
		certificate.notBefore.getTime() <= at.getTime() &&
		at.getTime() <= certificate.notAfter.getTime()
	);
}

/** Describes a date in ISO format, or `'<invalid date>'` if invalid. */
export function describeDateTime(value: Date): string {
	return Number.isNaN(value.getTime()) ? '<invalid date>' : value.toISOString();
}

export function authorityKeyIdentifierMismatch(
	current: ParsedCertificate,
	issuer: ParsedCertificate | TrustAnchor,
): boolean {
	return (
		current.authorityKeyIdentifier !== undefined &&
		issuer.subjectKeyIdentifier !== undefined &&
		current.authorityKeyIdentifier !== issuer.subjectKeyIdentifier
	);
}

/** Verifies that `certificate` was signed by `issuer`'s public key. */
export function verifyCertificateSignature(
	certificate: ParsedCertificate,
	issuer: ParsedCertificate,
	verification: CallerVerification = NO_CALLER_VERIFICATION,
): Promise<VerifyCertificateSignatureResult> {
	return verifyWithIssuerKey(certificate, issuer, verification);
}

/** Verifies that `certificate` was signed by a bare trust anchor's key. */
export function verifyTrustAnchorSignature(
	certificate: ParsedCertificate,
	anchor: TrustAnchor,
	verification: CallerVerification = NO_CALLER_VERIFICATION,
): Promise<VerifyCertificateSignatureResult> {
	return verifyWithIssuerKey(certificate, anchor, verification);
}

function verifyWithIssuerKey(
	certificate: ParsedCertificate,
	issuer: ParsedCertificate | TrustAnchor,
	verification: CallerVerification,
): Promise<VerifyCertificateSignatureResult> {
	return signatureCheck(() =>
		verifySignedDataDetailed(
			certificate.signatureAlgorithmOid,
			certificate.signatureAlgorithmParametersDer,
			issuer.publicKeyAlgorithmOid,
			issuer.publicKeyParametersOid,
			issuer.subjectPublicKeyInfoDer,
			certificate.signatureValue,
			certificate.signatureValueUnusedBits,
			certificate.tbsCertificateDer,
			verification,
		),
	);
}

/** Runs `verify` as a path check, reporting a runtime failure as `signature_invalid` and a decoding limit as `limit_exceeded`. */
async function signatureCheck(
	verify: () => Promise<VerifySignedDataResult>,
): Promise<VerifyCertificateSignatureResult> {
	let result: VerifySignedDataResult;
	try {
		result = await verify();
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_LIMIT_CODES);
		if (refusal === undefined) {
			throw error;
		}
		return { ok: false, code: refusal.code, reason: refusal.message };
	}
	return !result.ok && result.code === 'verification_error'
		? { ok: false, code: 'signature_invalid', reason: result.reason }
		: result;
}

/** The real signature checks, falling back to caller verifiers for algorithms WebCrypto cannot run. */
export function signatureChecksWith(
	verifiers: ReadonlyMap<string, SignatureVerifier>,
): VerifyPathSignatureChecks {
	return {
		certificate: (certificate, issuer, workingParameters) =>
			verifyCertificateSignature(certificate, issuer, {
				verifiers,
				...(workingParameters !== undefined && { workingParameters }),
			}),
		trustAnchor: (certificate, anchor) =>
			verifyTrustAnchorSignature(certificate, anchor, { verifiers }),
		inheritsParameters: (certificate, issuer) =>
			verifiers.has(certificate.signatureAlgorithmOid) &&
			explicitParameters(issuer.publicKeyAlgorithmParametersDer) === undefined,
	};
}
