/**
 * Verify CRL signatures, bind them to their issuers and evaluate freshness.
 *
 * @module
 */

import { verifySignedDataDetailed } from '#micro509/crypto/verify';
import { DECODE_REFUSAL_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
import type { CallerVerification } from '#micro509/internal/crypto/sig-verify';
import { callerVerification, NO_CALLER_VERIFICATION } from '#micro509/internal/crypto/sig-verify';
import type { DecodeFailureCode, ErrorResult } from '#micro509/result/result';
import { failureResult } from '#micro509/result/result';
import type {
	CrlAuthority,
	CrlSource,
	ParsedCertificateRevocationList,
	ValidateCertificateRevocationListFailure,
	ValidateCertificateRevocationListInput,
	ValidateCertificateRevocationListResult,
	VerifyCertificateRevocationListSignatureFailure,
	VerifyCertificateRevocationListSignatureOptions,
	VerifyCertificateRevocationListSignatureResult,
} from '#micro509/revocation/crl/model';
import {
	normalizeCrl,
	parseCertificateRevocationListDerOrThrow,
	parseCertificateRevocationListPemOrThrow,
} from '#micro509/revocation/crl/read';
import { assertClockSkew, assertCrlMaxAge } from '#micro509/revocation/options';
import { normalizeCertificate } from '#micro509/revocation/source';
import type { TrustAnchor } from '#micro509/verify/anchors';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import { compareDistinguishedNames } from '#micro509/x509/names/compare';
import { parseCertificateFromSource } from '#micro509/x509/source';

/**
 * Verifies the CRL signature against the issuer certificate's public key.
 *
 * Does **not** check issuer name match, key-usage, or freshness — use
 * {@linkcode validateCertificateRevocationList} for full validation.
 */
export async function verifyCertificateRevocationListSignature(
	crl: string | Uint8Array,
	issuerCertificate: string | Uint8Array,
	options: VerifyCertificateRevocationListSignatureOptions = {},
): Promise<VerifyCertificateRevocationListSignatureResult> {
	const verification = callerVerification(options.signatureVerifiers);
	let parsedCrl: ParsedCertificateRevocationList;
	let issuer: ParsedCertificate;
	try {
		parsedCrl =
			typeof crl === 'string'
				? parseCertificateRevocationListPemOrThrow(crl)
				: parseCertificateRevocationListDerOrThrow(new Uint8Array(crl));
		issuer =
			typeof issuerCertificate === 'string'
				? parseCertificateFromSource(issuerCertificate)
				: parseCertificateFromSource(new Uint8Array(issuerCertificate));
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? verifyCertificateRevocationListFailureResult(
					'malformed',
					'certificate revocation list or issuer certificate input is malformed',
				)
			: verifyCertificateRevocationListFailureResult(refusal.code, refusal.message);
	}
	return await verifyCrlSignature(parsedCrl, issuer, verification);
}

/**
 * Full CRL validation: issuer name match, authority key identifier match,
 * a v3 issuer certificate's key usage must be present and assert cRLSign
 * (RFC 10007 §4), signature verification, `thisUpdate`/`nextUpdate`
 * freshness check (with optional clock-skew tolerance), and the optional
 * `maxAgeMs` bound on `thisUpdate`. A CRL that omits `nextUpdate` fails with
 * `stale_crl` unless `maxAgeMs` is set.
 */
export async function validateCertificateRevocationList(
	input: ValidateCertificateRevocationListInput,
): Promise<ValidateCertificateRevocationListResult> {
	return await validateCrlWith(input, callerVerification(input.signatureVerifiers));
}

/** {@linkcode validateCertificateRevocationList} with resolved caller verification. */
async function validateCrlWith(
	input: ValidateCertificateRevocationListInput,
	verification: CallerVerification,
): Promise<ValidateCertificateRevocationListResult> {
	return await validateCrlBy(
		input,
		{ kind: 'certificate', certificate: input.issuerCertificate },
		verification,
	);
}

/** {@linkcode validateCertificateRevocationList} for a CRL that `authority` signs. */
async function validateCrlBy(
	input: Omit<ValidateCertificateRevocationListInput, 'issuerCertificate'>,
	authority: CrlAuthority,
	verification: CallerVerification,
): Promise<ValidateCertificateRevocationListResult> {
	assertCrlMaxAge(input.maxAgeMs);
	assertClockSkew(input.clockSkewMs);
	const authenticated = await authenticateCrl(input.crl, authority, verification);
	if (!authenticated.ok) {
		return authenticated;
	}
	const freshnessFailure = crlFreshnessFailure(
		authenticated.value,
		input.at ?? new Date(),
		input.clockSkewMs ?? 0,
		input.maxAgeMs,
	);
	return freshnessFailure === undefined
		? authenticated
		: validateCertificateRevocationListFailureResult('stale_crl', freshnessFailure);
}

/** The signing key of a resolved {@linkcode CrlAuthority}. */
type CrlSigningKey = Pick<
	TrustAnchor,
	| 'subject'
	| 'subjectKeyIdentifier'
	| 'subjectPublicKeyInfoDer'
	| 'publicKeyAlgorithmOid'
	| 'publicKeyParametersOid'
>;

/** Verify only the signed bytes after the caller resolves the signing key. */
async function verifyCrlSignature(
	parsedCrl: ParsedCertificateRevocationList,
	issuer: CrlSigningKey,
	verification: CallerVerification,
): Promise<VerifyCertificateRevocationListSignatureResult> {
	let verifiedResult: Awaited<ReturnType<typeof verifySignedDataDetailed>>;
	try {
		verifiedResult = await verifySignedDataDetailed(
			parsedCrl.signatureAlgorithmOid,
			parsedCrl.signatureAlgorithmParametersDer,
			issuer.publicKeyAlgorithmOid,
			issuer.publicKeyParametersOid,
			issuer.subjectPublicKeyInfoDer,
			parsedCrl.signatureValue,
			parsedCrl.signatureValueUnusedBits,
			parsedCrl.tbsCertListDer,
			verification,
		);
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? verifyCertificateRevocationListFailureResult(
					'signature_invalid',
					'certificate revocation list signature verification failed',
				)
			: verifyCertificateRevocationListFailureResult(refusal.code, refusal.message);
	}
	if (!verifiedResult.ok) {
		if (verifiedResult.code === 'verification_error') {
			return verifyCertificateRevocationListFailureResult(
				'signature_invalid',
				'certificate revocation list signature verification failed',
			);
		}
		return verifyCertificateRevocationListFailureResult(
			'signature_invalid',
			'certificate revocation list signature uses unsupported algorithm parameters',
		);
	}
	return verifiedResult.valid
		? { ok: true, value: parsedCrl }
		: verifyCertificateRevocationListFailureResult(
				'signature_invalid',
				'certificate revocation list signature does not verify',
			);
}

/**
 * Verifies the issuer binding, cRLSign permission and signature of `crl`
 * against `authority`, without freshness checks. A trust anchor carries no
 * certificate, so the RFC 10007 §4 key usage check applies to certificates only.
 *
 * @internal
 */
export async function authenticateCrl(
	crl: CrlSource,
	authority: CrlAuthority,
	verification: CallerVerification = NO_CALLER_VERIFICATION,
): Promise<ValidateCertificateRevocationListResult> {
	let parsedCrl: ParsedCertificateRevocationList;
	try {
		parsedCrl = normalizeCrl(crl);
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? validateCertificateRevocationListFailureResult(
					'malformed',
					'certificate revocation list signed content is malformed',
				)
			: validateCertificateRevocationListFailureResult(refusal.code, refusal.message);
	}
	const resolved = resolveCrlSigningKey(authority);
	if (!resolved.ok) return resolved;
	const { issuer, issuerCertificate } = resolved;
	if (!compareDistinguishedNames(parsedCrl.issuer, issuer.subject)) {
		return validateCertificateRevocationListFailureResult(
			'issuer_mismatch',
			'CRL issuer name does not match certificate subject',
		);
	}
	if (
		parsedCrl.authorityKeyIdentifier !== undefined &&
		issuer.subjectKeyIdentifier !== undefined &&
		parsedCrl.authorityKeyIdentifier !== issuer.subjectKeyIdentifier
	) {
		return validateCertificateRevocationListFailureResult(
			'issuer_mismatch',
			'CRL authority key identifier does not match issuer subject key identifier',
		);
	}
	const keyUsageFailure =
		issuerCertificate === undefined ? undefined : crlSignFailure(issuerCertificate);
	if (keyUsageFailure !== undefined) return keyUsageFailure;
	return await verifyCrlSignature(parsedCrl, issuer, verification);
}

/** The signing key `authority` names, with its certificate when it has one. */
function resolveCrlSigningKey(authority: CrlAuthority):
	| {
			readonly ok: true;
			readonly issuer: CrlSigningKey;
			readonly issuerCertificate: ParsedCertificate | undefined;
	  }
	| Extract<ValidateCertificateRevocationListResult, { readonly ok: false }> {
	if (authority.kind === 'trust_anchor') {
		return { ok: true, issuer: authority.trustAnchor, issuerCertificate: undefined };
	}
	try {
		const issuerCertificate = normalizeCertificate(authority.certificate);
		return { ok: true, issuer: issuerCertificate, issuerCertificate };
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? validateCertificateRevocationListFailureResult(
					'malformed',
					'issuer certificate input is malformed',
				)
			: validateCertificateRevocationListFailureResult(refusal.code, refusal.message);
	}
}

/** RFC 10007 §4: a v3 CRL issuer certificate must carry key usage asserting cRLSign. */
function crlSignFailure(
	issuer: ParsedCertificate,
): Extract<ValidateCertificateRevocationListResult, { readonly ok: false }> | undefined {
	if (issuer.keyUsage === undefined && issuer.version === 3) {
		return validateCertificateRevocationListFailureResult(
			'crl_sign_not_permitted',
			'v3 issuer certificate has no key usage extension',
		);
	}
	if (issuer.keyUsage !== undefined && !issuer.keyUsage.flags.includes('cRLSign')) {
		return validateCertificateRevocationListFailureResult(
			'crl_sign_not_permitted',
			'issuer certificate key usage does not permit CRL signing',
		);
	}
	return undefined;
}

export function crlFreshnessFailure(
	crl: ParsedCertificateRevocationList,
	at: Date,
	skew: number,
	maxAgeMs: number | undefined,
): string | undefined {
	if (
		crl.thisUpdate.getTime() - skew > at.getTime() ||
		(crl.nextUpdate !== undefined && crl.nextUpdate.getTime() + skew < at.getTime())
	) {
		return 'CRL is not valid at requested time';
	}
	if (crl.nextUpdate === undefined && maxAgeMs === undefined) {
		return 'CRL has no nextUpdate and no maximum age is set';
	}
	if (maxAgeMs !== undefined && at.getTime() - crl.thisUpdate.getTime() > maxAgeMs + skew) {
		return 'CRL thisUpdate is older than the maximum age';
	}
	return undefined;
}

export function deltaCrlFreshnessFailure(
	deltaCrl: ParsedCertificateRevocationList,
	at: Date,
	skew: number,
	maxAgeMs: number | undefined,
): string | undefined {
	return deltaCrl.nextUpdate === undefined
		? 'delta CRL has no nextUpdate'
		: crlFreshnessFailure(deltaCrl, at, skew, maxAgeMs);
}

/** Whether `crl` was issued by `at`, so its entries record revocations known then. */
export function isIssuedCrl(crl: ParsedCertificateRevocationList, at: Date, skew: number): boolean {
	return crl.thisUpdate.getTime() - skew <= at.getTime();
}

/** Builds a `VerifyCertificateRevocationListSignatureFailureResult`. */
function verifyCertificateRevocationListFailureResult(
	code: 'signature_invalid' | DecodeFailureCode,
	message: string,
): ErrorResult<
	'signature_invalid' | DecodeFailureCode,
	Record<never, never>,
	VerifyCertificateRevocationListSignatureFailure
> {
	return failureResult(code, message);
}

/** Builds a `ValidateCertificateRevocationListFailureResult`. */
function validateCertificateRevocationListFailureResult(
	code:
		| 'signature_invalid'
		| 'issuer_mismatch'
		| 'stale_crl'
		| 'crl_sign_not_permitted'
		| DecodeFailureCode,
	message: string,
): ErrorResult<
	| 'signature_invalid'
	| 'issuer_mismatch'
	| 'stale_crl'
	| 'crl_sign_not_permitted'
	| DecodeFailureCode,
	Record<never, never>,
	ValidateCertificateRevocationListFailure
> {
	return failureResult(code, message);
}
