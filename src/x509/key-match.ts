/**
 * Import subject keys and compare certificates against private keys.
 *
 * @module
 */

import { requireElement } from '#micro509/internal/asn1/asn1';
import { DECODE_REFUSAL_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
import { spkiAlgorithm } from '#micro509/internal/asn1/spki';
import { optionalBytesEqual } from '#micro509/internal/shared/bytes';
import type { PublicKeyImportInput } from '#micro509/keys/algorithms';
import { derivePublicKey } from '#micro509/keys/derive';
import type { ImportKeyResult } from '#micro509/keys/import';
import { exportSpkiDer, importSpkiDer, importSpkiDerOrThrow } from '#micro509/keys/spki';
import type { DecodeRefusalCode, ErrorResult, Micro509Error } from '#micro509/result/result';
import { failureResult, rethrowIfInvariant, successResult } from '#micro509/result/result';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import type { ParsedCertificateSigningRequest } from '#micro509/x509/csr/model';
import type { ExtensionDecoderMap } from '#micro509/x509/extensions/model';
import { parseCertificateFromSource } from '#micro509/x509/source';

/**
 * Import the subject public key of a parsed certificate or CSR as a WebCrypto `CryptoKey`.
 *
 * The key algorithm — and, for EC keys, the curve — is inferred from the
 * SubjectPublicKeyInfo's own AlgorithmIdentifier (the same resolution
 * {@linkcode importSpkiDerOrThrow} applies when no algorithm is given), so
 * callers never map {@linkcode ParsedCertificate.publicKeyAlgorithmOid} /
 * {@linkcode ParsedCertificate.publicKeyParametersOid} by hand.\
 * RSA keys import with the default `pkcs1-v1_5`/`SHA-256` parameters (a plain
 * `rsaEncryption` SPKI encodes neither padding scheme nor hash); pass
 * `algorithm` to choose other RSA parameters or to assert an expected
 * algorithm.
 *
 * @param parsed Parsed certificate or CSR whose subject public key to import.
 * @param algorithm Optional expected algorithm; must match the key contents when given.
 * @returns Extractable `CryptoKey` with `verify` usage.
 *
 * @throws {Error} If the SubjectPublicKeyInfo is malformed, encodes an
 * unsupported algorithm, or doesn't match `algorithm`
 *
 * @example
 * ```ts
 * const parsed = parseCertificatePemOrThrow(pem);
 * const publicKey = await getSubjectPublicKeyOrThrow(parsed);
 * ```
 *
 * @see {@linkcode getSubjectPublicKey} for the non-throwing variant
 */
export function getSubjectPublicKeyOrThrow<TMap extends ExtensionDecoderMap = Record<never, never>>(
	parsed: ParsedCertificate<TMap> | ParsedCertificateSigningRequest<TMap>,
	algorithm?: PublicKeyImportInput,
): Promise<CryptoKey> {
	return importSpkiDerOrThrow(parsed.subjectPublicKeyInfoDer, algorithm);
}

/**
 * Import the subject public key of a parsed certificate or CSR as a WebCrypto `CryptoKey`.
 *
 * @see `getSubjectPublicKeyOrThrow` for the throwing variant
 */
export function getSubjectPublicKey<TMap extends ExtensionDecoderMap = Record<never, never>>(
	parsed: ParsedCertificate<TMap> | ParsedCertificateSigningRequest<TMap>,
	algorithm?: PublicKeyImportInput,
): Promise<ImportKeyResult<CryptoKey>> {
	return importSpkiDer(parsed.subjectPublicKeyInfoDer, algorithm);
}

/** Outcome of comparing a private key's derived public half to a certificate's SPKI. */
type CertificatePrivateKeyComparison = 'match' | 'key_mismatch' | 'key_type_mismatch';

/** Extract the AlgorithmIdentifier TLV from a SubjectPublicKeyInfo DER buffer. */
function subjectPublicKeyInfoAlgorithmDer(subjectPublicKeyInfoDer: Uint8Array): Uint8Array {
	const algorithm = requireElement(
		spkiAlgorithm(subjectPublicKeyInfoDer),
		'SubjectPublicKeyInfo algorithm',
	);
	return subjectPublicKeyInfoDer.slice(algorithm.start - algorithm.headerLength, algorithm.end);
}

/**
 * Derive the public half of `privateKey`, export it as SPKI DER, and classify
 * how it relates to a certificate's SubjectPublicKeyInfo. Single source of truth
 * for {@linkcode certificateMatchesPrivateKey} and {@linkcode matchCertificatePrivateKey}.
 *
 * Equal SPKI bytes mean the key owns the certificate. When they differ, the
 * AlgorithmIdentifier portions decide whether it is a same-algorithm key
 * mismatch or a cross-algorithm (`key_type_mismatch`) one.
 */
async function compareCertificateToPrivateKey(
	subjectPublicKeyInfoDer: Uint8Array,
	privateKey: CryptoKey,
): Promise<CertificatePrivateKeyComparison> {
	const derivedSpki = await exportSpkiDer(await derivePublicKey(privateKey));
	if (optionalBytesEqual(derivedSpki, subjectPublicKeyInfoDer)) {
		return 'match';
	}
	const sameAlgorithm = optionalBytesEqual(
		subjectPublicKeyInfoAlgorithmDer(derivedSpki),
		subjectPublicKeyInfoAlgorithmDer(subjectPublicKeyInfoDer),
	);
	return sameAlgorithm ? 'key_mismatch' : 'key_type_mismatch';
}

/**
 * Check whether a certificate's subject public key belongs to a private key.
 *
 * Confirming that an uploaded private key actually matches the certificate it
 * was submitted with is the first thing a key-intake or issuance endpoint must
 * do. This derives the public half of `privateKey`, exports it as
 * SubjectPublicKeyInfo DER, and compares those bytes against the certificate's
 * own SubjectPublicKeyInfo — the canonical, algorithm-agnostic way to test key
 * ownership. (Comparing JWKs field by field, or signing a probe and verifying
 * it, are both more fragile.)
 *
 * A private key of a different type — e.g. an ECDSA key against an RSA
 * certificate — simply produces different SPKI DER and returns `false`, so
 * callers get a single boolean without branching on the kind of mismatch. Reach
 * for {@linkcode matchCertificatePrivateKey} when you need the reason a match
 * failed (or a typed failure instead of a thrown error) at a trust boundary.
 *
 * The comparison is over the exact DER encoding. A certificate whose
 * SubjectPublicKeyInfo pins RSASSA-PSS parameters (rather than the plain
 * `rsaEncryption` OID that WebCrypto emits) therefore will not match even for
 * the same modulus; such certificates are rare in practice.
 *
 * @param certificate PEM string, DER bytes, or an already-parsed certificate.
 * @param privateKey An extractable private `CryptoKey`.
 * @returns `true` when the private key's public half matches the certificate's
 * subject public key.
 *
 * @throws {Error} If `certificate` is malformed, or `privateKey` is not an
 * extractable private key of a supported type (propagated from
 * {@linkcode derivePublicKey}). Use {@linkcode matchCertificatePrivateKey} for a
 * typed `Result` instead of thrown errors.
 *
 * @example
 * ```ts
 * const privateKey = await importPkcs8PemOrThrow(keyPem, { kind: 'ecdsa', curve: 'P-256' });
 * if (!(await certificateMatchesPrivateKey(certificatePem, privateKey))) {
 *   throw new Error('uploaded key does not match the certificate');
 * }
 * ```
 *
 * @see {@linkcode matchCertificatePrivateKey} for the typed-`Result` variant with a mismatch reason
 * @see {@linkcode getSubjectPublicKeyOrThrow} to obtain the certificate's public key directly
 * @see {@linkcode derivePublicKey} for the private-to-public bridge this builds on
 */
export async function certificateMatchesPrivateKey<
	TMap extends ExtensionDecoderMap = Record<never, never>,
>(
	certificate: ParsedCertificate<TMap> | string | Uint8Array,
	privateKey: CryptoKey,
): Promise<boolean> {
	const parsed = parseCertificateFromSource(certificate);
	return (
		(await compareCertificateToPrivateKey(parsed.subjectPublicKeyInfoDer, privateKey)) === 'match'
	);
}

/** Machine-readable failure reason for {@linkcode matchCertificatePrivateKey}. */
export type MatchCertificatePrivateKeyErrorCode =
	| 'malformed_certificate'
	| 'unsupported_private_key'
	| 'key_type_mismatch'
	| 'key_mismatch'
	| DecodeRefusalCode;

/** Structured failure payload for {@linkcode matchCertificatePrivateKey}. */
export interface MatchCertificatePrivateKeyFailure
	extends Micro509Error<MatchCertificatePrivateKeyErrorCode> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/** A successful match: the private key's public half is the certificate's subject public key. */
export interface MatchCertificatePrivateKeySuccess {
	/** Always `true` for success. */
	readonly ok: true;
	/** No payload on success — the match itself is the signal. */
	readonly value: undefined;
}

/** Failure branch of {@linkcode MatchCertificatePrivateKeyResult} with structured error details. */
export type MatchCertificatePrivateKeyFailureResult = ErrorResult<
	MatchCertificatePrivateKeyErrorCode,
	Record<never, never>,
	MatchCertificatePrivateKeyFailure
>;

/** Result of {@linkcode matchCertificatePrivateKey}. */
export type MatchCertificatePrivateKeyResult =
	| MatchCertificatePrivateKeySuccess
	| MatchCertificatePrivateKeyFailureResult;

/**
 * Check whether a certificate's subject public key belongs to a private key,
 * returning a typed {@linkcode MatchCertificatePrivateKeyResult}.
 *
 * The `Result`-returning companion to {@linkcode certificateMatchesPrivateKey}:
 * where the boolean helper answers only "does it match?" (and throws on bad
 * input), this surfaces the expected failures a key-intake or issuance endpoint
 * meets on untrusted input as typed codes rather than exceptions — matching the
 * house rule of returning `Result` for expected failures and throwing only for
 * invariants. `ok: true` means the key owns the certificate; a failure carries
 * one of:
 *
 * - `malformed_certificate` — `certificate` could not be parsed.
 * - `unsupported` or `limit_exceeded` — `certificate` holds a construct
 *   micro509 does not decode or exceeds a decoding limit (see
 *   {@linkcode ParseCertificateErrorCode}).
 * - `unsupported_private_key` — `privateKey` is not an extractable private key
 *   of a supported type (from {@linkcode derivePublicKey}).
 * - `key_type_mismatch` — the key is a different algorithm than the
 *   certificate's subject public key.
 * - `key_mismatch` — the key is the right algorithm but a different key.
 *
 * As with {@linkcode certificateMatchesPrivateKey}, the comparison is over exact
 * SPKI DER, so a certificate pinning RSASSA-PSS parameters reports
 * `key_type_mismatch` against the `rsaEncryption` SPKI WebCrypto emits.
 *
 * @param certificate PEM string, DER bytes, or an already-parsed certificate.
 * @param privateKey An extractable private `CryptoKey`.
 * @returns A success when the key matches, or a typed failure otherwise.
 *
 * @example
 * ```ts
 * const result = await matchCertificatePrivateKey(certificatePem, privateKey);
 * if (!result.ok) {
 *   // result.code is 'malformed_certificate' | 'unsupported_private_key'
 *   //              | 'key_type_mismatch' | 'key_mismatch'
 *   //              | 'unsupported' | 'limit_exceeded'
 *   throw new Error(`key does not match certificate: ${result.code}`);
 * }
 * ```
 *
 * @see {@linkcode certificateMatchesPrivateKey} for the plain-boolean variant
 */
export async function matchCertificatePrivateKey<
	TMap extends ExtensionDecoderMap = Record<never, never>,
>(
	certificate: ParsedCertificate<TMap> | string | Uint8Array,
	privateKey: CryptoKey,
): Promise<MatchCertificatePrivateKeyResult> {
	let parsed: ParsedCertificate<TMap>;
	try {
		parsed = parseCertificateFromSource(certificate);
	} catch (error) {
		rethrowIfInvariant(error);
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? failureResult<MatchCertificatePrivateKeyErrorCode>(
					'malformed_certificate',
					error instanceof Error ? error.message : 'Malformed certificate',
				)
			: failureResult<MatchCertificatePrivateKeyErrorCode>(refusal.code, refusal.message);
	}
	let comparison: CertificatePrivateKeyComparison;
	try {
		comparison = await compareCertificateToPrivateKey(parsed.subjectPublicKeyInfoDer, privateKey);
	} catch (error) {
		rethrowIfInvariant(error);
		return failureResult(
			'unsupported_private_key',
			error instanceof Error ? error.message : 'Unsupported private key',
		);
	}
	switch (comparison) {
		case 'match':
			return successResult(undefined);
		case 'key_mismatch':
			return failureResult(
				'key_mismatch',
				"Private key does not match the certificate's subject public key",
			);
		case 'key_type_mismatch':
			return failureResult(
				'key_type_mismatch',
				"Private key algorithm does not match the certificate's subject public key algorithm",
			);
		default: {
			const _exhaustive: never = comparison;
			throw new Error(`Unhandled key comparison result: ${String(_exhaustive)}`);
		}
	}
}
