/**
 * Import subject keys and compare certificates against private keys.
 *
 * @module
 */

import { requireElement } from '#micro509/internal/asn1/asn1';
import { DECODE_REFUSAL_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
import { spkiAlgorithm } from '#micro509/internal/asn1/spki';
import { bytesEqual } from '#micro509/internal/shared/bytes';
import type { PublicKeyImportInput } from '#micro509/keys/algorithms';
import { deriveSpkiDer } from '#micro509/keys/derive';
import type { ImportKeyResult } from '#micro509/keys/import';
import type { KeyOperationErrorCode } from '#micro509/keys/operation';
import { importSpkiDer, importSpkiDerOrThrow } from '#micro509/keys/spki';
import type { DecodeRefusalCode, ErrorResult, Micro509Error } from '#micro509/result/result';
import {
	failureResult,
	isResultError,
	rethrowIfInvariant,
	successResult,
	unwrap,
} from '#micro509/result/result';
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
 * @returns Extractable `CryptoKey` with `verify` usage or `encrypt` for RSA-OAEP.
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
 * For an operational check, pass the returned key and the private key to
 * `verifyKeyPair`. Choose the private key's scheme and digest for RSA.
 *
 * @see `getSubjectPublicKeyOrThrow` for the throwing variant
 */
export function getSubjectPublicKey<TMap extends ExtensionDecoderMap = Record<never, never>>(
	parsed: ParsedCertificate<TMap> | ParsedCertificateSigningRequest<TMap>,
	algorithm?: PublicKeyImportInput,
): Promise<ImportKeyResult<CryptoKey>> {
	return importSpkiDer(parsed.subjectPublicKeyInfoDer, algorithm);
}

/** Extract the AlgorithmIdentifier TLV from a SubjectPublicKeyInfo DER buffer. */
function subjectPublicKeyInfoAlgorithmDer(subjectPublicKeyInfoDer: Uint8Array): Uint8Array {
	const algorithm = requireElement(
		spkiAlgorithm(subjectPublicKeyInfoDer),
		'SubjectPublicKeyInfo algorithm',
	);
	return subjectPublicKeyInfoDer.slice(algorithm.start - algorithm.headerLength, algorithm.end);
}

/**
 * Check whether a certificate's subject public key belongs to a private key.
 *
 * Compares the exact SubjectPublicKeyInfo DER against the public half derived
 * from an extractable private key. This checks the encoding without exercising
 * the key. To check a non-extractable key, import the certificate's public key
 * with {@linkcode getSubjectPublicKey} and call `verifyKeyPair` from `micro509/keys`.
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
 * @throws {ResultError} If the certificate cannot be parsed or the key cannot
 * be compared. See {@linkcode matchCertificatePrivateKey} for the failure codes.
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
	const result = await matchCertificatePrivateKey(certificate, privateKey);
	if (!result.ok && (result.code === 'key_mismatch' || result.code === 'key_type_mismatch')) {
		return false;
	}
	unwrap(result);
	return true;
}

/** Machine-readable failure reason for {@linkcode matchCertificatePrivateKey}. */
export type MatchCertificatePrivateKeyErrorCode =
	| 'malformed_certificate'
	| KeyOperationErrorCode
	| 'unsupported_algorithm'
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
 * invariants. `ok: true` means the SPKI encodings match. A failure carries
 * one of:
 *
 * - `malformed_certificate` — `certificate` could not be parsed.
 * - `unsupported` or `limit_exceeded` — `certificate` holds a construct
 *   micro509 does not decode or exceeds a decoding limit (see
 *   {@linkcode ParseCertificateErrorCode}).
 * - `key_unsuitable` — the supplied handle is not a private key.
 * - `key_not_extractable` — exact SPKI comparison needs an exportable private key.
 * - `unsupported_algorithm` — public key derivation does not support this algorithm.
 * - `provider_failure` — WebCrypto could not derive or export the public key.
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
 *   // Check the code before deciding whether to reject the supplied key.
 *   console.error(result.code, result.message);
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
	try {
		const parsed = parseCertificateFromSource(certificate);
		const expected = parsed.subjectPublicKeyInfoDer;
		const derived = await deriveSpkiDer(privateKey);
		if (bytesEqual(derived, expected)) return successResult(undefined);

		// A different AlgorithmIdentifier explains a different encoding even
		// when the underlying RSA modulus and exponent are identical.
		const sameAlgorithm = bytesEqual(
			subjectPublicKeyInfoAlgorithmDer(derived),
			subjectPublicKeyInfoAlgorithmDer(expected),
		);
		if (!sameAlgorithm) {
			return failureResult(
				'key_type_mismatch',
				"Private key algorithm does not match the certificate's subject public key algorithm",
			);
		}
		return failureResult(
			'key_mismatch',
			"Private key does not match the certificate's subject public key",
		);
	} catch (error) {
		rethrowIfInvariant(error);
		if (isResultError(error)) {
			switch (error.code) {
				case 'key_unsuitable':
				case 'key_not_extractable':
				case 'unsupported_algorithm':
				case 'provider_failure':
					return failureResult(error.code, error.error.message);
			}
		}
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		if (refusal !== undefined) return failureResult(refusal.code, refusal.message);
		return failureResult(
			'malformed_certificate',
			error instanceof Error ? error.message : 'Malformed certificate',
		);
	}
}
