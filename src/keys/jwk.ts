/** JSON Web Key import and export, including RSA algorithm bindings. @module */

import { primeEcByName } from '#micro509/internal/crypto/prime-ec';
import { ED25519 } from '#micro509/internal/crypto/safe-curves';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import { isRsaJwkAlgorithm, RSA_JWA } from '#micro509/jose/jwa';
import type {
	ImportRsaKeyInput,
	PrivateKeyImportInput,
	PublicKeyImportInput,
} from '#micro509/keys/algorithms';
import {
	assertRuntimeImportKind,
	privateKeyUsages,
	publicKeyUsages,
	toImportAlgorithm,
} from '#micro509/keys/algorithms';
import type { ImportKeyResult } from '#micro509/keys/import';
import { importBackendStage, importResult, importStage } from '#micro509/keys/import';

/**
 * Export a public key as a JSON Web Key.
 *
 * @example
 * ```ts
 * const keys = await generateKeyPair({ kind: 'ecdsa', curve: 'P-256' });
 * const jwk = await exportPublicJwk(keys.publicKey);
 * ```
 */
export function exportPublicJwk(publicKey: CryptoKey): Promise<JsonWebKey> {
	return getCrypto().subtle.exportKey('jwk', publicKey);
}

/**
 * Export a private key as a JSON Web Key.
 *
 * @see {@linkcode importPrivateJwk} for the inverse operation
 * @see {@linkcode exportPublicJwk} for public key export
 */
export function exportPrivateJwk(privateKey: CryptoKey): Promise<JsonWebKey> {
	return getCrypto().subtle.exportKey('jwk', privateKey);
}

/**
 * Import a public verification key from a JSON Web Key.
 *
 * When `algorithm` is omitted, it is inferred from the JWK's own `kty`, `crv`,
 * and `alg` members (e.g. `PS256` → RSA-PSS/SHA-256, `RSA-OAEP-256` →
 * RSA-OAEP/SHA-256; an RSA JWK without `alg` defaults to PKCS#1 v1.5 with
 * SHA-256). Pass `algorithm` to additionally assert an expected algorithm.
 *
 * @param jwk - JSON Web Key object with public key components
 * @param algorithm - Optional expected algorithm; must match JWK's `kty` and `crv` when given
 * @returns Extractable CryptoKey with `verify` usage
 *
 * @throws {Error} If JWK is malformed, encodes an unsupported algorithm, or doesn't match `algorithm`
 *
 * @see {@linkcode exportPublicJwk} for the inverse operation
 */
export async function importPublicJwkOrThrow(
	jwk: JsonWebKey,
	algorithm?: PublicKeyImportInput,
): Promise<CryptoKey> {
	assertRuntimeImportKind(algorithm, false);
	const importInput = importStage(
		'jwk',
		'algorithm',
		algorithm === undefined ? 'unsupported_algorithm' : 'algorithm_mismatch',
		() => {
			const input = algorithm ?? inferJwkImportInput(jwk);
			assertPublicJwkMatchesRequestedAlgorithm(jwk, input);
			return input;
		},
	);
	const webCryptoAlgorithm = toImportAlgorithm(importInput);
	const subtle = getCrypto().subtle;
	const usages = publicKeyUsages(importInput);
	return await importBackendStage('jwk', () =>
		subtle.importKey('jwk', jwk, webCryptoAlgorithm, true, usages),
	);
}

/**
 * Import a public verification key from a JSON Web Key.
 *
 * @see `importPublicJwkOrThrow` for the throwing variant
 */
export function importPublicJwk(
	jwk: JsonWebKey,
	algorithm?: PublicKeyImportInput,
): Promise<ImportKeyResult<CryptoKey>> {
	return importResult(() => importPublicJwkOrThrow(jwk, algorithm));
}

/**
 * Import a private signing key from a JSON Web Key.
 *
 * When `algorithm` is omitted, it is inferred from the JWK's own `kty`, `crv`,
 * and `alg` members (see {@linkcode importPublicJwkOrThrow}).
 *
 * @param jwk - JSON Web Key object with private key components
 * @param algorithm - Optional expected algorithm; must match JWK's `kty` and `crv` when given
 * @returns Extractable CryptoKey with `sign` usage
 *
 * @throws {Error} If JWK is malformed, lacks private key material, encodes an
 * unsupported algorithm, or doesn't match `algorithm`
 *
 * @example
 * ```ts
 * const jwk = { kty: 'EC', crv: 'P-256', x: '...', y: '...', d: '...' };
 * const key = await importPrivateJwkOrThrow(jwk, { kind: 'ecdsa', curve: 'P-256' });
 * const inferred = await importPrivateJwkOrThrow(jwk);
 * ```
 *
 * @see {@linkcode exportPrivateJwk} for the inverse operation
 */
export async function importPrivateJwkOrThrow(
	jwk: JsonWebKey,
	algorithm?: PrivateKeyImportInput,
): Promise<CryptoKey> {
	assertRuntimeImportKind(algorithm, true);
	const importInput = importStage(
		'jwk',
		'algorithm',
		algorithm === undefined ? 'unsupported_algorithm' : 'algorithm_mismatch',
		() => {
			const input = algorithm ?? inferJwkImportInput(jwk);
			assertPrivateJwkMatchesRequestedAlgorithm(jwk, input);
			return input;
		},
	);
	const webCryptoAlgorithm = toImportAlgorithm(importInput);
	const subtle = getCrypto().subtle;
	const usages = privateKeyUsages(importInput);
	return await importBackendStage('jwk', () =>
		subtle.importKey('jwk', jwk, webCryptoAlgorithm, true, usages),
	);
}

/**
 * Import a private signing key from a JSON Web Key.
 *
 * @see `importPrivateJwkOrThrow` for the throwing variant
 */
export function importPrivateJwk(
	jwk: JsonWebKey,
	algorithm?: PrivateKeyImportInput,
): Promise<ImportKeyResult<CryptoKey>> {
	return importResult(() => importPrivateJwkOrThrow(jwk, algorithm));
}

/**
 * Derive the import algorithm from a JWK's own `kty`, `crv`, and `alg` members.
 *
 * `alg` disambiguates the RSA scheme and hash (`RS*`, `PS*`, `RSA-OAEP-*`) —
 * WebCrypto rejects a JWK whose `alg` disagrees with the import algorithm, so
 * it must be honored rather than defaulted over. An RSA JWK without `alg`
 * defaults to `pkcs1-v1_5`/`SHA-256`, mirroring SPKI inference.
 */
function inferJwkImportInput(jwk: JsonWebKey): PublicKeyImportInput {
	if (jwk.kty === 'RSA') {
		return rsaImportInputFromJwkAlg(jwk.alg);
	}
	if (jwk.kty === 'EC') {
		const curve = primeEcByName(jwk.crv);
		if (curve !== undefined) {
			return { kind: 'ecdsa', curve: curve.name };
		}
		throw new Error(`Unsupported EC JWK curve: ${String(jwk.crv)}`);
	}
	if (jwk.kty === 'OKP' && jwk.crv === ED25519.name) {
		return { kind: 'ed25519' };
	}
	throw new Error('Unsupported JWK key type');
}

/** Map a JWA `alg` identifier to the RSA scheme + hash it pins down. */
function rsaImportInputFromJwkAlg(alg: string | undefined): ImportRsaKeyInput {
	if (alg === undefined) return { kind: 'rsa' };
	if (!isRsaJwkAlgorithm(alg)) throw new Error(`Unsupported RSA JWK alg: ${alg}`);
	return { kind: 'rsa', ...RSA_JWA[alg] };
}

function assertPublicJwkMatchesRequestedAlgorithm(
	jwk: JsonWebKey,
	algorithm: PublicKeyImportInput,
): void {
	if (
		jwk.k !== undefined ||
		jwk.d !== undefined ||
		jwk.p !== undefined ||
		jwk.q !== undefined ||
		jwk.dp !== undefined ||
		jwk.dq !== undefined ||
		jwk.qi !== undefined ||
		jwk.oth !== undefined
	) {
		throw new Error('Public JWK must not contain private key material');
	}
	switch (algorithm.kind) {
		case 'rsa':
			if (jwk.kty !== 'RSA' || typeof jwk.n !== 'string' || typeof jwk.e !== 'string') {
				throw new Error('Public JWK algorithm does not match requested import algorithm');
			}
			return;
		case 'ecdsa':
			if (
				jwk.kty !== 'EC' ||
				jwk.crv !== algorithm.curve ||
				typeof jwk.x !== 'string' ||
				typeof jwk.y !== 'string'
			) {
				throw new Error('Public JWK algorithm does not match requested import algorithm');
			}
			return;
		case 'ed25519':
			if (jwk.kty !== 'OKP' || jwk.crv !== ED25519.name || typeof jwk.x !== 'string') {
				throw new Error('Public JWK algorithm does not match requested import algorithm');
			}
			return;
		default: {
			const _exhaustive: never = algorithm;
			throw new Error(`Unhandled PublicKeyImportInput kind: ${String(_exhaustive)}`);
		}
	}
}

function assertPrivateJwkMatchesRequestedAlgorithm(
	jwk: JsonWebKey,
	algorithm: PrivateKeyImportInput,
): void {
	if (jwk.k !== undefined || jwk.oth !== undefined) {
		throw new Error('Private JWK must not contain symmetric or multi-prime key material');
	}
	if (typeof jwk.d !== 'string') {
		throw new Error('Private JWK must contain private key material');
	}
	switch (algorithm.kind) {
		case 'rsa':
			if (
				jwk.kty !== 'RSA' ||
				typeof jwk.n !== 'string' ||
				typeof jwk.e !== 'string' ||
				typeof jwk.p !== 'string' ||
				typeof jwk.q !== 'string' ||
				typeof jwk.dp !== 'string' ||
				typeof jwk.dq !== 'string' ||
				typeof jwk.qi !== 'string'
			) {
				throw new Error('Private JWK algorithm does not match requested import algorithm');
			}
			return;
		case 'ecdsa':
			if (
				jwk.kty !== 'EC' ||
				jwk.crv !== algorithm.curve ||
				typeof jwk.x !== 'string' ||
				typeof jwk.y !== 'string'
			) {
				throw new Error('Private JWK algorithm does not match requested import algorithm');
			}
			return;
		case 'ed25519':
			if (jwk.kty !== 'OKP' || jwk.crv !== ED25519.name || typeof jwk.x !== 'string') {
				throw new Error('Private JWK algorithm does not match requested import algorithm');
			}
			return;
		default: {
			const _exhaustive: never = algorithm;
			throw new Error(`Unhandled PrivateKeyImportInput kind: ${String(_exhaustive)}`);
		}
	}
}
