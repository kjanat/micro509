/** RSA-OAEP encryption and decryption. @module */

import { toArrayBuffer } from '#micro509/internal/asn1/asn1';
import { RSA_ALGORITHMS } from '#micro509/internal/crypto/rsa';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import type { ErrorResult, Micro509Error } from '#micro509/result/result';
import { failureResult, rethrowIfInvariant, successResult } from '#micro509/result/result';

/** Options shared by {@linkcode encryptRsaOaep} and {@linkcode decryptRsaOaep}. */
export interface RsaOaepOptions {
	/**
	 * Optional OAEP label bound to the ciphertext. Not encrypted, but decryption
	 * fails unless the exact same label is presented. Default: empty.
	 */
	readonly label?: Uint8Array;
}

/**
 * Machine-readable failure reason for {@linkcode encryptRsaOaep}.
 *
 * `'invalid_key'` when the key is not an RSA-OAEP public key with `encrypt`
 * usage; `'message_too_long'` when the plaintext exceeds the OAEP capacity of
 * the key (modulus bytes − 2 × hash bytes − 2).
 */
export type EncryptRsaOaepErrorCode = 'invalid_key' | 'message_too_long';

/** Structured failure payload for {@linkcode encryptRsaOaep}. */
export interface EncryptRsaOaepFailure extends Micro509Error<EncryptRsaOaepErrorCode> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/** Success-or-failure result returned by {@linkcode encryptRsaOaep}. */
export type EncryptRsaOaepResult =
	| { readonly ok: true; readonly value: Uint8Array }
	| ErrorResult<EncryptRsaOaepErrorCode, Record<never, never>, EncryptRsaOaepFailure>;

/**
 * Machine-readable failure reason for {@linkcode decryptRsaOaep}.
 *
 * `'invalid_key'` when the key is not an RSA-OAEP private key with `decrypt`
 * usage; `'decryption_failed'` for every ciphertext-level failure (wrong key,
 * wrong label, tampered or truncated ciphertext) — OAEP deliberately does not
 * reveal which.
 */
export type DecryptRsaOaepErrorCode = 'invalid_key' | 'decryption_failed';

/** Structured failure payload for {@linkcode decryptRsaOaep}. */
export interface DecryptRsaOaepFailure extends Micro509Error<DecryptRsaOaepErrorCode> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/** Success-or-failure result returned by {@linkcode decryptRsaOaep}. */
export type DecryptRsaOaepResult =
	| { readonly ok: true; readonly value: Uint8Array }
	| ErrorResult<DecryptRsaOaepErrorCode, Record<never, never>, DecryptRsaOaepFailure>;

/**
 * Encrypt a small message with an RSA-OAEP public key.
 *
 * The key must have been generated or imported with `{ kind: 'rsa', scheme: 'oaep' }`.
 * RSA-OAEP encrypts at most modulus bytes − 2 × hash bytes − 2 per call
 * (190 bytes for a 2048-bit key with SHA-256) — encrypt a symmetric key, not
 * bulk data.
 *
 * @param publicKey - RSA-OAEP public `CryptoKey` with `encrypt` usage
 * @param plaintext - Message bytes, at most the OAEP capacity of the key
 * @param options - Optional OAEP label bound to the ciphertext
 *
 * @throws {Error} If the key is not an RSA-OAEP public encryption key, or the
 * plaintext exceeds the key's OAEP capacity
 *
 * @example
 * ```ts
 * const keys = await generateKeyPair({ kind: 'rsa', scheme: 'oaep' });
 * const ciphertext = await encryptRsaOaepOrThrow(
 * 	keys.publicKey,
 * 	new TextEncoder().encode('session key'),
 * );
 * ```
 *
 * @see {@linkcode decryptRsaOaepOrThrow} for the inverse operation
 * @see `encryptRsaOaep` for the Result-returning variant
 */
export async function encryptRsaOaepOrThrow(
	publicKey: CryptoKey,
	plaintext: Uint8Array,
	options: RsaOaepOptions = {},
): Promise<Uint8Array> {
	const keyProblem = validateRsaOaepKey(publicKey, 'public', 'encrypt');
	if (keyProblem !== undefined) {
		throw new Error(keyProblem);
	}
	try {
		return new Uint8Array(await encryptOaepBytes(publicKey, toArrayBuffer(plaintext), options));
	} catch (error) {
		rethrowIfInvariant(error);
		throw new Error(
			'Plaintext exceeds the RSA-OAEP capacity of the key (modulus bytes − 2 × hash bytes − 2)',
		);
	}
}

/**
 * Encrypt a small message with an RSA-OAEP public key.
 *
 * @example
 * ```ts
 * const keys = await generateKeyPair({ kind: 'rsa', scheme: 'oaep' });
 * const encrypted = await encryptRsaOaep(keys.publicKey, plaintext);
 * if (!encrypted.ok) {
 * 	// encrypted.code: 'invalid_key' | 'message_too_long'
 * 	throw new Error(encrypted.message);
 * }
 * const ciphertext = encrypted.value;
 * ```
 *
 * @see `encryptRsaOaepOrThrow` for the throwing variant
 */
export async function encryptRsaOaep(
	publicKey: CryptoKey,
	plaintext: Uint8Array,
	options: RsaOaepOptions = {},
): Promise<EncryptRsaOaepResult> {
	const keyProblem = validateRsaOaepKey(publicKey, 'public', 'encrypt');
	if (keyProblem !== undefined) {
		return failureResult('invalid_key', keyProblem);
	}
	try {
		return successResult(await encryptRsaOaepOrThrow(publicKey, plaintext, options));
	} catch (error) {
		rethrowIfInvariant(error);
		return failureResult(
			'message_too_long',
			error instanceof Error ? error.message : 'Plaintext exceeds the RSA-OAEP capacity',
		);
	}
}

/**
 * Decrypt an RSA-OAEP ciphertext with the matching private key.
 *
 * The key must have been generated or imported with `{ kind: 'rsa', scheme: 'oaep' }`,
 * and `options.label` must repeat the label used at encryption time (if any).
 *
 * @param privateKey - RSA-OAEP private `CryptoKey` with `decrypt` usage
 * @param ciphertext - Ciphertext produced by {@linkcode encryptRsaOaep} (or any RSA-OAEP encryptor)
 * @param options - OAEP label matching the one bound at encryption
 *
 * @throws {Error} If the key is not an RSA-OAEP private decryption key, or
 * decryption fails — wrong key, wrong label, or corrupted ciphertext (OAEP
 * deliberately does not reveal which)
 *
 * @example
 * ```ts
 * const plaintext = await decryptRsaOaepOrThrow(keys.privateKey, ciphertext);
 * ```
 *
 * @see {@linkcode encryptRsaOaepOrThrow} for the inverse operation
 * @see `decryptRsaOaep` for the Result-returning variant
 */
export async function decryptRsaOaepOrThrow(
	privateKey: CryptoKey,
	ciphertext: Uint8Array,
	options: RsaOaepOptions = {},
): Promise<Uint8Array> {
	const keyProblem = validateRsaOaepKey(privateKey, 'private', 'decrypt');
	if (keyProblem !== undefined) {
		throw new Error(keyProblem);
	}
	try {
		return new Uint8Array(await decryptOaepBytes(privateKey, toArrayBuffer(ciphertext), options));
	} catch (error) {
		rethrowIfInvariant(error);
		throw new Error('RSA-OAEP decryption failed: wrong key, wrong label, or corrupted ciphertext');
	}
}

/**
 * Decrypt an RSA-OAEP ciphertext with the matching private key.
 *
 * @example
 * ```ts
 * const decrypted = await decryptRsaOaep(keys.privateKey, ciphertext);
 * if (!decrypted.ok) {
 * 	// decrypted.code: 'invalid_key' | 'decryption_failed'
 * 	throw new Error(decrypted.message);
 * }
 * const plaintext = decrypted.value;
 * ```
 *
 * @see `decryptRsaOaepOrThrow` for the throwing variant
 */
export async function decryptRsaOaep(
	privateKey: CryptoKey,
	ciphertext: Uint8Array,
	options: RsaOaepOptions = {},
): Promise<DecryptRsaOaepResult> {
	const keyProblem = validateRsaOaepKey(privateKey, 'private', 'decrypt');
	if (keyProblem !== undefined) {
		return failureResult('invalid_key', keyProblem);
	}
	try {
		return successResult(await decryptRsaOaepOrThrow(privateKey, ciphertext, options));
	} catch (error) {
		rethrowIfInvariant(error);
		return failureResult(
			'decryption_failed',
			error instanceof Error ? error.message : 'RSA-OAEP decryption failed',
		);
	}
}

/**
 * Diagnose a key unfit for the given RSA-OAEP operation.
 *
 * Returns a human-readable problem description, or `undefined` when the key is
 * usable — keeping key-level failures (`'invalid_key'`) separable from
 * ciphertext-level failures before WebCrypto is ever called.
 */
function validateRsaOaepKey(
	key: CryptoKey,
	type: 'public' | 'private',
	usage: 'encrypt' | 'decrypt',
): string | undefined {
	const operation = usage === 'encrypt' ? 'encryption' : 'decryption';
	if (key.type !== type) {
		return `RSA-OAEP ${operation} requires a ${type} CryptoKey`;
	}
	if (key.algorithm.name !== RSA_ALGORITHMS.oaep) {
		return `RSA-OAEP ${operation} requires an RSA-OAEP key (got ${key.algorithm.name}); generate or import the key with scheme: 'oaep'`;
	}
	if (!key.usages.includes(usage)) {
		return `RSA-OAEP ${operation} requires a key with '${usage}' usage`;
	}
	return undefined;
}

// These operations leave provider errors intact. Each public boundary classifies
// them according to whether the ciphertext is external or a fresh pair challenge.
export function encryptOaepBytes(
	publicKey: CryptoKey,
	plaintext: ArrayBuffer,
	options: RsaOaepOptions = {},
): Promise<ArrayBuffer> {
	return getCrypto().subtle.encrypt(toRsaOaepParams(options), publicKey, plaintext);
}

export function decryptOaepBytes(
	privateKey: CryptoKey,
	ciphertext: ArrayBuffer,
	options: RsaOaepOptions = {},
): Promise<ArrayBuffer> {
	return getCrypto().subtle.decrypt(toRsaOaepParams(options), privateKey, ciphertext);
}

/** Build the WebCrypto RSA-OAEP params, attaching the optional label. */
function toRsaOaepParams(options: RsaOaepOptions): RsaOaepParams {
	return {
		name: RSA_ALGORITHMS.oaep,
		...(options.label === undefined ? {} : { label: toArrayBuffer(options.label) }),
	};
}
