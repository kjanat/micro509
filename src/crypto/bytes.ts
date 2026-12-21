/** Byte operations that need no certificate or token codecs. @module */

import type { Sha2DigestName } from '#micro509/internal/crypto/digest-names';
import { isSha2DigestName } from '#micro509/internal/crypto/digest-names';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import { throwMicro509Error } from '#micro509/result/result';

/** Preserve view boundaries and copy only when WebCrypto cannot accept a shared buffer. */
export function cryptoBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
	return bytes.buffer instanceof ArrayBuffer
		? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
		: new Uint8Array(bytes);
}

/**
 * Computes a SHA-256, SHA-384 or SHA-512 digest over exactly the supplied view with WebCrypto.
 * Throws a ResultError with code `unsupported_algorithm` for any other digest name.
 */
export async function sha2Digest(
	algorithm: Sha2DigestName,
	bytes: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
	if (!isSha2DigestName(algorithm)) {
		return throwMicro509Error('unsupported_algorithm', 'Expected SHA-256, SHA-384 or SHA-512');
	}
	return new Uint8Array(await getCrypto().subtle.digest(algorithm, cryptoBytes(bytes)));
}

/** Compute the 32-byte SHA-256 digest of exactly the supplied bytes with WebCrypto. */
export async function sha256(bytes: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
	return await sha2Digest('SHA-256', bytes);
}

/** Failure codes thrown by {@linkcode randomBytes}. */
export type RandomBytesErrorCode = 'invalid_length' | 'random_unavailable';

/**
 * Fill a fresh array using WebCrypto. Length must be an integer from 1 through
 * 65,536 bytes (one getRandomValues call). Throws a ResultError with code
 * `invalid_length` for invalid sizes or `random_unavailable` on provider failure.
 */
export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
	if (!Number.isSafeInteger(length) || length < 1 || length > 65_536) {
		throwMicro509Error<RandomBytesErrorCode>(
			'invalid_length',
			'Expected a byte count from 1 through 65536',
		);
	}
	try {
		return globalThis.crypto.getRandomValues(new Uint8Array(length));
	} catch {
		throwMicro509Error<RandomBytesErrorCode>(
			'random_unavailable',
			'WebCrypto could not generate random bytes',
		);
	}
}
