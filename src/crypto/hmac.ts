/** Full-length HMAC-SHA-256 over caller-supplied bytes. @module */

import { cryptoBytes } from '#micro509/crypto/bytes';
import { getCrypto, keyHashName } from '#micro509/internal/crypto/webcrypto';
import type { ErrorResult, Micro509Error } from '#micro509/result/result';
import { failureResult, successResult } from '#micro509/result/result';

/** Distinguishes an authentication failure from a key or provider problem. */
export type HmacSha256ErrorCode = 'key_unsuitable' | 'provider_failure' | 'tag_mismatch';

/** A successful operation or a diagnostic that excludes key, tag and message bytes. */
export type HmacSha256Result<T, Code extends HmacSha256ErrorCode = HmacSha256ErrorCode> =
	| { readonly ok: true; readonly value: T }
	| ErrorResult<Code, Record<never, never>, Micro509Error<Code>>;

const TAG_BYTES = 32;

function usable(key: CryptoKey, usage: 'sign' | 'verify'): boolean {
	return (
		key?.type === 'secret' &&
		key.algorithm.name === 'HMAC' &&
		keyHashName(key.algorithm) === 'SHA-256' &&
		key.usages.includes(usage)
	);
}

function providerFailure() {
	return failureResult('provider_failure', 'WebCrypto could not perform the HMAC operation');
}

/** Import a nonempty raw secret as a non-extractable, reusable signing and verification key. */
export async function importHmacSha256Key(
	secret: Uint8Array,
): Promise<HmacSha256Result<CryptoKey, 'key_unsuitable' | 'provider_failure'>> {
	if (secret.byteLength === 0)
		return failureResult('key_unsuitable', 'Expected a nonempty HMAC secret');
	try {
		return successResult(
			await getCrypto().subtle.importKey(
				'raw',
				cryptoBytes(secret),
				{ name: 'HMAC', hash: 'SHA-256' },
				false,
				['sign', 'verify'],
			),
		);
	} catch {
		return providerFailure();
	}
}

/** Compute a full 32-byte tag over the original message with an HMAC-SHA-256 signing key. */
export async function signHmacSha256(
	key: CryptoKey,
	message: Uint8Array,
): Promise<HmacSha256Result<Uint8Array<ArrayBuffer>, 'key_unsuitable' | 'provider_failure'>> {
	if (!usable(key, 'sign'))
		return failureResult('key_unsuitable', 'Expected an HMAC-SHA-256 signing key');
	try {
		const tag = await getCrypto().subtle.sign('HMAC', key, cryptoBytes(message));
		return tag.byteLength === TAG_BYTES ? successResult(new Uint8Array(tag)) : providerFailure();
	} catch {
		return providerFailure();
	}
}

/**
 * Verify a full tag with WebCrypto. Only `ok: true` authenticates the message.
 * Truncated, oversized and incorrect tags all return `tag_mismatch`.
 */
export async function verifyHmacSha256(
	key: CryptoKey,
	message: Uint8Array,
	tag: Uint8Array,
): Promise<HmacSha256Result<true>> {
	if (!usable(key, 'verify'))
		return failureResult('key_unsuitable', 'Expected an HMAC-SHA-256 verification key');
	try {
		const valid =
			tag.byteLength === TAG_BYTES &&
			(await getCrypto().subtle.verify('HMAC', key, cryptoBytes(tag), cryptoBytes(message)));
		return valid
			? successResult(true as const)
			: failureResult('tag_mismatch', 'The HMAC tag does not match');
	} catch {
		return providerFailure();
	}
}
