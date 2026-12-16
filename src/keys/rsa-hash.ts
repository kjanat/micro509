/** Select the digest bound to an RSA signature key. @module */

import { sha2ByName } from '#micro509/internal/crypto/digests';
import { RSA_ALGORITHMS } from '#micro509/internal/crypto/rsa';
import { getCrypto, keyHashName } from '#micro509/internal/crypto/webcrypto';
import type { RsaHash } from '#micro509/keys/algorithms';
import type { ErrorResult, Micro509Error } from '#micro509/result/result';
import { failureResult, rethrowIfInvariant, successResult } from '#micro509/result/result';

/**
 * Convert common SHA-2 spellings such as `sha256`, `SHA-384` and `sha_512`
 * to a WebCrypto RSA hash name. Unsupported digests return `undefined`.
 */
export function normalizeRsaHash(input: string): RsaHash | undefined {
	const name = input
		.trim()
		.toUpperCase()
		.replace(/^SHA[ _]?(?=\d)/, 'SHA-');
	return sha2ByName(name)?.name;
}

/** Why an RSA signature key could not be rebound to a different digest. */
export type RebindRsaHashErrorCode =
	| 'key_unsuitable'
	| 'unsupported_hash'
	| 'key_not_extractable'
	| 'provider_failure';

/** A key bound to the requested digest or a typed failure. */
export type RebindRsaHashResult =
	| { readonly ok: true; readonly value: CryptoKey }
	| ErrorResult<
			RebindRsaHashErrorCode,
			Record<never, never>,
			Micro509Error<RebindRsaHashErrorCode>
	  >;

/**
 * Reimport an RSA signing or verification key with a different SHA-2 digest.
 * The signature scheme and key usages stay the same. The original key is
 * returned when the digest already matches, even for a non-extractable key.
 * Accepts the same spellings as {@linkcode normalizeRsaHash}.
 */
export async function rebindRsaHash(key: CryptoKey, digest: string): Promise<RebindRsaHashResult> {
	const { name } = key.algorithm;
	if (name !== RSA_ALGORITHMS.pss && name !== RSA_ALGORITHMS['pkcs1-v1_5']) {
		return failureResult('key_unsuitable', 'Expected an RSA-PSS or RSASSA-PKCS1-v1_5 key');
	}
	const hash = normalizeRsaHash(digest);
	if (hash === undefined) {
		return failureResult('unsupported_hash', 'Expected SHA-256, SHA-384 or SHA-512');
	}
	if (hash === keyHashName(key.algorithm)) return successResult(key);
	if (!key.extractable) {
		return failureResult(
			'key_not_extractable',
			'Changing the RSA digest requires an extractable key',
		);
	}

	const format = key.type === 'private' ? 'pkcs8' : 'spki';
	try {
		const { subtle } = getCrypto();
		const der = await subtle.exportKey(format, key);
		try {
			const rebound = await subtle.importKey(
				format,
				der,
				{ name, hash },
				key.extractable,
				key.usages,
			);
			return successResult(rebound);
		} finally {
			new Uint8Array(der).fill(0);
		}
	} catch (error) {
		rethrowIfInvariant(error);
		return failureResult('provider_failure', 'WebCrypto could not reimport the RSA key');
	}
}
