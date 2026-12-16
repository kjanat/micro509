/** Select the digest bound to an RSA key. @module */

import { normalizeSha2Digest } from '#micro509/internal/crypto/digest-names';
import { isRsaAlgorithm, RSA_ALGORITHMS } from '#micro509/internal/crypto/rsa';
import { getCrypto, keyHashName } from '#micro509/internal/crypto/webcrypto';
import type { KeyOperationErrorCode } from '#micro509/keys/operation';
import type { ErrorResult, Micro509Error } from '#micro509/result/result';
import { failureResult, rethrowIfInvariant, successResult } from '#micro509/result/result';

/** Why an RSA key could not be rebound to a different digest. */
export type RebindRsaHashErrorCode =
	| Extract<KeyOperationErrorCode, 'key_unsuitable' | 'key_not_extractable' | 'provider_failure'>
	| 'unsupported_hash';

/** A key bound to the requested digest or a typed failure. */
export type RebindRsaHashResult =
	| { readonly ok: true; readonly value: CryptoKey }
	| ErrorResult<
			RebindRsaHashErrorCode,
			Record<never, never>,
			Micro509Error<RebindRsaHashErrorCode>
	  >;

/**
 * Bind an RSA-PSS, RSASSA-PKCS1-v1_5 or RSA-OAEP key to a SHA-2 digest.
 * Use this to correct an import binding. RFC 8017 §§7.1 and 9.1 recommend
 * keeping the hash and mask generation function fixed per OAEP or PSS key.
 *
 * Reimport preserves the key material, scheme and usages. A matching digest
 * returns the original key, even when it cannot be exported. Both peers must
 * agree on the new digest. Keep the original binding to verify earlier
 * signatures or decrypt existing OAEP ciphertext. A longer OAEP digest
 * reduces the plaintext capacity of the same modulus. Use only a digest
 * permitted by the key's certificate and the application protocol.
 */
export async function rebindRsaHash(key: CryptoKey, digest: string): Promise<RebindRsaHashResult> {
	const { name } = key.algorithm;
	if (!isRsaAlgorithm(name)) {
		return failureResult(
			'key_unsuitable',
			'Expected an RSA-PSS, RSASSA-PKCS1-v1_5 or RSA-OAEP key',
		);
	}
	const hash = normalizeSha2Digest(digest);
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
	let exported: Uint8Array<ArrayBuffer> | undefined;
	let rewrapped: Uint8Array<ArrayBuffer> | undefined;
	try {
		const { subtle } = getCrypto();
		exported = new Uint8Array(await subtle.exportKey(format, key));
		const importWithHash = (bytes: Uint8Array<ArrayBuffer>) =>
			subtle.importKey(format, bytes, { name, hash }, true, key.usages);
		try {
			// Current providers export generic RSA. Reimport directly without
			// loading the ASN.1 registry or making another copy of a private key.
			return successResult(await importWithHash(exported));
		} catch (error) {
			// The 2017 WebCrypto Recommendation also has hash-bound exports.
			// Only retry a data rejection, never an operational failure.
			if (
				!(error instanceof DOMException) ||
				error.name !== 'DataError' ||
				name === RSA_ALGORITHMS['pkcs1-v1_5']
			) {
				throw error;
			}

			const { rsaRebindDer } = await import('#micro509/keys/rsa-der');
			rewrapped = rsaRebindDer(exported, format, name);
			if (rewrapped === exported) throw error;
			return successResult(await importWithHash(rewrapped));
		}
	} catch (error) {
		rethrowIfInvariant(error);
		return failureResult('provider_failure', 'WebCrypto could not reimport the RSA key');
	} finally {
		exported?.fill(0);
		if (rewrapped !== exported) rewrapped?.fill(0);
	}
}
