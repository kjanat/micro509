/** Check an existing WebCrypto key pair without exporting either key. @module */

import { DIGESTS, sha2ByName } from '#micro509/internal/crypto/digests';
import { RSA_ALGORITHMS } from '#micro509/internal/crypto/rsa';
import { getSignatureAlgorithm } from '#micro509/internal/crypto/signing';
import { getCrypto, keyHashName } from '#micro509/internal/crypto/webcrypto';
import { bytesEqual } from '#micro509/internal/shared/bytes';
import { decryptRsaOaep, encryptRsaOaepOrThrow } from '#micro509/keys/oaep';
import type { ErrorResult, Micro509Error } from '#micro509/result/result';
import { failureResult, rethrowIfInvariant, successResult } from '#micro509/result/result';

/** Distinguish mismatched keys from incompatible parameters or a failed operation. */
export type VerifyKeyPairErrorCode =
	| 'key_mismatch'
	| 'key_type_mismatch'
	| 'key_unsuitable'
	| 'provider_failure';

/** Success means the two keys completed a fresh challenge. */
export type VerifyKeyPairResult =
	| { readonly ok: true; readonly value: true }
	| ErrorResult<
			VerifyKeyPairErrorCode,
			Record<never, never>,
			Micro509Error<VerifyKeyPairErrorCode>
	  >;

/**
 * Check that a public and private key work together before calling {@linkcode wrapKeyPair}.
 * Signs and verifies a random challenge for ECDSA, Ed25519, RSA-PSS and
 * RSASSA-PKCS1-v1_5, or encrypts and decrypts one for RSA-OAEP.
 * Neither key needs to be extractable. RSA keys must use the same scheme and hash.
 */
export async function verifyKeyPair(
	publicKey: CryptoKey,
	privateKey: CryptoKey,
): Promise<VerifyKeyPairResult> {
	if (publicKey.type !== 'public' || privateKey.type !== 'private') {
		return failureResult('key_unsuitable', 'Expected a public key followed by a private key');
	}
	const algorithm = privateKey.algorithm;
	const other = publicKey.algorithm;
	if (
		other.name !== algorithm.name ||
		keyHashName(other) !== keyHashName(algorithm) ||
		('namedCurve' in algorithm &&
			'namedCurve' in other &&
			algorithm.namedCurve !== other.namedCurve)
	) {
		return failureResult('key_type_mismatch', 'The keys use different algorithms or parameters');
	}

	const oaep = algorithm.name === RSA_ALGORITHMS.oaep;
	if (
		!publicKey.usages.includes(oaep ? 'encrypt' : 'verify') ||
		!privateKey.usages.includes(oaep ? 'decrypt' : 'sign')
	) {
		return failureResult('key_unsuitable', 'The keys lack the required usages');
	}

	try {
		const crypto = getCrypto();
		const size = oaep ? Math.min(32, oaepCapacity(other)) : 32;
		if (size <= 0) return failureResult('key_unsuitable', 'RSA-OAEP cannot fit a challenge');
		const challenge = crypto.getRandomValues(new Uint8Array(size));
		let matches: boolean;
		if (oaep) {
			const ciphertext = await encryptRsaOaepOrThrow(publicKey, challenge);
			const result = await decryptRsaOaep(privateKey, ciphertext);
			matches = result.ok && bytesEqual(challenge, result.value);
		} else {
			const profile =
				algorithm.name === RSA_ALGORITHMS.pss ? ({ kind: 'rsa-pss' } as const) : undefined;
			const { signParams } = getSignatureAlgorithm(privateKey, profile);
			const signature = await crypto.subtle.sign(signParams, privateKey, challenge);
			matches = await crypto.subtle.verify(signParams, publicKey, signature, challenge);
		}
		return matches
			? successResult(true as const)
			: failureResult('key_mismatch', 'The public and private keys do not match');
	} catch (error) {
		rethrowIfInvariant(error);
		return failureResult('provider_failure', 'WebCrypto could not check the key pair');
	}
}

/** RFC 8017 §7.1.1 limits the plaintext to k − 2hLen − 2 octets. */
function oaepCapacity(algorithm: KeyAlgorithm): number {
	if (!('modulusLength' in algorithm) || typeof algorithm.modulusLength !== 'number') return 0;
	const hash = keyHashName(algorithm);
	const digest = hash === 'SHA-1' ? DIGESTS[hash] : sha2ByName(hash);
	return digest ? Math.ceil(algorithm.modulusLength / 8) - 2 * digest.bytes - 2 : 0;
}
