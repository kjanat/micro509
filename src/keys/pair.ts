/** Check an existing WebCrypto key pair without exporting either key. @module */

import {
	RSA_ALGORITHMS,
	rsaOaepCapacity,
	rsaPssMaxSaltLength,
} from '#micro509/internal/crypto/rsa';
import { signatureOperation } from '#micro509/internal/crypto/signature-operation';
import { getCrypto, keyHashName } from '#micro509/internal/crypto/webcrypto';
import { bytesEqual } from '#micro509/internal/shared/bytes';
import { decryptOaepBytes, encryptOaepBytes } from '#micro509/keys/oaep';
import type { ErrorResult, Micro509Error } from '#micro509/result/result';
import { failureResult, rethrowIfInvariant, successResult } from '#micro509/result/result';

/** Distinguish mismatched keys from incompatible parameters or a failed operation. */
export type VerifyKeyPairErrorCode =
	| 'decryption_failed'
	| 'key_mismatch'
	| 'key_type_mismatch'
	| 'key_unsuitable'
	| 'provider_failure';

/** Success means the two keys completed a fresh challenge. */
export type VerifyKeyPairResult =
	| { readonly ok: true; readonly value: undefined }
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
 * Success means these keys can perform complementary operations. For an exact
 * SPKI comparison against a certificate, use `matchCertificatePrivateKey`.
 *
 * WebCrypto reports an OAEP decryption rejection as `OperationError`. This
 * maps to `decryption_failed` because a wrong key and an internal failure
 * can produce the same error. Distinct operational errors map to `provider_failure`.
 */
export async function verifyKeyPair(
	publicKey: CryptoKey,
	privateKey: CryptoKey,
): Promise<VerifyKeyPairResult> {
	if (publicKey.type !== 'public' || privateKey.type !== 'private') {
		return failureResult('key_unsuitable', 'Expected a public key followed by a private key');
	}
	const algorithm = privateKey.algorithm;
	const publicAlgorithm = publicKey.algorithm;
	if (
		publicAlgorithm.name !== algorithm.name ||
		keyHashName(publicAlgorithm) !== keyHashName(algorithm) ||
		('namedCurve' in algorithm &&
			'namedCurve' in publicAlgorithm &&
			algorithm.namedCurve !== publicAlgorithm.namedCurve)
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
		if (oaep) {
			const size = Math.min(32, rsaOaepCapacity(publicAlgorithm));
			if (size <= 0) return failureResult('key_unsuitable', 'RSA-OAEP cannot fit a challenge');
			const challenge = crypto.getRandomValues(new Uint8Array(size));
			const ciphertext = await encryptOaepBytes(publicKey, challenge.buffer);
			return checkOaepResponse(challenge, decryptOaepBytes(privateKey, ciphertext));
		}

		const operation = signatureOperation(algorithm);
		if (operation.kind === 'unsupported') return failureResult('key_unsuitable', operation.message);
		let params = operation.params;
		if (operation.kind === 'pss') {
			const max = rsaPssMaxSaltLength(algorithm, operation.digest.bytes);
			if (max < 0) return failureResult('key_unsuitable', 'RSA-PSS cannot fit the digest');
			params = { ...operation.params, saltLength: Math.min(operation.digest.bytes, max) };
		}
		const challenge = crypto.getRandomValues(new Uint8Array(32));
		const signature = await crypto.subtle.sign(params, privateKey, challenge);
		return challengeResult(await crypto.subtle.verify(params, publicKey, signature, challenge));
	} catch (error) {
		return providerFailure(error);
	}
}

/** Only the decryption step can reject a fresh ciphertext for a wrong key. */
export async function checkOaepResponse(
	challenge: Uint8Array,
	response: Promise<ArrayBuffer>,
): Promise<VerifyKeyPairResult> {
	try {
		return challengeResult(bytesEqual(challenge, new Uint8Array(await response)));
	} catch (error) {
		return error instanceof DOMException && error.name === 'OperationError'
			? failureResult(
					'decryption_failed',
					'OAEP decryption failed with a wrong key or a provider error',
				)
			: providerFailure(error);
	}
}

function challengeResult(matches: boolean): VerifyKeyPairResult {
	return matches
		? successResult(undefined)
		: failureResult('key_mismatch', 'The public and private keys did not complete the challenge');
}

function providerFailure(error: unknown): VerifyKeyPairResult {
	rethrowIfInvariant(error);
	return failureResult('provider_failure', 'WebCrypto could not check the key pair');
}
