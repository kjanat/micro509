/** WebCrypto key generation and key pair export methods. @module */

import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import { base64Encode } from '#micro509/internal/shared/base64';
import type { KeyAlgorithmInput } from '#micro509/keys/algorithms';
import { isRsaOaepInput, toGenerateKeyAlgorithm } from '#micro509/keys/algorithms';
import { exportPkcs8Der } from '#micro509/keys/private/pkcs8';
import { exportSpkiDer } from '#micro509/keys/spki';
import { pemEncode } from '#micro509/pem/pem';

/** Key pair with convenience export helpers. Returned by {@linkcode generateKeyPair} and {@linkcode wrapKeyPair}. */
export interface KeyPairMaterial {
	/** The WebCrypto public key. */
	readonly publicKey: CryptoKey;
	/** The WebCrypto private key. */
	readonly privateKey: CryptoKey;
	/** Export the public key as DER-encoded SubjectPublicKeyInfo. */
	exportSpkiDer(): Promise<Uint8Array>;
	/** Export the public key as PEM-encoded SubjectPublicKeyInfo. */
	exportSpkiPem(): Promise<string>;
	/** Export the private key as DER-encoded PKCS#8 PrivateKeyInfo. */
	exportPkcs8Der(): Promise<Uint8Array>;
	/** Export the private key as PEM-encoded PKCS#8 PrivateKeyInfo. */
	exportPkcs8Pem(): Promise<string>;
	/** Export the public key as a JSON Web Key. */
	exportPublicJwk(): Promise<JsonWebKey>;
	/** Export the private key as a JSON Web Key. */
	exportPrivateJwk(): Promise<JsonWebKey>;
}

/**
 * Generate an asymmetric key pair for signing and verification, or — with
 * `{ kind: 'rsa', scheme: 'oaep' }` — for RSA-OAEP encryption and decryption.
 *
 * @example
 * ```ts
 * const ecKeys = await generateKeyPair({ kind: 'ecdsa', curve: 'P-384' });
 * const rsaKeys = await generateKeyPair({ kind: 'rsa', modulusLength: 4096 });
 * const edKeys = await generateKeyPair({ kind: 'ed25519' });
 * const oaepKeys = await generateKeyPair({ kind: 'rsa', scheme: 'oaep' });
 *
 * // Default: ECDSA P-256
 * const keys = await generateKeyPair();
 * const pem = await keys.exportPkcs8Pem();
 * ```
 */
export async function generateKeyPair(
	algorithm: KeyAlgorithmInput = { kind: 'ecdsa', curve: 'P-256' },
): Promise<KeyPairMaterial> {
	const subtle = getCrypto().subtle;
	const usages: KeyUsage[] = isRsaOaepInput(algorithm)
		? ['encrypt', 'decrypt']
		: ['sign', 'verify'];
	const generated = await subtle.generateKey(toGenerateKeyAlgorithm(algorithm), true, usages);

	if (!('publicKey' in generated) || !('privateKey' in generated)) {
		throw new Error('Expected an asymmetric key pair');
	}

	return wrapKeyPair(generated.publicKey, generated.privateKey);
}

/**
 * Give existing WebCrypto keys the same export helpers as {@linkcode generateKeyPair}.
 *
 * This only attaches export methods. Each key keeps its original `extractable`
 * flag. If the keys came from separate sources, call {@linkcode verifyKeyPair}
 * first to check that they work together.
 *
 * @example
 * ```ts
 * const privateKey = await importPrivateKeyPemOrThrow(pem);
 * const publicKey = await derivePublicKey(privateKey);
 * const keys = wrapKeyPair(publicKey, privateKey);
 * ```
 */
export function wrapKeyPair(publicKey: CryptoKey, privateKey: CryptoKey): KeyPairMaterial {
	return {
		publicKey,
		privateKey,
		exportSpkiDer() {
			return exportSpkiDer(publicKey);
		},
		async exportSpkiPem() {
			return pemEncode('PUBLIC KEY', await this.exportSpkiDer());
		},
		exportPkcs8Der() {
			return exportPkcs8Der(privateKey);
		},
		async exportPkcs8Pem() {
			return pemEncode('PRIVATE KEY', await this.exportPkcs8Der());
		},
		exportPublicJwk() {
			return getCrypto().subtle.exportKey('jwk', publicKey);
		},
		exportPrivateJwk() {
			return getCrypto().subtle.exportKey('jwk', privateKey);
		},
	};
}

/**
 * Export a key as raw base64 (no PEM headers).
 *
 * Returns SPKI-encoded base64 for public keys, PKCS#8-encoded base64 for private keys.
 * Useful for compact storage or transmission where PEM overhead is undesirable.
 *
 * @throws {Error} If the key is a symmetric/secret key
 *
 * @see {@linkcode importSpkiBase64} for public key import
 * @see {@linkcode importPkcs8Base64} for private key import
 */
export async function exportBinaryBase64(key: CryptoKey): Promise<string> {
	if (key.type === 'public') {
		return base64Encode(await exportSpkiDer(key));
	}
	if (key.type === 'private') {
		return base64Encode(await exportPkcs8Der(key));
	}
	throw new Error('Cannot export secret/symmetric CryptoKey');
}
