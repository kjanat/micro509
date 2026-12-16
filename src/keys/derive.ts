/** Derive the public half of an extractable private key using its JWK components. @module */

import { ED25519_NAME } from '#micro509/internal/crypto/curve-parameters';
import { isRsaAlgorithm, RSA_ALGORITHMS } from '#micro509/internal/crypto/rsa';
import { getCrypto, runProviderOperation } from '#micro509/internal/crypto/webcrypto';
import { exportSpkiDer } from '#micro509/keys/spki';
import { throwMicro509Error } from '#micro509/result/result';

/** Project a private key to the provider's canonical public SPKI encoding. */
export async function deriveSpkiDer(privateKey: CryptoKey): Promise<Uint8Array> {
	const publicKey = await derivePublicKey(privateKey);
	return runProviderOperation('WebCrypto could not export the derived SPKI', () =>
		exportSpkiDer(publicKey),
	);
}

/**
 * Derive the matching public key from an imported (or generated) private key.
 *
 * The `import*` functions that read a PKCS#8 / PKCS#1 / SEC 1 / JWK private key
 * return a bare `CryptoKey` with only `sign` (or, for RSA-OAEP, `decrypt`)
 * usage — there is no accompanying public handle. This bridges that gap: it
 * exports the private key's JWK, strips the private components, and re-imports
 * the public half with `verify` (RSA-OAEP: `encrypt`) usage, so callers can go
 * straight to {@linkcode exportSpkiDer} / {@linkcode exportSpkiPem} (e.g. to
 * rebuild a self-signed cert or distribute the public key when only the
 * private key is on disk).
 *
 * Supports RSA (`n`/`e`), ECDSA (`x`/`y`), and Ed25519 (`x`). The derived key
 * inherits the private key's algorithm parameters (hash, curve). When the
 * private key cannot be exported, supply a public key to {@linkcode verifyKeyPair}
 * to test the pair without deriving a key.
 *
 * @param privateKey - An extractable private `CryptoKey`
 * @returns Extractable public `CryptoKey` with `verify` (RSA-OAEP: `encrypt`) usage
 *
 * @throws {ResultError} With `key_unsuitable` for the wrong key role,
 * `key_not_extractable` for a protected key, `unsupported_algorithm` for an
 * unsupported key type or `provider_failure` if WebCrypto cannot derive the key.
 *
 * @example
 * ```ts
 * const privateKey = await importPkcs8PemOrThrow(pem, { kind: 'ecdsa', curve: 'P-256' });
 * const publicKey = await derivePublicKey(privateKey);
 * const spkiPem = await exportSpkiPem(publicKey);
 * ```
 *
 * @see {@linkcode exportSpkiDer} for exporting the derived key
 */
export async function derivePublicKey(privateKey: CryptoKey): Promise<CryptoKey> {
	if (privateKey.type !== 'private') {
		throwMicro509Error('key_unsuitable', 'derivePublicKey requires a private CryptoKey');
	}
	if (!privateKey.extractable) {
		throwMicro509Error(
			'key_not_extractable',
			'Cannot derive public key from a non-extractable private key',
		);
	}

	const { name } = privateKey.algorithm;
	if (name !== 'ECDSA' && name !== ED25519_NAME && !isRsaAlgorithm(name)) {
		throwMicro509Error('unsupported_algorithm', 'Cannot derive a public key for this algorithm');
	}
	const usage = name === RSA_ALGORITHMS.oaep ? 'encrypt' : 'verify';
	return await runProviderOperation('WebCrypto could not derive the public key', async () => {
		const { subtle } = getCrypto();
		const privateJwk = await subtle.exportKey('jwk', privateKey);
		const publicJwk = toPublicJwk(privateJwk, usage);
		return subtle.importKey('jwk', publicJwk, privateKey.algorithm, true, [usage]);
	});
}

/** Project a private JWK onto its public-only members, discarding private key material. */
function toPublicJwk(jwk: JsonWebKey, usage: KeyUsage): JsonWebKey {
	if (jwk.kty !== 'RSA' && jwk.kty !== 'EC' && jwk.kty !== 'OKP') {
		throw new Error(`Cannot derive public key: unsupported JWK key type ${String(jwk.kty)}`);
	}
	const publicJwk: JsonWebKey = { ...jwk };
	// Strip every private component: RSA (d, p, q, dp, dq, qi, oth), EC/OKP (d).
	for (const field of ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'] as const) {
		delete publicJwk[field];
	}
	publicJwk.key_ops = [usage];
	publicJwk.ext = true;
	return publicJwk;
}
