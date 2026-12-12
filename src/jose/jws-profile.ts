/** JWS algorithm admission, key suitability and wire profiles shared with JWK selection. @module */

import type { Sha2Digest } from '#micro509/internal/crypto/digests';
import { DIGESTS } from '#micro509/internal/crypto/digests';
import { ML_DSA } from '#micro509/internal/crypto/ml-dsa';
import { RSA_ALGORITHMS, validRsaPublicExponent } from '#micro509/internal/crypto/rsa';
import { keyHashName } from '#micro509/internal/crypto/webcrypto';
import type { JoseResult } from '#micro509/jose/errors';
import { joseFailure } from '#micro509/jose/errors';
import { RSA_JWA } from '#micro509/jose/jwa';
import { successResult } from '#micro509/result/result';

/** ML-DSA parameter sets recognized in JWS and AKP keys. */
export type MlDsaAlgorithm = 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';

// RFC 9964 §§4–5. JOSE uses pure ML-DSA with an empty context, without an ASN.1 wrapper.
const ML_DSA_ALGORITHMS: readonly MlDsaAlgorithm[] = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];

/** Whether the exact, case-sensitive algorithm identifies an implemented ML-DSA profile. */
export function isMlDsaAlgorithm(algorithm: string): algorithm is MlDsaAlgorithm {
	return ML_DSA_ALGORITHMS.some((name) => name === algorithm);
}

/** Signature algorithms this module signs and verifies when available in WebCrypto. */
export type JwsAlgorithm = 'RS256' | 'RS384' | 'RS512' | 'ES256' | 'ES384' | MlDsaAlgorithm;

/** Every {@linkcode JwsAlgorithm}. */
export const JWS_ALGORITHMS: readonly JwsAlgorithm[] = [
	'RS256',
	'RS384',
	'RS512',
	'ES256',
	'ES384',
	...ML_DSA_ALGORITHMS,
];

/** Smallest RSA modulus RS256 accepts (RFC 7518 §3.3). */
export const MIN_RS256_MODULUS_BITS = 2048;

/** Smallest RSA modulus accepted by any implemented RSA JWS algorithm (RFC 7518 §3.3). */
export const MIN_JWS_RSA_MODULUS_BITS: number = MIN_RS256_MODULUS_BITS;

export type JwsAlgorithmProfile =
	| { readonly kind: 'akp'; readonly publicKeyBytes: number; readonly signatureBytes: number }
	| {
			readonly kind: 'rsa';
			readonly scheme: 'pkcs1-v1_5';
			readonly hash: Sha2Digest['name'];
			readonly oid: string;
	  }
	| { readonly kind: 'ec'; readonly curve: 'P-256' | 'P-384'; readonly oid: string };

const EC_PROFILES = {
	ES256: { kind: 'ec', curve: 'P-256', oid: DIGESTS['SHA-256'].ecdsaOid },
	ES384: { kind: 'ec', curve: 'P-384', oid: DIGESTS['SHA-384'].ecdsaOid },
} as const;

/** The exact key and signature profile for an admitted JWS algorithm. */
export function jwsAlgorithmProfile(algorithm: JwsAlgorithm): JwsAlgorithmProfile {
	if (isMlDsaAlgorithm(algorithm)) return { kind: 'akp', ...ML_DSA[algorithm] };
	// RFC 7518 pins both the curve and the hash, independently of other signers' defaults.
	if (algorithm === 'ES256' || algorithm === 'ES384') return EC_PROFILES[algorithm];
	const { scheme, hash } = RSA_JWA[algorithm];
	return { kind: 'rsa', scheme, hash, oid: DIGESTS[hash].rsaOid };
}

/** Checks key suitability and returns the signature width only when it depends on the RSA key. */
export function checkJwsVerificationKey(
	key: CryptoKey,
	algorithm: JwsAlgorithm,
): JoseResult<number | undefined, 'key_unsuitable'> {
	return checkJwsKey(key, algorithm, 'public');
}

export function checkJwsKey(
	key: CryptoKey,
	algorithm: JwsAlgorithm,
	type: 'public' | 'private',
): JoseResult<number | undefined, 'key_unsuitable'> {
	try {
		return inspectJwsKey(key, algorithm, type);
	} catch {
		return joseFailure('key_unsuitable', 'The key cannot be inspected');
	}
}

function inspectJwsKey(
	key: CryptoKey,
	algorithm: JwsAlgorithm,
	type: 'public' | 'private',
): JoseResult<number | undefined, 'key_unsuitable'> {
	const profile = jwsAlgorithmProfile(algorithm);
	const usage = type === 'public' ? 'verify' : 'sign';
	if (key.type !== type || !key.usages.includes(usage)) {
		return joseFailure('key_unsuitable', `${algorithm} needs a ${type} key with ${usage} usage`);
	}
	const keyAlgorithm = key.algorithm;
	if (profile.kind === 'akp') {
		return keyAlgorithm.name === algorithm
			? successResult(undefined)
			: joseFailure('key_unsuitable', `${algorithm} needs a matching ML-DSA key`);
	}
	if (profile.kind === 'ec') {
		if (
			keyAlgorithm.name !== 'ECDSA' ||
			!('namedCurve' in keyAlgorithm) ||
			keyAlgorithm.namedCurve !== profile.curve
		) {
			return joseFailure('key_unsuitable', `${algorithm} needs an ECDSA ${profile.curve} key`);
		}
		return successResult(undefined);
	}
	if (
		keyAlgorithm.name !== RSA_ALGORITHMS[profile.scheme] ||
		keyHashName(keyAlgorithm) !== profile.hash
	) {
		return joseFailure(
			'key_unsuitable',
			`${algorithm} needs an ${RSA_ALGORITHMS[profile.scheme]} ${profile.hash} key`,
		);
	}
	if (
		!('modulusLength' in keyAlgorithm) ||
		typeof keyAlgorithm.modulusLength !== 'number' ||
		keyAlgorithm.modulusLength < MIN_JWS_RSA_MODULUS_BITS
	) {
		return joseFailure(
			'key_unsuitable',
			`${algorithm} needs an RSA modulus of at least ${MIN_JWS_RSA_MODULUS_BITS} bits`,
		);
	}
	if (
		!('publicExponent' in keyAlgorithm) ||
		!(keyAlgorithm.publicExponent instanceof Uint8Array) ||
		!validRsaPublicExponent(keyAlgorithm.publicExponent)
	) {
		return joseFailure(
			'key_unsuitable',
			`${algorithm} needs a valid odd RSA public exponent of at least 3`,
		);
	}
	return successResult(Math.ceil(keyAlgorithm.modulusLength / 8));
}
