/** RSA key properties shared across key formats and protocols. @module */

import type { Sha2DigestName } from '#micro509/internal/crypto/digest-names';
import { DIGEST_BYTES, isDigestName } from '#micro509/internal/crypto/digest-names';
import { keyHashName } from '#micro509/internal/crypto/webcrypto';

export const RSA_ALGORITHMS = {
	'pkcs1-v1_5': 'RSASSA-PKCS1-v1_5',
	pss: 'RSA-PSS',
	oaep: 'RSA-OAEP',
} as const;

export function isRsaAlgorithm(name: string): boolean {
	return (
		name === RSA_ALGORITHMS.pss ||
		name === RSA_ALGORITHMS['pkcs1-v1_5'] ||
		name === RSA_ALGORITHMS.oaep
	);
}

function modulusBits(algorithm: KeyAlgorithm): number {
	return 'modulusLength' in algorithm && typeof algorithm.modulusLength === 'number'
		? algorithm.modulusLength
		: 0;
}

/** RFC 8017 §7.1.1 limits OAEP plaintext to k − 2hLen − 2 octets. */
export function rsaOaepCapacity(algorithm: KeyAlgorithm): number {
	const hash = keyHashName(algorithm);
	return isDigestName(hash)
		? Math.ceil(modulusBits(algorithm) / 8) - 2 * DIGEST_BYTES[hash] - 2
		: 0;
}

/**
 * RFC 8017 §9.2 requires 11 octets of padding and framing in addition to
 * DigestInfo. Its prefix is 19 octets for SHA-256, SHA-384 and SHA-512.
 */
export function rsaPkcs1DigestFits(algorithm: KeyAlgorithm, hash: Sha2DigestName): boolean {
	return Math.ceil(modulusBits(algorithm) / 8) >= 11 + 19 + DIGEST_BYTES[hash];
}

/** RFC 8017 §§8.1.1, 9.1.1 use emBits = modBits − 1 and emLen ≥ hLen + sLen + 2. */
export function rsaPssMaxSaltLength(algorithm: KeyAlgorithm, hash: Sha2DigestName): number {
	return Math.ceil((modulusBits(algorithm) - 1) / 8) - DIGEST_BYTES[hash] - 2;
}

/** Exact bit length of a minimally encoded, unsigned, big-endian RSA modulus. */
export function rsaModulusBits(modulus: Uint8Array): number {
	return (modulus.length - 1) * 8 + 32 - Math.clz32(modulus[0] ?? 0);
}

/** Checks the observable RSA exponent constraints in RFC 8017 section 3.1. */
export function validRsaPublicExponent(exponent: Uint8Array, modulus?: Uint8Array): boolean {
	const first = exponent.findIndex((byte) => byte !== 0);
	const last = exponent[exponent.length - 1] ?? 0;
	if (first < 0 || (last & 1) === 0) return false;
	const length = exponent.length - first;
	if (length === 1 && last < 3) return false;
	if (modulus === undefined) return true;
	if (length !== modulus.length) return length < modulus.length;
	for (let i = 0; i < length; i++) {
		const left = exponent[first + i] ?? 0;
		const right = modulus[i] ?? 0;
		if (left !== right) return left < right;
	}
	return false;
}
