/** Prime-field curve parameters and membership checks for public affine coordinates. @module */

import { toHex } from '#micro509/internal/asn1/asn1';
import { OIDS } from '#micro509/internal/asn1/oids';
import type { Sha2Digest } from '#micro509/internal/crypto/digests';
import { DIGESTS } from '#micro509/internal/crypto/digests';

/** NIST elliptic curve for ECDSA keys. */
export type EcNamedCurve = 'P-256' | 'P-384' | 'P-521';

interface PrimeEcCurve {
	readonly name: EcNamedCurve;
	readonly oid: string;
	readonly size: number;
	readonly signingDigest: Sha2Digest;
	readonly prime: bigint;
	readonly b: bigint;
}

/** Shared parameters, including those used to decompress SSH public points. */
export const PRIME_EC_CURVES: {
	readonly [Name in EcNamedCurve]: PrimeEcCurve & { readonly name: Name };
} = {
	'P-256': {
		name: 'P-256',
		oid: OIDS.prime256v1,
		size: 32,
		signingDigest: DIGESTS['SHA-256'],
		prime: 2n ** 256n - 2n ** 224n + 2n ** 192n + 2n ** 96n - 1n,
		b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
	},
	'P-384': {
		name: 'P-384',
		oid: OIDS.secp384r1,
		size: 48,
		signingDigest: DIGESTS['SHA-384'],
		prime: 2n ** 384n - 2n ** 128n - 2n ** 96n + 2n ** 32n - 1n,
		b: 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn,
	},
	'P-521': {
		name: 'P-521',
		oid: OIDS.secp521r1,
		size: 66,
		signingDigest: DIGESTS['SHA-512'],
		prime: 2n ** 521n - 1n,
		b: 0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00n,
	},
};
const allCurves = Object.values(PRIME_EC_CURVES);

/** Resolve an exact WebCrypto named curve or JWK crv value. */
export function primeEcByName(name: unknown): PrimeEcCurve | undefined {
	return allCurves.find((curve) => curve.name === name);
}

/** Resolve named-curve parameters from an EC AlgorithmIdentifier. */
export function primeEcByOid(oid: string | undefined): PrimeEcCurve | undefined {
	return allCurves.find((curve) => curve.oid === oid);
}

/** The raw signature concatenates two fixed-width integers. */
export function ecdsaSignatureBytes(curve: PrimeEcCurve): number {
	return 2 * curve.size;
}

/**
 * Checks fixed-width public coordinates before synchronous key selection. These curves have
 * cofactor one; finite field coordinates satisfying the equation represent a valid public point.
 * Signature operations and key import still run through WebCrypto.
 */
export function isPrimeEcPoint(curve: EcNamedCurve, x: Uint8Array, y: Uint8Array): boolean {
	const { size, prime } = PRIME_EC_CURVES[curve];
	if (x.length !== size || y.length !== size) return false;
	const xValue = BigInt(`0x${toHex(x)}`);
	const yValue = BigInt(`0x${toHex(y)}`);
	if (xValue >= prime || yValue >= prime) return false;
	return (yValue * yValue) % prime === primeEcYSquared(curve, xValue);
}

/** Evaluate y² = x³ − 3x + b for an in-range public coordinate, reduced modulo p. */
export function primeEcYSquared(curve: EcNamedCurve, x: bigint): bigint {
	const { prime, b } = PRIME_EC_CURVES[curve];
	return ((((x * x - 3n) * x + b) % prime) + prime) % prime;
}
