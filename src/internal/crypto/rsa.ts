/** RSA key properties shared across key formats and protocols. @module */

export const RSA_ALGORITHMS = {
	'pkcs1-v1_5': 'RSASSA-PKCS1-v1_5',
	pss: 'RSA-PSS',
	oaep: 'RSA-OAEP',
} as const;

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
