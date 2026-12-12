/** Fixed-width public keys and signatures for the FIPS 204 parameter sets. @module */

export const ML_DSA = {
	'ML-DSA-44': { publicKeyBytes: 1312, signatureBytes: 2420 },
	'ML-DSA-65': { publicKeyBytes: 1952, signatureBytes: 3309 },
	'ML-DSA-87': { publicKeyBytes: 2592, signatureBytes: 4627 },
} as const;
