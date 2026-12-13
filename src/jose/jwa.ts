/** JWA bindings shared by RSA JWK import and JOSE. JWS and JWE own their allowlists. @module */

export const RSA_JWA = {
	RS256: { scheme: 'pkcs1-v1_5', hash: 'SHA-256' },
	RS384: { scheme: 'pkcs1-v1_5', hash: 'SHA-384' },
	RS512: { scheme: 'pkcs1-v1_5', hash: 'SHA-512' },
	PS256: { scheme: 'pss', hash: 'SHA-256' },
	PS384: { scheme: 'pss', hash: 'SHA-384' },
	PS512: { scheme: 'pss', hash: 'SHA-512' },
	'RSA-OAEP-256': { scheme: 'oaep', hash: 'SHA-256' },
	'RSA-OAEP-384': { scheme: 'oaep', hash: 'SHA-384' },
	'RSA-OAEP-512': { scheme: 'oaep', hash: 'SHA-512' },
} as const;

/** Legacy RSA-OAEP with SHA-1 requires explicit key import options. */
export function isRsaJwkAlgorithm(alg: string): alg is keyof typeof RSA_JWA {
	return typeof alg === 'string' && Object.hasOwn(RSA_JWA, alg);
}
