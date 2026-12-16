/** WebCrypto signature operations shared by key checks and signed objects. @module */

import type { Sha2Digest } from '#micro509/internal/crypto/digests';
import { sha2ByName } from '#micro509/internal/crypto/digests';
import { ecdsaSignatureBytes, primeEcByName } from '#micro509/internal/crypto/prime-ec';
import { RSA_ALGORITHMS } from '#micro509/internal/crypto/rsa';
import { ED25519 } from '#micro509/internal/crypto/safe-curves';
import { keyHashName } from '#micro509/internal/crypto/webcrypto';

type SignatureOperation =
	| { readonly kind: 'unsupported'; readonly message: string }
	| { readonly kind: 'ed25519'; readonly params: Algorithm }
	| {
			readonly kind: 'ecdsa';
			readonly params: EcdsaParams;
			readonly digest: Sha2Digest;
			readonly rawBytes: number;
	  }
	| { readonly kind: 'pkcs1-v1_5'; readonly params: Algorithm; readonly digest: Sha2Digest }
	| { readonly kind: 'pss'; readonly params: RsaPssParams; readonly digest: Sha2Digest };

/** Choose parameters for a WebCrypto sign/verify operation, without building any DER. */
export function signatureOperation(algorithm: KeyAlgorithm): SignatureOperation {
	const { name } = algorithm;
	if (name === ED25519.name) return { kind: 'ed25519', params: { name } };
	if (name === 'ECDSA') {
		if (!('namedCurve' in algorithm))
			return { kind: 'unsupported', message: 'ECDSA key is missing namedCurve metadata' };
		const curve = primeEcByName(algorithm.namedCurve);
		if (curve === undefined)
			return { kind: 'unsupported', message: `Unsupported curve: ${String(algorithm.namedCurve)}` };
		const digest = curve.signingDigest;
		return {
			kind: 'ecdsa',
			params: { name, hash: digest.name },
			digest,
			rawBytes: ecdsaSignatureBytes(curve),
		};
	}
	if (name === RSA_ALGORITHMS.pss || name === RSA_ALGORITHMS['pkcs1-v1_5']) {
		const hash = keyHashName(algorithm);
		const digest = sha2ByName(hash);
		if (digest === undefined)
			return { kind: 'unsupported', message: `Unsupported RSA hash: ${hash}` };
		return name === RSA_ALGORITHMS.pss
			? { kind: 'pss', params: { name, saltLength: digest.bytes }, digest }
			: { kind: 'pkcs1-v1_5', params: { name }, digest };
	}
	return { kind: 'unsupported', message: `Unsupported signing key algorithm: ${name}` };
}
