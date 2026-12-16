/** WebCrypto signature operations shared by key checks and signed objects. @module */

import {
	ED25519_NAME,
	ecdsaCurveByName,
	ecdsaSignatureBytes,
} from '#micro509/internal/crypto/curve-parameters';
import type { Sha2DigestName } from '#micro509/internal/crypto/digest-names';
import { DIGEST_BYTES, isSha2DigestName } from '#micro509/internal/crypto/digest-names';
import { RSA_ALGORITHMS } from '#micro509/internal/crypto/rsa';
import { keyHashName } from '#micro509/internal/crypto/webcrypto';

type SignatureOperation =
	| { readonly kind: 'unsupported'; readonly message: string }
	| { readonly kind: 'ed25519'; readonly params: Algorithm }
	| {
			readonly kind: 'ecdsa';
			readonly params: EcdsaParams;
			readonly hash: Sha2DigestName;
			readonly rawBytes: number;
	  }
	| { readonly kind: 'pkcs1-v1_5'; readonly params: Algorithm; readonly hash: Sha2DigestName }
	| { readonly kind: 'pss'; readonly params: RsaPssParams; readonly hash: Sha2DigestName };

/** Choose parameters for a WebCrypto sign/verify operation, without building any DER. */
export function signatureOperation(algorithm: KeyAlgorithm): SignatureOperation {
	const { name } = algorithm;
	if (name === ED25519_NAME) return { kind: 'ed25519', params: { name } };
	if (name === 'ECDSA') {
		if (!('namedCurve' in algorithm))
			return { kind: 'unsupported', message: 'ECDSA key is missing namedCurve metadata' };
		const curve = ecdsaCurveByName(algorithm.namedCurve);
		if (curve === undefined)
			return { kind: 'unsupported', message: `Unsupported curve: ${String(algorithm.namedCurve)}` };
		const { hash } = curve;
		return {
			kind: 'ecdsa',
			params: { name, hash },
			hash,
			rawBytes: ecdsaSignatureBytes(curve),
		};
	}
	if (name === RSA_ALGORITHMS.pss || name === RSA_ALGORITHMS['pkcs1-v1_5']) {
		const hash = keyHashName(algorithm);
		if (!isSha2DigestName(hash))
			return { kind: 'unsupported', message: `Unsupported RSA hash: ${hash}` };
		return name === RSA_ALGORITHMS.pss
			? { kind: 'pss', params: { name, saltLength: DIGEST_BYTES[hash] }, hash }
			: { kind: 'pkcs1-v1_5', params: { name }, hash };
	}
	return { kind: 'unsupported', message: `Unsupported signing key algorithm: ${name}` };
}
