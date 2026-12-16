/**
 * Signing helpers that map WebCrypto keys and signature profiles to on-wire
 * `AlgorithmIdentifier` values. Used by certificate and CSR builders.
 *
 * @module
 */

import { nullValue, objectIdentifier, sequence } from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import type { Sha2DigestName } from '#micro509/internal/crypto/digest-names';
import { DIGESTS } from '#micro509/internal/crypto/digests';
import { ecdsaSignatureToDer } from '#micro509/internal/crypto/ecdsa';
import { encodeRsaPssParameters, rsaPssParametersForHash } from '#micro509/internal/crypto/rsa-pss';
import { ED25519 } from '#micro509/internal/crypto/safe-curves';
import { signatureOperation } from '#micro509/internal/crypto/signature-operation';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';

/**
 * Controls how the signature algorithm is chosen.
 *
 * `'auto'` (default) infers the algorithm from the key. `'rsa-pss'` forces RSA-PSS
 * padding and requires an RSA-PSS private key.
 */
export type SignatureProfileInput =
	| {
			/** Infer the signature algorithm from the private key. */
			readonly kind?: 'auto';
	  }
	| {
			/** Force RSA-PSS padding. */
			readonly kind: 'rsa-pss';
			/** Salt length in bytes. Must match the key's hash digest size. */
			readonly saltLength?: 32 | 48 | 64;
	  };

/** Resolved signature algorithm: the OID/parameters for DER encoding and the WebCrypto sign params. */
export interface SignatureAlgorithmIdentifier {
	/** Hash selected for RSA or ECDSA. Ed25519 has no separate hash parameter. */
	readonly hash?: Sha2DigestName;
	/** ASN.1 OID of the signature algorithm (e.g. sha256WithRSAEncryption). */
	readonly algorithmOid: string;
	/** DER-encoded algorithm parameters, if the algorithm requires them (e.g. RSA-PSS). */
	readonly parameters?: Uint8Array;
	/** WebCrypto `sign()` algorithm parameter. */
	readonly signParams: Algorithm | EcdsaParams | RsaPssParams;
	/** When set, the raw ECDSA signature is this many bytes and must be DER-converted. */
	readonly ecdsaRawSignatureBytes?: number;
}

/** Resolve a private key and optional profile into a {@linkcode SignatureAlgorithmIdentifier}. */
export function getSignatureAlgorithm(
	privateKey: CryptoKey,
	profile: SignatureProfileInput = {},
): SignatureAlgorithmIdentifier {
	const operation = signatureOperation(privateKey.algorithm);
	if (operation.kind === 'unsupported') throw new Error(operation.message);
	const signParams = operation.params;
	if (profile.kind === 'rsa-pss' && operation.kind !== 'pss') {
		throw new Error('RSA-PSS signature profile requires an RSA-PSS private key');
	}
	switch (operation.kind) {
		case 'ed25519':
			return { algorithmOid: ED25519.oid, signParams };
		case 'ecdsa':
			return {
				algorithmOid: DIGESTS[operation.hash].ecdsaOid,
				hash: operation.hash,
				signParams,
				ecdsaRawSignatureBytes: operation.rawBytes,
			};
		case 'pkcs1-v1_5':
			return {
				algorithmOid: DIGESTS[operation.hash].rsaOid,
				hash: operation.hash,
				parameters: nullValue(),
				signParams,
			};
		case 'pss': {
			if (profile.kind !== 'rsa-pss') {
				throw new Error('RSA-PSS signing requires an explicit signature profile');
			}
			const hash = operation.hash;
			const parameters = rsaPssParametersForHash(hash);
			if (profile.saltLength !== undefined && profile.saltLength !== parameters.saltLength) {
				throw new Error(
					`Unsupported RSA-PSS saltLength ${profile.saltLength} for ${hash}; expected ${parameters.saltLength}`,
				);
			}
			return {
				algorithmOid: OIDS.rsassaPss,
				hash,
				parameters: encodeRsaPssParameters(parameters),
				signParams,
			};
		}
	}
}

/** DER-encode a {@linkcode SignatureAlgorithmIdentifier} as an ASN.1 `AlgorithmIdentifier` SEQUENCE. */
export function encodeAlgorithmIdentifier(input: SignatureAlgorithmIdentifier): Uint8Array {
	const parts = [objectIdentifier(input.algorithmOid)];
	if (input.parameters !== undefined) {
		parts.push(input.parameters);
	}
	return sequence(parts);
}

/** Sign `data` and return a DER-encoded signature. ECDSA raw signatures are auto-converted to DER. */
export async function signBytes(
	privateKey: CryptoKey,
	algorithm: SignatureAlgorithmIdentifier,
	data: Uint8Array,
): Promise<Uint8Array> {
	const view = new Uint8Array(data);
	const signature = new Uint8Array(
		await getCrypto().subtle.sign(algorithm.signParams, privateKey, view),
	);
	if (algorithm.ecdsaRawSignatureBytes !== undefined) {
		return ecdsaSignatureToDer(signature, algorithm.ecdsaRawSignatureBytes);
	}
	return signature;
}
