/**
 * Signing helpers that map WebCrypto keys and signature profiles to on-wire
 * `AlgorithmIdentifier` values. Used by certificate and CSR builders.
 *
 * @module
 */

import { nullValue, objectIdentifier, sequence } from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import type { Sha2Digest } from '#micro509/internal/crypto/digests';
import { sha2ByName } from '#micro509/internal/crypto/digests';
import { ecdsaSignatureToDer } from '#micro509/internal/crypto/ecdsa';
import { ecdsaSignatureBytes, primeEcByName } from '#micro509/internal/crypto/prime-ec';
import { RSA_ALGORITHMS } from '#micro509/internal/crypto/rsa';
import { encodeRsaPssParameters, rsaPssParametersForHash } from '#micro509/internal/crypto/rsa-pss';
import { ED25519 } from '#micro509/internal/crypto/safe-curves';
import { getCrypto, keyHashName } from '#micro509/internal/crypto/webcrypto';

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
	readonly hash?: Sha2Digest['name'];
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
	const algorithm = privateKey.algorithm;
	if (profile.kind === 'rsa-pss') {
		return getRsaPssSignatureAlgorithm(privateKey, profile.saltLength);
	}
	if (algorithm.name === RSA_ALGORITHMS['pkcs1-v1_5']) {
		const digest = rsaSigningDigest(algorithm, 'RSA');
		return {
			algorithmOid: digest.rsaOid,
			hash: digest.name,
			parameters: nullValue(),
			signParams: { name: RSA_ALGORITHMS['pkcs1-v1_5'] },
		};
	}

	if (algorithm.name === RSA_ALGORITHMS.pss) {
		throw new Error('RSA-PSS signing requires an explicit signature profile');
	}

	if (algorithm.name === 'ECDSA') {
		if (!('namedCurve' in algorithm)) {
			throw new Error('ECDSA key is missing namedCurve metadata');
		}
		const curve = primeEcByName(algorithm.namedCurve);
		if (curve === undefined) throw new Error(`Unsupported curve: ${String(algorithm.namedCurve)}`);
		const digest = curve.signingDigest;
		return {
			algorithmOid: digest.ecdsaOid,
			hash: digest.name,
			signParams: { name: 'ECDSA', hash: digest.name },
			ecdsaRawSignatureBytes: ecdsaSignatureBytes(curve),
		};
	}

	if (algorithm.name === ED25519.name) {
		return {
			algorithmOid: ED25519.oid,
			signParams: { name: ED25519.name },
		};
	}

	throw new Error(`Unsupported signing key algorithm: ${algorithm.name}`);
}

/** Build an RSA-PSS {@linkcode SignatureAlgorithmIdentifier} from an RSA-PSS private key. */
function getRsaPssSignatureAlgorithm(
	privateKey: CryptoKey,
	saltLength: number | undefined,
): SignatureAlgorithmIdentifier {
	const algorithm = privateKey.algorithm;
	if (algorithm.name !== RSA_ALGORITHMS.pss) {
		throw new Error('RSA-PSS signature profile requires an RSA-PSS private key');
	}
	const hash = rsaSigningDigest(algorithm, 'RSA-PSS').name;
	const parameters = rsaPssParametersForHash(hash);
	if (saltLength !== undefined && saltLength !== parameters.saltLength) {
		throw new Error(
			`Unsupported RSA-PSS saltLength ${saltLength} for ${hash}; expected ${parameters.saltLength}`,
		);
	}
	return {
		algorithmOid: OIDS.rsassaPss,
		hash,
		parameters: encodeRsaPssParameters(parameters),
		signParams: {
			name: RSA_ALGORITHMS.pss,
			saltLength: parameters.saltLength,
		},
	};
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

function rsaSigningDigest(algorithm: KeyAlgorithm, scheme: 'RSA' | 'RSA-PSS'): Sha2Digest {
	const hash = keyHashName(algorithm);
	if (hash === undefined) throw new Error(`${scheme} key is missing hash metadata`);
	const digest = sha2ByName(hash);
	if (digest === undefined) throw new Error(`Unsupported RSA hash: ${hash}`);
	return digest;
}
