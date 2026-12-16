/** Algorithm choices, defaults and WebCrypto descriptors for key generation and import. @module */

import type { AlgorithmIdentifierFields } from '#micro509/internal/asn1/algorithm-identifier';
import { decodeObjectIdentifier } from '#micro509/internal/asn1/asn1';
import { OIDS } from '#micro509/internal/asn1/oids';
import type { EcNamedCurve } from '#micro509/internal/crypto/curve-parameters';
import type { Sha2DigestName } from '#micro509/internal/crypto/digest-names';
import { primeEcByName, primeEcByOid } from '#micro509/internal/crypto/prime-ec';
import { RSA_ALGORITHMS } from '#micro509/internal/crypto/rsa';
import { ED25519 } from '#micro509/internal/crypto/safe-curves';

/** Hash algorithm paired with an RSA key. */
export type RsaHash = Sha2DigestName;

/** RSA signature padding scheme. */
export type RsaSignatureScheme = 'pkcs1-v1_5' | 'pss';

/**
 * RSA padding scheme: a signature scheme, or `'oaep'` for RSA-OAEP encryption
 * keys (usable with {@linkcode encryptRsaOaep} / {@linkcode decryptRsaOaep}).
 */
export type RsaScheme = RsaSignatureScheme | 'oaep';

/** RSA variant of {@linkcode KeyAlgorithmInput}. */
export interface RsaKeyAlgorithmInput {
	/** Discriminant selecting RSA key generation. */
	readonly kind: 'rsa';
	/** RSA modulus size in bits. Defaults to `2048`. */
	readonly modulusLength?: 2048 | 3072 | 4096;
	/** Hash algorithm for the key. Defaults to `'SHA-256'`. */
	readonly hash?: RsaHash;
	/**
	 * Padding scheme. Defaults to `'pkcs1-v1_5'`. Pass `'oaep'` to generate an
	 * RSA-OAEP encryption pair (`encrypt`/`decrypt` usages instead of `sign`/`verify`).
	 */
	readonly scheme?: RsaScheme;
}

/** ECDSA variant of {@linkcode KeyAlgorithmInput}. */
export interface EcKeyAlgorithmInput {
	/** Discriminant selecting ECDSA key generation. */
	readonly kind: 'ecdsa';
	/** NIST curve. Defaults to `'P-256'`. */
	readonly curve?: EcNamedCurve;
}

/** Ed25519 variant of {@linkcode KeyAlgorithmInput}. */
export interface Ed25519KeyAlgorithmInput {
	/** Discriminant selecting Ed25519 key generation. */
	readonly kind: 'ed25519';
}

/** Input for {@linkcode generateKeyPair}. Selects algorithm family and parameters. */
export type KeyAlgorithmInput =
	| RsaKeyAlgorithmInput
	| EcKeyAlgorithmInput
	| Ed25519KeyAlgorithmInput;

/** RSA variant of {@linkcode PublicKeyImportInput} / {@linkcode PrivateKeyImportInput}. */
export type ImportRsaKeyInput = {
	/** Discriminant selecting RSA import. */
	readonly kind: 'rsa';
} & (
	| {
			/** Signature padding scheme. Defaults to `'pkcs1-v1_5'`. */
			readonly scheme?: RsaSignatureScheme;
			/** Signature hash. Defaults to `'SHA-256'`. */
			readonly hash?: RsaHash;
	  }
	| {
			/** Import an encryption key with `encrypt`/`decrypt` usages. */
			readonly scheme: 'oaep';
			/** Hash. Defaults to `'SHA-256'`. Explicit `'SHA-1'` supports legacy OAEP envelopes. */
			readonly hash?: RsaHash | 'SHA-1';
	  }
);

/** ECDSA variant of {@linkcode PublicKeyImportInput} / {@linkcode PrivateKeyImportInput}. */
export interface ImportEcKeyInput {
	/** Discriminant selecting ECDSA import. */
	readonly kind: 'ecdsa';
	/** NIST curve the key belongs to. Required for EC import. */
	readonly curve: EcNamedCurve;
}

/** Ed25519 variant of {@linkcode PublicKeyImportInput} / {@linkcode PrivateKeyImportInput}. */
export interface ImportEd25519KeyInput {
	/** Discriminant selecting Ed25519 import. */
	readonly kind: 'ed25519';
}

/** Algorithm descriptor for public key import functions. */
export type PublicKeyImportInput = ImportRsaKeyInput | ImportEcKeyInput | ImportEd25519KeyInput;

/** Algorithm descriptor for private key import functions. Same shape as {@linkcode PublicKeyImportInput}. */
export type PrivateKeyImportInput = PublicKeyImportInput;

export function assertRuntimeImportKind(
	algorithm: PublicKeyImportInput | undefined,
	privateKey: boolean,
): void {
	if (
		algorithm !== undefined &&
		algorithm.kind !== 'rsa' &&
		algorithm.kind !== 'ecdsa' &&
		algorithm.kind !== 'ed25519'
	) {
		throw new Error(
			`Unhandled ${privateKey ? 'PrivateKeyImportInput' : 'PublicKeyImportInput'} kind: ${String(algorithm)}`,
		);
	}
}

/** Map a {@linkcode KeyAlgorithmInput} to the WebCrypto `generateKey` algorithm parameter. */
export function toGenerateKeyAlgorithm(
	algorithm: KeyAlgorithmInput,
): EcKeyGenParams | RsaHashedKeyGenParams | AlgorithmIdentifier {
	switch (algorithm.kind) {
		case 'rsa':
			return {
				name: rsaAlgorithmName(algorithm.scheme),
				modulusLength: algorithm.modulusLength ?? 2048,
				publicExponent: Uint8Array.of(0x01, 0x00, 0x01),
				hash: algorithm.hash ?? 'SHA-256',
			};
		case 'ecdsa':
			return {
				name: 'ECDSA',
				namedCurve: algorithm.curve ?? 'P-256',
			};
		case 'ed25519':
			return { name: ED25519.name };
		default: {
			const _exhaustive: never = algorithm;
			throw new Error(`Unhandled KeyAlgorithmInput kind: ${String(_exhaustive)}`);
		}
	}
}

/** Map a {@linkcode PublicKeyImportInput} to the WebCrypto `importKey` algorithm parameter. */
export function toImportAlgorithm(
	algorithm: PublicKeyImportInput,
): EcKeyImportParams | RsaHashedImportParams | AlgorithmIdentifier {
	switch (algorithm.kind) {
		case 'rsa':
			return {
				name: rsaAlgorithmName(algorithm.scheme),
				hash: algorithm.hash ?? 'SHA-256',
			};
		case 'ecdsa':
			return {
				name: 'ECDSA',
				namedCurve: algorithm.curve,
			};
		case 'ed25519':
			return { name: ED25519.name };
		default: {
			const _exhaustive: never = algorithm;
			throw new Error(`Unhandled PublicKeyImportInput kind: ${String(_exhaustive)}`);
		}
	}
}

export function curveToOid(curve: EcNamedCurve): string {
	const profile = primeEcByName(curve);
	if (profile === undefined) throw new Error(`Unsupported EC curve: ${curve}`);
	return profile.oid;
}

function rsaAlgorithmName(scheme: RsaScheme | undefined): string {
	return scheme === 'pss' || scheme === 'oaep'
		? RSA_ALGORITHMS[scheme]
		: RSA_ALGORITHMS['pkcs1-v1_5'];
}

/** `true` when the algorithm input selects RSA-OAEP, whose keys carry encrypt/decrypt usages. */
export function isRsaOaepInput(algorithm: KeyAlgorithmInput | PublicKeyImportInput): boolean {
	return algorithm.kind === 'rsa' && algorithm.scheme === 'oaep';
}

/** Key usages for an imported public key: `verify`, or `encrypt` for RSA-OAEP. */
export function publicKeyUsages(algorithm: PublicKeyImportInput): KeyUsage[] {
	return isRsaOaepInput(algorithm) ? ['encrypt'] : ['verify'];
}

/** Key usages for an imported private key: `sign`, or `decrypt` for RSA-OAEP. */
export function privateKeyUsages(algorithm: PrivateKeyImportInput): KeyUsage[] {
	return isRsaOaepInput(algorithm) ? ['decrypt'] : ['sign'];
}

// PKCS#8 and SPKI both bind the key family and its optional parameters.
export interface KeyAlgorithmIdentifier {
	/** OID identifying the algorithm family (e.g. rsaEncryption, ecPublicKey). */
	readonly algorithmOid: string;
	/** Optional algorithm parameter OID (e.g. named curve for EC keys). */
	readonly parametersOid?: string;
	/** Original tag, including non-OID parameter encodings such as NULL. */
	readonly parametersTag?: number;
}

export function keyAlgorithmMetadata({
	oid,
	parameters,
}: AlgorithmIdentifierFields): KeyAlgorithmIdentifier {
	return {
		algorithmOid: oid,
		...(parameters === undefined ? {} : { parametersTag: parameters.tag }),
		...(parameters?.tag === 0x06
			? { parametersOid: decodeObjectIdentifier(parameters.value) }
			: {}),
	};
}

/**
 * Derive the import algorithm from a key envelope's own AlgorithmIdentifier
 * (SPKI `algorithm` or PKCS#8 `privateKeyAlgorithm` — both share the shape).
 *
 * RSA keys default to the `pkcs1-v1_5`/`SHA-256` import parameters (a plain
 * `rsaEncryption` AlgorithmIdentifier does not encode padding scheme or hash);
 * EC keys carry their curve in the DER; Ed25519 is fully determined by its OID.
 */
function inferKeyImportInput(parsed: KeyAlgorithmIdentifier): PublicKeyImportInput {
	switch (parsed.algorithmOid) {
		case OIDS.rsaEncryption:
			if (parsed.parametersTag === undefined || parsed.parametersTag === 0x05) {
				return { kind: 'rsa' };
			}
			break;
		case OIDS.ecPublicKey: {
			const curve =
				parsed.parametersTag === 0x06 && parsed.parametersOid !== undefined
					? primeEcByOid(parsed.parametersOid)?.name
					: undefined;
			if (curve !== undefined) {
				return { kind: 'ecdsa', curve };
			}
			break;
		}
		case ED25519.oid:
			if (parsed.parametersTag === undefined) {
				return { kind: 'ed25519' };
			}
			break;
	}
	throw new Error('Unsupported algorithm');
}

/**
 * SPKI and PKCS#8 carry the same algorithm information. An explicit RSA
 * descriptor also selects padding and hash, which rsaEncryption leaves open.
 */
export function resolveKeyImportInput(
	parsed: KeyAlgorithmIdentifier,
	algorithm: PublicKeyImportInput | undefined,
	container: 'spki' | 'pkcs8',
): PublicKeyImportInput {
	if (algorithm === undefined) return inferKeyImportInput(parsed);
	const label = container === 'spki' ? 'SubjectPublicKeyInfo' : 'PKCS#8 private key';
	switch (algorithm.kind) {
		case 'rsa':
			if (
				parsed.algorithmOid === OIDS.rsaEncryption &&
				(parsed.parametersTag === undefined || parsed.parametersTag === 0x05)
			) {
				return algorithm;
			}
			break;
		case 'ecdsa':
			if (
				parsed.algorithmOid === OIDS.ecPublicKey &&
				parsed.parametersTag === 0x06 &&
				parsed.parametersOid === curveToOid(algorithm.curve)
			) {
				return algorithm;
			}
			break;
		case 'ed25519':
			if (parsed.algorithmOid === ED25519.oid && parsed.parametersTag === undefined) {
				return algorithm;
			}
			break;
		default: {
			const _exhaustive: never = algorithm;
			const type = container === 'spki' ? 'PublicKeyImportInput' : 'PrivateKeyImportInput';
			throw new Error(`Unhandled ${type} kind: ${String(_exhaustive)}`);
		}
	}
	throw new Error(`${label} algorithm does not match requested import algorithm`);
}
