/** Bridge decoded SSH key material to WebCrypto using JWK. @module */

import { PRIME_EC_CURVES, primeEcByName } from '#micro509/internal/crypto/prime-ec';
import { RSA_ALGORITHMS } from '#micro509/internal/crypto/rsa';
import { ED25519 } from '#micro509/internal/crypto/safe-curves';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import { base64Decode } from '#micro509/internal/shared/base64';
import { base64UrlEncode } from '#micro509/internal/shared/base64url';
import type {
	ImportEcKeyInput,
	ImportEd25519KeyInput,
	ImportRsaKeyInput,
} from '#micro509/keys/algorithms';
import { importPrivateJwkOrThrow, importPublicJwkOrThrow } from '#micro509/keys/jwk';
import { rethrowIfInvariant } from '#micro509/result/result';
import type {
	ResolvedImportOptions,
	SshPrivateMaterial,
	SshPublicMaterial,
} from '#micro509/ssh/model';
import { exportFail } from '#micro509/ssh/options';
import { unhandledKey } from '#micro509/ssh/public-blob';
import { bigintToBytes, bytesToBigint, sshFail } from '#micro509/ssh/wire';

function fromBase64Url(value: string): Uint8Array {
	const padded = value.replace(/-/g, '+').replace(/_/g, '/');
	return base64Decode(padded.padEnd(Math.ceil(padded.length / 4) * 4, '='));
}

function publicJwk(material: SshPublicMaterial): JsonWebKey {
	switch (material.kind) {
		case 'rsa':
			return { kty: 'RSA', n: base64UrlEncode(material.n), e: base64UrlEncode(material.e) };
		case 'ecdsa':
			return {
				kty: 'EC',
				crv: material.curve,
				x: base64UrlEncode(material.x),
				y: base64UrlEncode(material.y),
			};
		case 'ed25519':
			return { kty: 'OKP', crv: ED25519.name, x: base64UrlEncode(material.x) };
		default:
			return unhandledKey(material);
	}
}

function privateJwk(material: SshPrivateMaterial): JsonWebKey {
	switch (material.kind) {
		case 'rsa': {
			const d = bytesToBigint(material.d);
			const p = bytesToBigint(material.p);
			const q = bytesToBigint(material.q);
			return {
				...publicJwk(material.pub),
				d: base64UrlEncode(material.d),
				p: base64UrlEncode(material.p),
				q: base64UrlEncode(material.q),
				dp: base64UrlEncode(bigintToBytes(d % (p - 1n))),
				dq: base64UrlEncode(bigintToBytes(d % (q - 1n))),
				qi: base64UrlEncode(material.iqmp),
			};
		}
		case 'ecdsa':
			return {
				...publicJwk(material.pub),
				d: base64UrlEncode(
					bigintToBytes(bytesToBigint(material.d), PRIME_EC_CURVES[material.pub.curve].size),
				),
			};
		case 'ed25519':
			return { ...publicJwk(material.pub), d: base64UrlEncode(material.seed) };
		default:
			return unhandledKey(material);
	}
}

type WebCryptoImportInput = ImportRsaKeyInput | ImportEcKeyInput | ImportEd25519KeyInput;

function importInputFor(
	material: SshPublicMaterial,
	options: ResolvedImportOptions,
): WebCryptoImportInput {
	switch (material.kind) {
		case 'rsa':
			return { kind: 'rsa', scheme: options.rsaScheme, hash: options.rsaHash };
		case 'ecdsa':
			return { kind: 'ecdsa', curve: material.curve };
		case 'ed25519':
			return { kind: 'ed25519' };
		default:
			return unhandledKey(material);
	}
}

function signParams(
	material: SshPublicMaterial,
	options: ResolvedImportOptions,
): AlgorithmIdentifier | RsaPssParams | EcdsaParams {
	switch (material.kind) {
		case 'rsa':
			return options.rsaScheme === 'pss'
				? { name: RSA_ALGORITHMS.pss, saltLength: 32 }
				: { name: RSA_ALGORITHMS['pkcs1-v1_5'] };
		case 'ecdsa':
			return { name: 'ECDSA', hash: PRIME_EC_CURVES[material.curve].signingDigest.name };
		case 'ed25519':
			return { name: ED25519.name };
		default:
			return unhandledKey(material);
	}
}

export async function importPublicMaterial(
	material: SshPublicMaterial,
	options: ResolvedImportOptions,
): Promise<CryptoKey> {
	return await importPublicJwkOrThrow(publicJwk(material), importInputFor(material, options));
}

export async function importPrivateMaterial(
	material: SshPrivateMaterial,
	envelope: SshPublicMaterial,
	options: ResolvedImportOptions,
): Promise<CryptoKey> {
	try {
		return await importPrivateJwkOrThrow(privateJwk(material), importInputFor(envelope, options));
	} catch (error) {
		rethrowIfInvariant(error);
		return sshFail('key_mismatch', 'Private key material is invalid for the embedded public key');
	}
}

export async function assertKeyPairConsistent(
	privateKey: CryptoKey,
	publicKey: CryptoKey,
	material: SshPublicMaterial,
	options: ResolvedImportOptions,
): Promise<void> {
	const { subtle } = getCrypto();
	const challenge = getCrypto().getRandomValues(new Uint8Array(32));
	const params = signParams(material, options);
	const signature = await subtle.sign(params, privateKey, challenge);
	if (!(await subtle.verify(params, publicKey, signature, challenge))) {
		sshFail('key_mismatch', 'Private key does not match the embedded public key');
	}
}

export function jwkBytes(
	jwk: JsonWebKey,
	member: 'n' | 'e' | 'd' | 'p' | 'q' | 'qi' | 'x' | 'y',
): Uint8Array {
	const value = jwk[member];
	if (typeof value !== 'string') {
		throw new Error(`WebCrypto key export lacks JWK member ${member}`);
	}
	return fromBase64Url(value);
}

export function publicMaterialFromJwk(jwk: JsonWebKey, algorithmName: string): SshPublicMaterial {
	if (jwk.kty === 'RSA') {
		return { kind: 'rsa', e: jwkBytes(jwk, 'e'), n: jwkBytes(jwk, 'n') };
	}
	if (jwk.kty === 'OKP' && jwk.crv === ED25519.name && algorithmName === ED25519.name) {
		return { kind: 'ed25519', x: jwkBytes(jwk, 'x') };
	}
	if (jwk.kty === 'EC' && algorithmName === 'ECDSA') {
		const curve = primeEcByName(jwk.crv)?.name;
		if (curve !== undefined) {
			return { kind: 'ecdsa', curve, x: jwkBytes(jwk, 'x'), y: jwkBytes(jwk, 'y') };
		}
	}
	return exportFail(
		'unsupported_algorithm',
		'Only RSA, ECDSA P-256/384/521 and Ed25519 are supported',
	);
}
