/** OpenSSH binary public key material, shared by public lines and private key files. @module */

import { toArrayBuffer } from '#micro509/internal/asn1/asn1';
import { concatBytes } from '#micro509/internal/asn1/der';
import type { EcNamedCurve } from '#micro509/internal/crypto/curve-parameters';
import { PRIME_EC_CURVES, primeEcYSquared } from '#micro509/internal/crypto/prime-ec';
import { rsaModulusBits, validRsaPublicExponent } from '#micro509/internal/crypto/rsa';
import { ED25519 } from '#micro509/internal/crypto/safe-curves';
import { getCrypto, runProviderOperation } from '#micro509/internal/crypto/webcrypto';
import { base64Encode } from '#micro509/internal/shared/base64';
import { bytesEqual } from '#micro509/internal/shared/bytes';
import type {
	ResolvedImportOptions,
	SshKeyAlgorithm,
	SshKeyType,
	SshPublicMaterial,
} from '#micro509/ssh/model';
import { MAX_MPINT_BYTES, MAX_RSA_MODULUS_BITS, MAX_STRING_BYTES } from '#micro509/ssh/options';
import type { SshReader } from '#micro509/ssh/wire';
import {
	bigintToBytes,
	bytesToBigint,
	createSshReader,
	sshFail,
	sshMpint,
	sshString,
	sshTextString,
} from '#micro509/ssh/wire';

const SSH_CURVE_IDENTIFIERS = {
	'P-256': 'nistp256',
	'P-384': 'nistp384',
	'P-521': 'nistp521',
} as const satisfies Record<EcNamedCurve, string>;

export function sshCurveIdentifier(curve: EcNamedCurve): string {
	return SSH_CURVE_IDENTIFIERS[curve];
}

type SshEcdsaKeyType = Exclude<SshKeyType, 'ssh-rsa' | 'ssh-ed25519'>;

function ecdsaKeyType(curve: EcNamedCurve): SshEcdsaKeyType {
	return `ecdsa-sha2-${SSH_CURVE_IDENTIFIERS[curve]}`;
}

const SSH_CURVES = Object.values(PRIME_EC_CURVES).map(({ name }) => ({
	curve: name,
	keyType: ecdsaKeyType(name),
}));

export function asSshKeyType(name: string): SshKeyType | undefined {
	if (name === 'ssh-rsa' || name === 'ssh-ed25519') return name;
	return SSH_CURVES.find(({ keyType }) => keyType === name)?.keyType;
}

export function unhandledKey(value: never): never {
	throw new Error(`Unhandled SSH key: ${String(value)}`);
}

export function keyTypeOf(material: SshPublicMaterial): SshKeyType {
	switch (material.kind) {
		case 'rsa':
			return 'ssh-rsa';
		case 'ed25519':
			return 'ssh-ed25519';
		case 'ecdsa':
			return ecdsaKeyType(material.curve);
		default:
			return unhandledKey(material);
	}
}

export function algorithmOf(material: SshPublicMaterial): SshKeyAlgorithm {
	switch (material.kind) {
		case 'rsa':
			return { kind: 'rsa', modulusBits: rsaModulusBits(material.n) };
		case 'ecdsa':
			return { kind: 'ecdsa', curve: material.curve };
		case 'ed25519':
			return { kind: 'ed25519' };
		default:
			return unhandledKey(material);
	}
}

function modPow(base: bigint, exponent: bigint, modulus: bigint): bigint {
	let result = 1n;
	let factor = base % modulus;
	let remaining = exponent;
	while (remaining > 0n) {
		if ((remaining & 1n) === 1n) {
			result = (result * factor) % modulus;
		}
		factor = (factor * factor) % modulus;
		remaining >>= 1n;
	}
	return result;
}

function decompressPoint(curve: EcNamedCurve, prefix: number, x: Uint8Array): Uint8Array {
	const { prime, size } = PRIME_EC_CURVES[curve];
	const xValue = bytesToBigint(x);
	if (xValue >= prime) {
		return sshFail('malformed', 'ECDSA point coordinate is out of range');
	}
	const rhs = primeEcYSquared(curve, xValue);
	const root = modPow(rhs, (prime + 1n) / 4n, prime);
	if ((root * root) % prime !== rhs) {
		return sshFail('malformed', 'ECDSA point is not on the curve');
	}
	const wantOdd = prefix === 0x03;
	const y = ((root & 1n) === 1n) === wantOdd ? root : prime - root;
	return bigintToBytes(y, size);
}

function readPoint(
	curve: EcNamedCurve,
	point: Uint8Array,
	options: ResolvedImportOptions,
): { readonly x: Uint8Array; readonly y: Uint8Array } {
	const { size } = PRIME_EC_CURVES[curve];
	const prefix = point[0];
	if (prefix === 0x04 && point.length === 1 + 2 * size) {
		return { x: point.subarray(1, 1 + size), y: point.subarray(1 + size) };
	}
	if ((prefix === 0x02 || prefix === 0x03) && point.length === 1 + size) {
		if (!options.acceptCompressedEcPoints) {
			return sshFail('unsupported', 'Compressed ECDSA points need acceptCompressedEcPoints');
		}
		const x = point.subarray(1);
		return { x, y: decompressPoint(curve, prefix, x) };
	}
	return sshFail('malformed', 'ECDSA point encoding is invalid');
}

export function readRsaPublic(
	reader: SshReader,
	order: 'e-n' | 'n-e',
	options: ResolvedImportOptions,
): Extract<SshPublicMaterial, { kind: 'rsa' }> {
	const first = reader.mpint(MAX_MPINT_BYTES);
	const second = reader.mpint(MAX_MPINT_BYTES);
	const [e, n] = order === 'e-n' ? [first, second] : [second, first];
	const bits = rsaModulusBits(n);
	if (bits > MAX_RSA_MODULUS_BITS) {
		return sshFail('limit_exceeded', `RSA modulus of ${bits} bits exceeds ${MAX_RSA_MODULUS_BITS}`);
	}
	if (bits < options.minRsaModulusBits) {
		return sshFail(
			'unsupported',
			`RSA modulus of ${bits} bits is below ${options.minRsaModulusBits}`,
		);
	}
	if (!validRsaPublicExponent(e, n)) {
		return sshFail('malformed', 'RSA public exponent is invalid');
	}
	return { kind: 'rsa', e, n };
}

export function readEcdsaPublic(
	reader: SshReader,
	keyType: SshEcdsaKeyType,
	options: ResolvedImportOptions,
): Extract<SshPublicMaterial, { kind: 'ecdsa' }> {
	const curve = SSH_CURVES.find((entry) => entry.keyType === keyType)?.curve;
	if (curve === undefined || reader.name() !== SSH_CURVE_IDENTIFIERS[curve]) {
		return sshFail('key_mismatch', 'ECDSA curve identifier disagrees with the key type');
	}
	const point = reader.string(MAX_STRING_BYTES);
	return { kind: 'ecdsa', curve, ...readPoint(curve, point, options) };
}

export function readEd25519Public(
	reader: SshReader,
): Extract<SshPublicMaterial, { kind: 'ed25519' }> {
	const x = reader.string(MAX_STRING_BYTES);
	if (x.length !== ED25519.keyBytes) {
		return sshFail('malformed', `Ed25519 public key is not ${ED25519.keyBytes} bytes`);
	}
	return { kind: 'ed25519', x };
}

export function decodePublicBlob(
	blob: Uint8Array,
	options: ResolvedImportOptions,
): SshPublicMaterial {
	const reader = createSshReader(blob);
	const keyType = asSshKeyType(reader.name());
	if (keyType === undefined) {
		return sshFail('unsupported', 'Unsupported SSH key type');
	}
	let material: SshPublicMaterial;
	switch (keyType) {
		case 'ssh-rsa':
			material = readRsaPublic(reader, 'e-n', options);
			break;
		case 'ssh-ed25519':
			material = readEd25519Public(reader);
			break;
		default: {
			material = readEcdsaPublic(reader, keyType, options);
			break;
		}
	}
	if (reader.remaining() !== 0) {
		return sshFail('malformed', 'SSH public key has trailing data');
	}
	return material;
}

export function ecPoint(material: Extract<SshPublicMaterial, { kind: 'ecdsa' }>): Uint8Array {
	return concatBytes([Uint8Array.of(0x04), material.x, material.y]);
}

export function encodePublicBlob(material: SshPublicMaterial): Uint8Array {
	const type = sshTextString(keyTypeOf(material));
	switch (material.kind) {
		case 'rsa':
			return concatBytes([type, sshMpint(material.e), sshMpint(material.n)]);
		case 'ed25519':
			return concatBytes([type, sshString(material.x)]);
		case 'ecdsa':
			return concatBytes([
				type,
				sshTextString(sshCurveIdentifier(material.curve)),
				sshString(ecPoint(material)),
			]);
		default:
			return unhandledKey(material);
	}
}

export function samePublicMaterial(left: SshPublicMaterial, right: SshPublicMaterial): boolean {
	return bytesEqual(encodePublicBlob(left), encodePublicBlob(right));
}

export async function sha256Fingerprint(blob: Uint8Array): Promise<string> {
	const hash = await runProviderOperation('WebCrypto could not fingerprint the SSH key', () =>
		getCrypto().subtle.digest('SHA-256', toArrayBuffer(blob)),
	);
	const digest = new Uint8Array(hash);
	return `SHA256:${base64Encode(digest).replace(/=+$/, '')}`;
}
