/** PKCS#1 RSAPrivateKey import and export via PKCS#8. @module */

import type { DerElement } from '#micro509/internal/asn1/der';
import {
	nullValue,
	objectIdentifier,
	octetString,
	readSequenceChildren,
	sequence,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import type { ImportRsaKeyInput } from '#micro509/keys/algorithms';
import { assertRuntimeImportKind } from '#micro509/keys/algorithms';
import { importPemBytes } from '#micro509/keys/armor';
import type { ImportKeyResult } from '#micro509/keys/import';
import { importAsyncStage, importResult, importStage } from '#micro509/keys/import';
import {
	exportPkcs8Der,
	importPkcs8DerKey,
	parsePkcs8PrivateKey,
} from '#micro509/keys/private/pkcs8';
import { pemEncode } from '#micro509/pem/pem';

/**
 * Export an RSA private key as DER-encoded PKCS#1 RSAPrivateKey.
 *
 * PKCS#1 is the legacy RSA-only format. For algorithm-agnostic export, use
 * {@linkcode exportPkcs8Der}.
 *
 * @throws {Error} If the key is not an RSA key
 *
 * @see {@linkcode importPkcs1Der} for the inverse operation
 * @see {@linkcode exportPkcs1Pem} for PEM output
 */
export async function exportPkcs1Der(privateKey: CryptoKey): Promise<Uint8Array> {
	const pkcs8 = await exportPkcs8Der(privateKey);
	const parsed = parsePkcs8PrivateKey(pkcs8);
	if (parsed.algorithmOid !== OIDS.rsaEncryption) {
		throw new Error('PKCS#1 export requires an RSA private key');
	}
	return parsed.privateKeyDer;
}

/**
 * Export an RSA private key as PEM-encoded PKCS#1 RSAPrivateKey.
 *
 * @throws {Error} If the key is not an RSA key
 *
 * @see {@linkcode importPkcs1Pem} for the inverse operation
 * @see {@linkcode exportEncryptedPkcs1Pem} for password-protected export
 */
export async function exportPkcs1Pem(privateKey: CryptoKey): Promise<string> {
	return pemEncode('RSA PRIVATE KEY', await exportPkcs1Der(privateKey));
}

/**
 * Import an RSA private key from DER-encoded PKCS#1 RSAPrivateKey.
 *
 * PKCS#1 is the legacy RSA-only format. Internally converts to PKCS#8 for import.
 *
 * @see {@linkcode exportPkcs1Der} for the inverse operation
 * @see {@linkcode importPkcs1Pem} for PEM input
 */
export async function importPkcs1DerOrThrow(
	der: Uint8Array,
	algorithm: ImportRsaKeyInput = { kind: 'rsa' },
): Promise<CryptoKey> {
	return await importPkcs1DerKey(der, algorithm, true);
}

export async function importPkcs1DerKey(
	der: Uint8Array,
	algorithm: ImportRsaKeyInput,
	extractable: boolean,
): Promise<CryptoKey> {
	assertRuntimeImportKind(algorithm, true);
	importStage('pkcs1', 'asn1', 'invalid_asn1', () => parsePkcs1PrivateKey(der));
	return await importAsyncStage('pkcs1', 'backend', 'backend_rejected', () =>
		importPkcs8DerKey(wrapPkcs1InPkcs8(der), algorithm, extractable),
	);
}

/**
 * Import an RSA private key from DER-encoded PKCS#1 RSAPrivateKey.
 *
 * @see `importPkcs1DerOrThrow` for the throwing variant
 */
export function importPkcs1Der(
	der: Uint8Array,
	algorithm: ImportRsaKeyInput = { kind: 'rsa' },
): Promise<ImportKeyResult<CryptoKey>> {
	return importResult(() => importPkcs1DerOrThrow(der, algorithm));
}

/**
 * Import an RSA private key from PEM-encoded PKCS#1 RSAPrivateKey.
 *
 * Expects the `-----BEGIN RSA PRIVATE KEY-----` PEM label. PEM decoding and
 * key import failures reject the returned promise.
 *
 * @see {@linkcode exportPkcs1Pem} for the inverse operation
 * @see {@linkcode importEncryptedPkcs1Pem} for encrypted PEM
 */
export async function importPkcs1PemOrThrow(
	pem: string,
	algorithm: ImportRsaKeyInput = { kind: 'rsa' },
): Promise<CryptoKey> {
	const der = importPemBytes('pkcs1', 'RSA PRIVATE KEY', pem);
	return await importPkcs1DerOrThrow(der, algorithm);
}

/**
 * Import an RSA private key from PEM-encoded PKCS#1 RSAPrivateKey.
 *
 * @see `importPkcs1PemOrThrow` for the throwing variant
 */
export function importPkcs1Pem(
	pem: string,
	algorithm: ImportRsaKeyInput = { kind: 'rsa' },
): Promise<ImportKeyResult<CryptoKey>> {
	return importResult(() => importPkcs1PemOrThrow(pem, algorithm));
}

/** Structural check for a PKCS#1 RSAPrivateKey, including optional multiprime fields. */
export function parsePkcs1PrivateKey(der: Uint8Array): void {
	const children = readSequenceChildren(der);
	const version = children[0];
	if (
		version === undefined ||
		version.tag !== 0x02 ||
		version.value.length !== 1 ||
		!children.slice(1, 9).every((child) => child.tag === 0x02)
	) {
		throw new Error('Malformed PKCS#1 private key');
	}
	const versionValue = version.value[0];
	if (versionValue === 0x00 && children.length === 9) {
		return;
	}
	const otherPrimeInfos = children[9];
	if (
		versionValue !== 0x01 ||
		children.length !== 10 ||
		otherPrimeInfos === undefined ||
		!isOtherPrimeInfosShape(der, otherPrimeInfos)
	) {
		throw new Error('Malformed PKCS#1 private key');
	}
}

/** RFC 8017 Appendix A.1.2: OtherPrimeInfos is a non-empty SEQUENCE OF three-INTEGER entries. */
function isOtherPrimeInfosShape(source: Uint8Array, element: DerElement): boolean {
	if (element.tag !== 0x30) {
		return false;
	}
	const otherPrimeInfosDer = source.slice(element.start - element.headerLength, element.end);
	const infos = readSequenceChildren(otherPrimeInfosDer);
	if (infos.length === 0) {
		return false;
	}
	return infos.every((info) => {
		if (info.tag !== 0x30) {
			return false;
		}
		const fields = readSequenceChildren(
			otherPrimeInfosDer.slice(info.start - info.headerLength, info.end),
		);
		return fields.length === 3 && fields.every((field) => field.tag === 0x02);
	});
}

/** Wrap a PKCS#1 RSAPrivateKey in a PKCS#8 PrivateKeyInfo envelope for WebCrypto import. */
function wrapPkcs1InPkcs8(der: Uint8Array): Uint8Array {
	return sequence([
		Uint8Array.of(0x02, 0x01, 0x00),
		sequence([objectIdentifier(OIDS.rsaEncryption), nullValue()]),
		octetString(new Uint8Array(der)),
	]);
}
