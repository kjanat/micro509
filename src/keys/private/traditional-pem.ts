/** OpenSSL traditional PEM encryption for PKCS#1 and SEC 1 private keys. @module */

import { hexToBytes, toArrayBuffer, toHex } from '#micro509/internal/asn1/asn1';
import type { AesCbcCipher, AesCbcProfile } from '#micro509/internal/crypto/aes-cbc';
import { AES_BLOCK_BYTES, aesCbcByName } from '#micro509/internal/crypto/aes-cbc';
import { md5 } from '#micro509/internal/crypto/hash';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import { wrongPasswordError } from '#micro509/internal/password/errors';
import { base64Decode } from '#micro509/internal/shared/base64';
import type { ImportEcKeyInput, ImportRsaKeyInput } from '#micro509/keys/algorithms';
import type { ImportEncryptedKeyResult } from '#micro509/keys/private/encrypted';
import { assertDecryptedPrivateKey, encryptedImportResult } from '#micro509/keys/private/encrypted';
import {
	exportPkcs1Der,
	importPkcs1DerOrThrow,
	parsePkcs1PrivateKey,
} from '#micro509/keys/private/pkcs1';
import {
	exportSec1Der,
	importSec1DerOrThrow,
	parseSec1PrivateKey,
} from '#micro509/keys/private/sec1';
import { formatPemBlock, parseTraditionalPemOrThrow, trimLwsp } from '#micro509/pem/pem';

/** Options for OpenSSL-style `Proc-Type: 4,ENCRYPTED` PEM encryption (PKCS#1/SEC1). */
export interface LegacyPemEncryptionOptions {
	/** Passphrase used to derive the encryption key. */
	readonly password: string;
	/** 16-byte initialization vector. Random when omitted. */
	readonly iv?: Uint8Array;
	/** AES-CBC cipher. Defaults to `'AES-256-CBC'`. */
	readonly cipher?: AesCbcCipher;
}

/**
 * Export an RSA private key as legacy `Proc-Type: 4,ENCRYPTED` PEM (PKCS#1).
 *
 * Uses OpenSSL's traditional PEM encryption with MD5-based key derivation.
 * For modern encryption, prefer {@linkcode exportEncryptedPkcs8Pem}.
 *
 * @throws {Error} If the key is not an RSA key
 *
 * @see {@linkcode importEncryptedPkcs1Pem} for the inverse operation
 */
export async function exportEncryptedPkcs1Pem(
	privateKey: CryptoKey,
	options: LegacyPemEncryptionOptions,
): Promise<string> {
	return encryptTraditionalPem('RSA PRIVATE KEY', await exportPkcs1Der(privateKey), options);
}

/**
 * Export an EC private key as legacy `Proc-Type: 4,ENCRYPTED` PEM (SEC 1).
 *
 * Uses OpenSSL's traditional PEM encryption with MD5-based key derivation.
 * For modern encryption, prefer {@linkcode exportEncryptedPkcs8Pem}.
 *
 * @throws {Error} If the key is not an EC key
 *
 * @see {@linkcode importEncryptedSec1Pem} for the inverse operation
 */
export async function exportEncryptedSec1Pem(
	privateKey: CryptoKey,
	options: LegacyPemEncryptionOptions,
): Promise<string> {
	return encryptTraditionalPem('EC PRIVATE KEY', await exportSec1Der(privateKey), options);
}

/**
 * Import an RSA private key from legacy `Proc-Type: 4,ENCRYPTED` PEM (PKCS#1).
 *
 * Decrypts OpenSSL's traditional PEM encryption format.
 *
 * @see {@linkcode exportEncryptedPkcs1Pem} for the inverse operation
 * @see {@linkcode importEncryptedPkcs8Pem} for modern PBES2 encryption
 */
export async function importEncryptedPkcs1PemOrThrow(
	pem: string,
	password: string,
	algorithm: ImportRsaKeyInput = { kind: 'rsa' },
): Promise<CryptoKey> {
	const decrypted = await decryptTraditionalPem('RSA PRIVATE KEY', pem, password);
	assertDecryptedPrivateKey(
		() => parsePkcs1PrivateKey(decrypted),
		'Invalid password or encrypted PEM content',
	);
	return importPkcs1DerOrThrow(decrypted, algorithm);
}

/**
 * Import an RSA private key from legacy `Proc-Type: 4,ENCRYPTED` PEM (PKCS#1).
 *
 * @see `importEncryptedPkcs1PemOrThrow` for the throwing variant
 */
export function importEncryptedPkcs1Pem(
	pem: string,
	password: string,
	algorithm: ImportRsaKeyInput = { kind: 'rsa' },
): Promise<ImportEncryptedKeyResult<CryptoKey>> {
	return encryptedImportResult(() => importEncryptedPkcs1PemOrThrow(pem, password, algorithm));
}

/**
 * Import an EC private key from legacy `Proc-Type: 4,ENCRYPTED` PEM (SEC 1).
 *
 * Decrypts OpenSSL's traditional PEM encryption format.
 *
 * @see {@linkcode exportEncryptedSec1Pem} for the inverse operation
 * @see {@linkcode importEncryptedPkcs8Pem} for modern PBES2 encryption
 */
export async function importEncryptedSec1PemOrThrow(
	pem: string,
	password: string,
	algorithm?: ImportEcKeyInput,
): Promise<CryptoKey> {
	const decrypted = await decryptTraditionalPem('EC PRIVATE KEY', pem, password);
	assertDecryptedPrivateKey(
		() => parseSec1PrivateKey(decrypted),
		'Invalid password or encrypted PEM content',
	);
	return importSec1DerOrThrow(decrypted, algorithm);
}

/**
 * Import an EC private key from legacy `Proc-Type: 4,ENCRYPTED` PEM (SEC 1).
 *
 * @see `importEncryptedSec1PemOrThrow` for the throwing variant
 */
export function importEncryptedSec1Pem(
	pem: string,
	password: string,
	algorithm?: ImportEcKeyInput,
): Promise<ImportEncryptedKeyResult<CryptoKey>> {
	return encryptedImportResult(() => importEncryptedSec1PemOrThrow(pem, password, algorithm));
}

/** Encrypt DER key material as an OpenSSL-style `Proc-Type: 4,ENCRYPTED` PEM block. */
async function encryptTraditionalPem(
	label: 'RSA PRIVATE KEY' | 'EC PRIVATE KEY',
	der: Uint8Array,
	options: LegacyPemEncryptionOptions,
): Promise<string> {
	const iv = options.iv ?? getCrypto().getRandomValues(new Uint8Array(AES_BLOCK_BYTES));
	if (iv.length !== AES_BLOCK_BYTES) {
		throw new Error('Traditional PEM encryption requires a 16-byte IV');
	}
	const cipher = aesCbcByName(options.cipher ?? 'AES-256-CBC');
	if (cipher === undefined)
		throw new Error(`Unhandled traditional PEM cipher: ${String(options.cipher)}`);
	const key = await importTraditionalPemAesKey(options.password, iv.slice(0, 8), cipher, [
		'encrypt',
	]);
	const encrypted = new Uint8Array(
		await getCrypto().subtle.encrypt(
			{ name: 'AES-CBC', iv: toArrayBuffer(iv) },
			key,
			toArrayBuffer(der),
		),
	);
	return formatPemBlock(label, encrypted, [
		'Proc-Type: 4,ENCRYPTED',
		`DEK-Info: ${cipher.name},${toHex(iv).toUpperCase()}`,
	]);
}

/** Decrypt a `Proc-Type: 4,ENCRYPTED` PEM block, RFC 1421 §4.6 headers, to plaintext DER. */
async function decryptTraditionalPem(
	expectedLabel: 'RSA PRIVATE KEY' | 'EC PRIVATE KEY',
	pem: string,
	password: string,
): Promise<Uint8Array> {
	const parsed = parseTraditionalPemOrThrow(pem);
	if (parsed.label !== expectedLabel) {
		throw new Error(`Expected ${expectedLabel} PEM block`);
	}
	const dekInfo = parsed.headers.get('DEK-Info');
	const procType = parsed.headers.get('Proc-Type');
	if (procType === undefined || !isEncryptedProcType(procType) || dekInfo === undefined) {
		throw new Error('Traditional PEM encryption headers missing');
	}
	const [name, ivHex] = dekInfo.split(',').map(trimLwsp);
	const cipher = aesCbcByName(name);
	if (cipher === undefined || ivHex === undefined) {
		throw new Error(
			'Only AES-128-CBC, AES-192-CBC, and AES-256-CBC traditional PEM encryption is supported',
		);
	}
	if (!isTraditionalPemIvHex(ivHex)) {
		throw new Error(
			'Traditional PEM encryption requires a 16-byte IV encoded as 32 hex characters',
		);
	}
	const iv = hexToBytes(ivHex);
	const key = await importTraditionalPemAesKey(password, iv.slice(0, 8), cipher, ['decrypt']);
	try {
		return new Uint8Array(
			await getCrypto().subtle.decrypt(
				{ name: 'AES-CBC', iv: toArrayBuffer(iv) },
				key,
				toArrayBuffer(base64Decode(parsed.base64Body)),
			),
		);
	} catch {
		throw wrongPasswordError('Invalid password or encrypted PEM content');
	}
}

/** Derive and import an AES-CBC key for legacy PEM encryption using OpenSSL `EVP_BytesToKey`. */
function importTraditionalPemAesKey(
	password: string,
	salt: Uint8Array,
	cipher: AesCbcProfile,
	usages: KeyUsage[],
): Promise<CryptoKey> {
	const keyBytes = opensslBytesToKey(password, salt, cipher.keyLengthBytes);
	return getCrypto().subtle.importKey(
		'raw',
		toArrayBuffer(keyBytes),
		{ name: 'AES-CBC', length: cipher.keyLengthBits },
		false,
		usages,
	);
}

/**
 * RFC 1421 §4.6.1.1 `Proc-Type: 4,ENCRYPTED`.
 *
 * Fields are trimmed because RFC 822 §3.1.1 unfolding leaves an LWSP-char
 * wherever the header was folded.
 */
function isEncryptedProcType(value: string): boolean {
	const fields = value.split(',');
	return (
		fields.length === 2 &&
		trimLwsp(fields[0] ?? '') === '4' &&
		trimLwsp(fields[1] ?? '') === 'ENCRYPTED'
	);
}

function isTraditionalPemIvHex(value: string): boolean {
	return value.length === AES_BLOCK_BYTES * 2 && /^[0-9A-Fa-f]+$/.test(value);
}

/** OpenSSL `EVP_BytesToKey` with MD5 — derives a fixed-length key from password + salt. */
function opensslBytesToKey(password: string, salt: Uint8Array, length: number): Uint8Array {
	const passwordBytes = new TextEncoder().encode(password);
	const chunks: Uint8Array[] = [];
	let previous = new Uint8Array();
	let total = 0;
	while (total < length) {
		const input = new Uint8Array(previous.length + passwordBytes.length + salt.length);
		input.set(previous, 0);
		input.set(passwordBytes, previous.length);
		input.set(salt, previous.length + passwordBytes.length);
		previous = md5(input);
		chunks.push(previous);
		total += previous.length;
	}
	const out = new Uint8Array(length);
	let offset = 0;
	for (const chunk of chunks) {
		const slice = chunk.slice(0, Math.min(chunk.length, length - offset));
		out.set(slice, offset);
		offset += slice.length;
		if (offset >= length) {
			break;
		}
	}
	return out;
}
