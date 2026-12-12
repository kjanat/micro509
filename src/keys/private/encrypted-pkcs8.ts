/** PBES2-encrypted PKCS#8 import, export and inspection. @module */

import { DECODE_LIMIT_CODES, rethrowDecodeRefusal } from '#micro509/internal/asn1/decode-refusal';
import { octetString, readSequenceChildren, sequence } from '#micro509/internal/asn1/der';
import type { AesCbcCipher } from '#micro509/internal/crypto/aes-cbc';
import type { KdfBudget } from '#micro509/internal/password/budget';
import { createKdfBudget } from '#micro509/internal/password/budget';
import type { Pbes2Parameters, Pbes2Prf } from '#micro509/internal/password/pbes2';
import {
	decryptPbes2,
	encryptPbes2,
	parsePbes2AlgorithmIdentifier,
} from '#micro509/internal/password/pbes2';
import type { PrivateKeyImportInput } from '#micro509/keys/algorithms';
import type {
	ImportEncryptedKeyOptions,
	ImportEncryptedKeyResult,
} from '#micro509/keys/private/encrypted';
import { assertDecryptedPrivateKey, encryptedImportResult } from '#micro509/keys/private/encrypted';
import {
	exportPkcs8Der,
	importPkcs8DerOrThrow,
	parsePkcs8PrivateKey,
} from '#micro509/keys/private/pkcs8';
import { pemDecodeOrThrow, pemEncode } from '#micro509/pem/pem';

/** PBES2 encryption options for the encrypted PKCS#8 export/import functions. */
export interface EncryptedPkcs8Options {
	/** Password fed to PBKDF2 for key derivation. */
	readonly password: string;
	/** PBKDF2 iteration count, an integer from 1 to 4294967295. Default: `100_000`. */
	readonly iterations?: number;
	/** PBKDF2 salt. Default: 16 cryptographically random bytes. */
	readonly salt?: Uint8Array;
	/** AES-CBC initialization vector. Default: 16 cryptographically random bytes. */
	readonly iv?: Uint8Array;
	/** AES-CBC cipher. Default: `'AES-256-CBC'`. */
	readonly cipher?: AesCbcCipher;
	/** PBKDF2 pseudo-random function. Default: `'HMAC-SHA-256'`. */
	readonly prf?: Pbes2Prf;
}

/**
 * Export a private key as DER-encoded PBES2-encrypted PKCS#8 EncryptedPrivateKeyInfo.
 *
 * Uses PBES2 (PKCS#5 v2.1) with AES-CBC and PBKDF2. Compatible with OpenSSL.
 *
 * @param privateKey - The private key to export
 * @param options - Encryption options including password and optional algorithm settings
 *
 * @throws {RangeError} If `options.iterations` is not an integer from 1 to 4294967295
 *
 * @see {@linkcode importEncryptedPkcs8Der} for the inverse operation
 * @see {@linkcode exportEncryptedPkcs8Pem} for PEM output
 */
export async function exportEncryptedPkcs8Der(
	privateKey: CryptoKey,
	options: EncryptedPkcs8Options,
): Promise<Uint8Array> {
	const pkcs8 = await exportPkcs8Der(privateKey);
	const encryption = await encryptPbes2(pkcs8, options);
	return sequence([encryption.algorithmIdentifierDer, octetString(encryption.encryptedData)]);
}

/**
 * Export a private key as PEM-encoded PBES2-encrypted PKCS#8 EncryptedPrivateKeyInfo.
 *
 * @example
 * ```ts
 * const keys = await generateKeyPair();
 * const pem = await exportEncryptedPkcs8Pem(keys.privateKey, { password: 'secret' });
 * // -----BEGIN ENCRYPTED PRIVATE KEY-----
 * // MIHsMFcGCSqGSIb3DQEFDTBKMCkGCSqGSIb3DQEFDDAc...
 * // -----END ENCRYPTED PRIVATE KEY-----
 * ```
 *
 * @see {@linkcode importEncryptedPkcs8Pem} for the inverse operation
 */
export async function exportEncryptedPkcs8Pem(
	privateKey: CryptoKey,
	options: EncryptedPkcs8Options,
): Promise<string> {
	return pemEncode('ENCRYPTED PRIVATE KEY', await exportEncryptedPkcs8Der(privateKey, options));
}

/**
 * Import a private key from DER-encoded PBES2-encrypted PKCS#8 EncryptedPrivateKeyInfo.
 *
 * Decrypts the PBES2 envelope using the provided password, then imports the key.
 *
 * When `algorithm` is omitted, it is inferred from the decrypted key's own
 * `privateKeyAlgorithm` (see {@linkcode importPkcs8DerOrThrow}).
 *
 * @param der - DER-encoded EncryptedPrivateKeyInfo bytes
 * @param password - Decryption password
 * @param algorithm - Optional expected algorithm; must match decrypted key when given
 * @param options - KDF work-factor limit
 *
 * @throws {Error} If DER is malformed, password is wrong, the PBKDF2 iteration
 * count exceeds `options.maxKdfIterations`, or algorithm doesn't match
 *
 * @see {@linkcode exportEncryptedPkcs8Der} for the inverse operation
 */
export async function importEncryptedPkcs8DerOrThrow(
	der: Uint8Array,
	password: string,
	algorithm?: PrivateKeyImportInput,
	options?: ImportEncryptedKeyOptions,
): Promise<CryptoKey> {
	return await importEncryptedPkcs8WithBudget(der, password, algorithm, createKdfBudget(options));
}

async function importEncryptedPkcs8WithBudget(
	der: Uint8Array,
	password: string,
	algorithm: PrivateKeyImportInput | undefined,
	budget: KdfBudget,
): Promise<CryptoKey> {
	const envelope = readEncryptedPkcs8Envelope(der);
	const decrypted = await decryptPbes2(
		envelope.algorithmIdentifierDer,
		envelope.encryptedData,
		password,
		budget,
	);
	assertDecryptedPrivateKey(
		() => parsePkcs8PrivateKey(decrypted),
		'Invalid password or encrypted content',
	);
	return importPkcs8DerOrThrow(decrypted, algorithm);
}

/** Splits a DER `EncryptedPrivateKeyInfo` into its AlgorithmIdentifier DER and encryptedData bytes. */
function readEncryptedPkcs8Envelope(der: Uint8Array): {
	readonly algorithmIdentifierDer: Uint8Array;
	readonly encryptedData: Uint8Array;
} {
	let children: readonly ReturnType<typeof readSequenceChildren>[number][];
	try {
		children = readSequenceChildren(der);
	} catch (error) {
		rethrowDecodeRefusal(error, DECODE_LIMIT_CODES);
		throw new Error('Malformed EncryptedPrivateKeyInfo');
	}
	const algorithmIdentifier = children[0];
	const encryptedData = children[1];
	if (
		children.length !== 2 ||
		algorithmIdentifier === undefined ||
		encryptedData === undefined ||
		encryptedData.tag !== 0x04
	) {
		throw new Error('Malformed EncryptedPrivateKeyInfo');
	}
	return {
		algorithmIdentifierDer: der.slice(
			algorithmIdentifier.start - algorithmIdentifier.headerLength,
			algorithmIdentifier.end,
		),
		encryptedData: encryptedData.value,
	};
}

/**
 * Reads the PBES2 encryption parameters of a DER PKCS#8
 * `EncryptedPrivateKeyInfo` (RFC 5958 §3) without the password: PBKDF2
 * iteration count, salt, and PRF, plus the AES-CBC variant and IV.
 * Throws on malformed DER, a non-PBES2 encryption algorithm, or a PBKDF2
 * iteration count outside 1 to 4294967295.
 */
export function inspectEncryptedPkcs8Der(der: Uint8Array): Pbes2Parameters {
	return parsePbes2AlgorithmIdentifier(readEncryptedPkcs8Envelope(der).algorithmIdentifierDer);
}

/**
 * Import a private key from DER-encoded PBES2-encrypted PKCS#8 EncryptedPrivateKeyInfo.
 *
 * @see `importEncryptedPkcs8DerOrThrow` for the throwing variant
 */
export function importEncryptedPkcs8Der(
	der: Uint8Array,
	password: string,
	algorithm?: PrivateKeyImportInput,
	options?: ImportEncryptedKeyOptions,
): Promise<ImportEncryptedKeyResult<CryptoKey>> {
	return encryptedImportResult(() =>
		importEncryptedPkcs8DerOrThrow(der, password, algorithm, options),
	);
}

/**
 * Import a private key from PEM-encoded PBES2-encrypted PKCS#8 EncryptedPrivateKeyInfo.
 *
 * When `algorithm` is omitted, it is inferred from the decrypted key's own
 * `privateKeyAlgorithm` (see {@linkcode importPkcs8DerOrThrow}).
 *
 * @example
 * ```ts
 * const key = await importEncryptedPkcs8PemOrThrow(pem, 'secret', { kind: 'rsa' });
 * const inferred = await importEncryptedPkcs8PemOrThrow(pem, 'secret');
 * ```
 */
export async function importEncryptedPkcs8PemOrThrow(
	pem: string,
	password: string,
	algorithm?: PrivateKeyImportInput,
	options?: ImportEncryptedKeyOptions,
): Promise<CryptoKey> {
	const budget = createKdfBudget(options);
	return await importEncryptedPkcs8WithBudget(
		pemDecodeOrThrow('ENCRYPTED PRIVATE KEY', pem),
		password,
		algorithm,
		budget,
	);
}

/**
 * Import a private key from PEM-encoded PBES2-encrypted PKCS#8 EncryptedPrivateKeyInfo.
 *
 * @see `importEncryptedPkcs8PemOrThrow` for the throwing variant
 */
export function importEncryptedPkcs8Pem(
	pem: string,
	password: string,
	algorithm?: PrivateKeyImportInput,
	options?: ImportEncryptedKeyOptions,
): Promise<ImportEncryptedKeyResult<CryptoKey>> {
	return encryptedImportResult(() =>
		importEncryptedPkcs8PemOrThrow(pem, password, algorithm, options),
	);
}
