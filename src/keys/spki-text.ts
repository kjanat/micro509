/** PEM and base64 adapters for SubjectPublicKeyInfo. @module */

import type { PublicKeyImportInput } from '#micro509/keys/algorithms';
import { importBase64Bytes, importPemBytes } from '#micro509/keys/armor';
import type { ImportKeyResult } from '#micro509/keys/import';
import { importResult } from '#micro509/keys/import';
import { exportSpkiDer, importSpkiDerOrThrow } from '#micro509/keys/spki';
import { pemEncode } from '#micro509/pem/pem';

/**
 * Export a public key as PEM-encoded SubjectPublicKeyInfo.
 *
 * @example
 * ```ts
 * const keys = await generateKeyPair();
 * const pem = await exportSpkiPem(keys.publicKey);
 * ```
 */
export async function exportSpkiPem(publicKey: CryptoKey): Promise<string> {
	return pemEncode('PUBLIC KEY', await exportSpkiDer(publicKey));
}

/**
 * Import a public key from PEM-encoded SubjectPublicKeyInfo.
 *
 * PEM decoding and key import failures reject the returned promise.
 *
 * @example
 * ```ts
 * const pem = `-----BEGIN PUBLIC KEY-----
 * MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...
 * -----END PUBLIC KEY-----`;
 * const key = await importSpkiPemOrThrow(pem, { kind: 'ecdsa', curve: 'P-256' });
 * ```
 *
 * @see {@linkcode exportSpkiPem} for the inverse operation
 */
export async function importSpkiPemOrThrow(
	pem: string,
	algorithm?: PublicKeyImportInput,
): Promise<CryptoKey> {
	const der = importPemBytes('spki', 'PUBLIC KEY', pem);
	return await importSpkiDerOrThrow(der, algorithm);
}

/**
 * Import a public key from PEM-encoded SubjectPublicKeyInfo.
 *
 * @see `importSpkiPemOrThrow` for the throwing variant
 */
export function importSpkiPem(
	pem: string,
	algorithm?: PublicKeyImportInput,
): Promise<ImportKeyResult<CryptoKey>> {
	return importResult(() => importSpkiPemOrThrow(pem, algorithm));
}

/**
 * Import a public key from base64-encoded SubjectPublicKeyInfo (no PEM headers).
 *
 * Base64 decoding and key import failures reject the returned promise.
 *
 * @see {@linkcode exportBinaryBase64} for the inverse operation
 * @see {@linkcode importSpkiPem} for PEM input with headers
 */
export async function importSpkiBase64OrThrow(
	base64: string,
	algorithm?: PublicKeyImportInput,
): Promise<CryptoKey> {
	const der = importBase64Bytes('spki', base64);
	return await importSpkiDerOrThrow(der, algorithm);
}

/**
 * Import a public key from base64-encoded SubjectPublicKeyInfo (no PEM headers).
 *
 * @see `importSpkiBase64OrThrow` for the throwing variant
 */
export function importSpkiBase64(
	base64: string,
	algorithm?: PublicKeyImportInput,
): Promise<ImportKeyResult<CryptoKey>> {
	return importResult(() => importSpkiBase64OrThrow(base64, algorithm));
}
