/** Unencrypted private key import by PEM label. @module */

import type { PrivateKeyImportInput } from '#micro509/keys/algorithms';
import { assertRuntimeImportKind } from '#micro509/keys/algorithms';
import { importPemBytes } from '#micro509/keys/armor';
import type { ImportKeyResult } from '#micro509/keys/import';
import { importResult, importStage, throwImportFailure } from '#micro509/keys/import';
import { importPkcs1DerKey } from '#micro509/keys/private/pkcs1';
import { importPkcs8DerKey } from '#micro509/keys/private/pkcs8';
import { importSec1DerKey } from '#micro509/keys/private/sec1';
import { parseTraditionalPemOrThrow, splitPemTextBlocksOrThrow } from '#micro509/pem/pem';

/** Options for {@linkcode importPrivateKeyPemOrThrow} and {@linkcode importPrivateKeyPem}. */
export interface PrivateKeyPemImportOptions {
	/**
	 * Positive safe integer bounding the original string in UTF-16 code units, including
	 * surrounding text. Checked before scanning. Omit to impose no input length limit.
	 */
	readonly maxInputChars?: number;
	/**
	 * Whether `crypto.subtle.exportKey` may export the returned private key. Defaults to `true`.
	 * A non-extractable key still signs or decrypts. {@linkcode derivePublicKey} and the export
	 * functions refuse it.
	 */
	readonly extractable?: boolean;
}

// Resolve the label once so diagnostics and the selected decoder agree.
function privateKeyContainer(label: string): 'pkcs8' | 'pkcs1' | 'sec1' {
	switch (label) {
		case 'PRIVATE KEY':
			return 'pkcs8';
		case 'RSA PRIVATE KEY':
			return 'pkcs1';
		case 'EC PRIVATE KEY':
			return 'sec1';
		case 'ENCRYPTED PRIVATE KEY':
			return throwImportFailure('pkcs8', 'container', 'encrypted_key');
		default:
			throwImportFailure(undefined, 'container', 'unsupported_container');
	}
}

/**
 * Imports exactly one unencrypted private-key PEM block by its label: PKCS#8 `PRIVATE KEY`,
 * PKCS#1 `RSA PRIVATE KEY`, or SEC1 `EC PRIVATE KEY`. Bundles (including a certificate plus key)
 * are refused rather than selecting an arbitrary block. Non-PEM surrounding text follows the
 * shared PEM scanner's behavior. Encrypted PKCS#8 and traditional encrypted PEM require the
 * explicit password-taking import functions. No format guessing or decryption is attempted.
 *
 * Without `algorithm`, existing inference applies (RSA defaults to PKCS#1v1.5/SHA-256).
 * An explicit descriptor additionally asserts key family/curve and selects RSA padding/hash.
 * Pass `{ extractable: false }` as `options` to get a key that `crypto.subtle.exportKey` refuses.
 */
export async function importPrivateKeyPemOrThrow(
	pem: string,
	algorithm?: PrivateKeyImportInput,
	options?: PrivateKeyPemImportOptions,
): Promise<CryptoKey> {
	const limit = options?.maxInputChars;
	if (limit !== undefined) {
		if (!Number.isSafeInteger(limit) || limit < 1)
			throwImportFailure(undefined, 'pem', 'invalid_input_limit');
		if (pem.length > limit)
			throwImportFailure(undefined, 'pem', 'input_too_large', 'limit_exceeded');
	}
	const extractable = options?.extractable ?? true;
	assertRuntimeImportKind(algorithm, true);
	const blocks = importStage(undefined, 'pem', 'invalid_armor', () =>
		splitPemTextBlocksOrThrow(pem),
	);
	if (blocks.length > 1) throwImportFailure(undefined, 'container', 'multiple_blocks');
	const block = blocks[0];
	if (block === undefined) throwImportFailure(undefined, 'container', 'unsupported_container');
	const container = privateKeyContainer(block.label);
	const legacy = importStage(container, 'pem', 'invalid_armor', () =>
		parseTraditionalPemOrThrow(block.pem),
	);
	if (legacy.headers.size > 0) throwImportFailure(container, 'container', 'encrypted_key');
	switch (container) {
		case 'pkcs8':
			return await importPkcs8DerKey(
				importPemBytes(container, block.label, block.pem),
				algorithm,
				extractable,
			);
		case 'pkcs1':
			if (algorithm !== undefined && algorithm.kind !== 'rsa')
				throwImportFailure(container, 'algorithm', 'algorithm_mismatch');
			return await importPkcs1DerKey(
				importPemBytes(container, block.label, block.pem),
				algorithm ?? { kind: 'rsa' },
				extractable,
			);
		case 'sec1':
			if (algorithm !== undefined && algorithm.kind !== 'ecdsa')
				throwImportFailure(container, 'algorithm', 'algorithm_mismatch');
			return await importSec1DerKey(
				importPemBytes(container, block.label, block.pem),
				algorithm,
				extractable,
			);
	}
}

/** Result-returning counterpart of {@linkcode importPrivateKeyPemOrThrow}. */
export function importPrivateKeyPem(
	pem: string,
	algorithm?: PrivateKeyImportInput,
	options?: PrivateKeyPemImportOptions,
): Promise<ImportKeyResult<CryptoKey>> {
	return importResult(() => importPrivateKeyPemOrThrow(pem, algorithm, options));
}
