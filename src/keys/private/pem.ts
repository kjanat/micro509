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
	if (block.label === 'ENCRYPTED PRIVATE KEY')
		throwImportFailure('pkcs8', 'container', 'encrypted_key');
	const supported =
		block.label === 'PRIVATE KEY' ||
		block.label === 'RSA PRIVATE KEY' ||
		block.label === 'EC PRIVATE KEY';
	if (!supported) throwImportFailure(undefined, 'container', 'unsupported_container');
	const container =
		block.label === 'RSA PRIVATE KEY'
			? 'pkcs1'
			: block.label === 'EC PRIVATE KEY'
				? 'sec1'
				: 'pkcs8';
	const legacy = importStage(container, 'pem', 'invalid_armor', () =>
		parseTraditionalPemOrThrow(block.pem),
	);
	if (legacy.headers.size > 0) throwImportFailure(container, 'container', 'encrypted_key');
	switch (block.label) {
		case 'PRIVATE KEY':
			return await importPkcs8DerKey(
				importPemBytes('pkcs8', 'PRIVATE KEY', block.pem),
				algorithm,
				extractable,
			);
		case 'RSA PRIVATE KEY':
			if (algorithm !== undefined && algorithm.kind !== 'rsa')
				throwImportFailure('pkcs1', 'algorithm', 'algorithm_mismatch');
			return await importPkcs1DerKey(
				importPemBytes('pkcs1', 'RSA PRIVATE KEY', block.pem),
				algorithm ?? { kind: 'rsa' },
				extractable,
			);
		case 'EC PRIVATE KEY':
			if (algorithm !== undefined && algorithm.kind !== 'ecdsa')
				throwImportFailure('sec1', 'algorithm', 'algorithm_mismatch');
			return await importSec1DerKey(
				importPemBytes('sec1', 'EC PRIVATE KEY', block.pem),
				algorithm,
				extractable,
			);
		default:
			throwImportFailure(undefined, 'container', 'unsupported_container');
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
