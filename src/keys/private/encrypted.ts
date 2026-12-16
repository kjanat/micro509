/** Failure mapping shared by password-protected private key formats. @module */

import {
	DECODE_LIMIT_CODES,
	decodeFailureResult,
	rethrowDecodeRefusal,
} from '#micro509/internal/asn1/decode-refusal';
import type { KdfLimitOptions } from '#micro509/internal/password/budget';
import { isKdfIterationLimitError } from '#micro509/internal/password/budget';
import { isWrongPasswordError, wrongPasswordError } from '#micro509/internal/password/errors';
import type { ImportKeyErrorCode } from '#micro509/keys/import';
import type { ErrorResult, Micro509Error } from '#micro509/result/result';
import {
	failureResult,
	isResultError,
	rethrowIfInvariant,
	successResult,
} from '#micro509/result/result';

/**
 * Machine-readable failure reason for the `importEncrypted*` key functions.
 *
 * A provider fault gives `provider_failure`. An inconclusive key import
 * gives `backend_rejected` after the plaintext passes structure checks.
 * Other codes distinguish a wrong password (`'invalid_password'`) from
 * structurally invalid input or algorithm mismatches (`'malformed'`), from an
 * encoded KDF iteration count above the caller's limit
 * (`'kdf_iterations_exceeded'`), and from a decoding limit of micro509's own
 * (`'limit_exceeded'`, see {@linkcode ImportKeyErrorCode}).
 */
export type ImportEncryptedKeyErrorCode =
	| ImportKeyErrorCode
	| 'invalid_password'
	| 'kdf_iterations_exceeded';

/** Options for the encrypted PKCS#8 import functions. */
export type ImportEncryptedKeyOptions = KdfLimitOptions;

/** Structured failure payload for encrypted key import. */
export interface ImportEncryptedKeyFailure extends Micro509Error<ImportEncryptedKeyErrorCode> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/**
 * Success-or-failure result returned by the public `importEncrypted*` key functions.
 *
 * A decryption failure returns `'invalid_password'` for a wrong password or
 * corrupted ciphertext. See {@linkcode ImportEncryptedKeyErrorCode} for the
 * separate malformed input and resource limit errors.
 */
export type ImportEncryptedKeyResult<T> =
	| { readonly ok: true; readonly value: T }
	| ErrorResult<ImportEncryptedKeyErrorCode, Record<never, never>, ImportEncryptedKeyFailure>;

/** Preserve password failures and KDF limits separately from other import failures. */
export async function encryptedImportResult(
	run: () => Promise<CryptoKey>,
): Promise<ImportEncryptedKeyResult<CryptoKey>> {
	try {
		return successResult(await run());
	} catch (error) {
		rethrowIfInvariant(error);
		if (
			isResultError(error) &&
			(error.code === 'provider_failure' || error.code === 'backend_rejected')
		) {
			return failureResult(error.code, error.error.message);
		}
		if (isWrongPasswordError(error)) {
			return failureResult('invalid_password', error.message);
		}
		if (isKdfIterationLimitError(error)) {
			return failureResult('kdf_iterations_exceeded', error.message);
		}
		return decodeFailureResult(error, DECODE_LIMIT_CODES, 'Malformed encrypted key');
	}
}

/**
 * Rejects decrypted plaintext that is not the private-key structure it should be.
 *
 * PBES2 and traditional PEM both encrypt with unauthenticated AES-CBC, where a
 * wrong key clears the padding check roughly once in every 256 attempts and
 * yields random plaintext. Structure is the only integrity signal left, so
 * plaintext that fails to parse means the password was wrong or the ciphertext
 * was corrupted, not that the enclosing input was malformed.
 */
export function assertDecryptedPrivateKey(parse: () => unknown, message: string): void {
	try {
		parse();
	} catch (error) {
		rethrowDecodeRefusal(error, DECODE_LIMIT_CODES);
		throw wrongPasswordError(message);
	}
}
