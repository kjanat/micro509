/** Structured key import diagnostics and error boundaries. @module */

import { DECODE_LIMIT_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import type { KeyOperationErrorCode } from '#micro509/keys/operation';
import type { DecodeFailureCode, ErrorResult, Micro509Error } from '#micro509/result/result';
import {
	failureResult,
	isResultError,
	rethrowIfInvariant,
	successResult,
	throwMicro509Error,
} from '#micro509/result/result';

/**
 * Machine-readable failure reason for the `import*` key functions.
 *
 * `provider_failure` means WebCrypto could not complete the operation.
 * `backend_rejected` means the runtime rejected the import without a clear cause.
 * `limit_exceeded` covers the configured PEM input limit, an OBJECT IDENTIFIER
 * sub-identifier encoded in more than 64 octets, a tag number of 2^53 or more,
 * or DER nested deeper than 64 levels.
 */
export type ImportKeyErrorCode =
	| Exclude<DecodeFailureCode, 'unsupported'>
	| 'backend_rejected'
	| Extract<KeyOperationErrorCode, 'provider_failure'>;

/**
 * Diagnostics a key importer can report at each stage. A runtime may lack
 * support for an algorithm the library recognizes during parsing.
 */
export const KEY_IMPORT_REASONS = {
	container: ['unsupported_container', 'multiple_blocks', 'encrypted_key'],
	pem: ['invalid_input_limit', 'input_too_large', 'invalid_armor'],
	base64: ['invalid_base64'],
	asn1: ['invalid_asn1', 'decode_limit', 'public_key_mismatch'],
	algorithm: ['unsupported_algorithm', 'algorithm_mismatch', 'decode_limit'],
	backend: ['backend_rejected', 'unsupported_algorithm', 'provider_failure'],
} as const;
for (const reasons of Object.values(KEY_IMPORT_REASONS)) Object.freeze(reasons);
Object.freeze(KEY_IMPORT_REASONS);

/** Stage at which an ordinary key import refused input. */
export type ImportKeyStage = keyof typeof KEY_IMPORT_REASONS;

/** Stable diagnostic independent of human-readable messages and native backend errors. */
export type ImportKeyReason = (typeof KEY_IMPORT_REASONS)[ImportKeyStage][number];

/** Safe structured context: names only, never input bytes, passwords or backend prose. */
export interface ImportKeyErrorDetails {
	/** Stage that refused the input. */
	readonly stage: ImportKeyStage;
	/** Stable refusal reason within the stage. */
	readonly reason: ImportKeyReason;
	/** Container selected by the importer, when known. */
	readonly container?: 'pkcs8' | 'pkcs1' | 'sec1' | 'spki' | 'jwk';
}

/** Structured failure payload for key import. */
export interface ImportKeyFailure extends Micro509Error<ImportKeyErrorCode, ImportKeyErrorDetails> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/**
 * Success-or-failure result returned by the public `import*` key functions.
 *
 * On failure, `code` is `'malformed'` for structurally invalid input,
 * algorithm mismatches and backend rejection of key data. `provider_failure`
 * distinguishes operational failures. `backend_rejected` indicates an
 * ambiguous native refusal. `details` provides a stable stage/reason
 * through the Result and `*OrThrow`/`unwrap` forms, without backend messages. `'limit_exceeded'` is
 * for a configured input limit or an implementation limit.
 */
export type ImportKeyResult<T> =
	| { readonly ok: true; readonly value: T }
	| ErrorResult<ImportKeyErrorCode, ImportKeyErrorDetails, ImportKeyFailure>;

export type ImportContainer = ImportKeyErrorDetails['container'];

function isImportStage(value: unknown): value is ImportKeyStage {
	return typeof value === 'string' && Object.hasOwn(KEY_IMPORT_REASONS, value);
}

function importDiagnostic(
	error: unknown,
): { code: ImportKeyErrorCode; details: ImportKeyErrorDetails } | undefined {
	if (!isResultError(error)) return undefined;
	const code = error.code;
	if (
		code !== 'malformed' &&
		code !== 'limit_exceeded' &&
		code !== 'provider_failure' &&
		code !== 'backend_rejected'
	)
		return undefined;
	const details = error.error.details;
	if (
		typeof details !== 'object' ||
		details === null ||
		!('stage' in details) ||
		!('reason' in details)
	)
		return undefined;
	const { stage } = details;
	if (!isImportStage(stage)) return undefined;
	const reason = KEY_IMPORT_REASONS[stage].find((value) => value === details.reason);
	const container =
		'container' in details
			? (['pkcs8', 'pkcs1', 'sec1', 'spki', 'jwk'] as const).find(
					(value) => value === details.container,
				)
			: undefined;
	return reason === undefined
		? undefined
		: { code, details: { stage, reason, ...(container === undefined ? {} : { container }) } };
}

// Infer the stage from the second argument. A reason from a different
// stage must fail at the call site, before it can escape as a diagnostic.
type ReasonFor<Stage extends ImportKeyStage> = (typeof KEY_IMPORT_REASONS)[NoInfer<Stage>][number];

export function throwImportFailure<Stage extends ImportKeyStage>(
	container: ImportContainer,
	stage: Stage,
	reason: ReasonFor<Stage>,
	code: ImportKeyErrorCode = 'malformed',
): never {
	return throwMicro509Error(code, `Key import refused at ${stage}: ${reason}`, {
		stage,
		reason,
		...(container === undefined ? {} : { container }),
	} satisfies ImportKeyErrorDetails);
}

function refuseImportStage(
	error: unknown,
	container: ImportContainer,
	stage: ImportKeyStage,
	reason: ImportKeyReason,
): never {
	rethrowIfInvariant(error);
	const diagnostic = importDiagnostic(error);
	if (diagnostic !== undefined) {
		// A SEC 1 or PKCS#1 import wraps PKCS#8. Keep the outer container
		// while preserving the original failure and the stage that raised it.
		const { code, details } = diagnostic;
		throwImportFailure(container, details.stage, details.reason, code);
	}
	// A PKCS#8 file may also require derivation of its embedded public key.
	if (isResultError(error) && error.code === 'provider_failure') {
		throwImportFailure(container, 'backend', 'provider_failure', 'provider_failure');
	}
	if (decodeRefusalOf(error, DECODE_LIMIT_CODES) !== undefined) {
		const decodeStage = stage === 'algorithm' ? 'algorithm' : 'asn1';
		throwImportFailure(container, decodeStage, 'decode_limit', 'limit_exceeded');
	}
	throwImportFailure(container, stage, reason);
}

export function importStage<T, Stage extends ImportKeyStage>(
	container: ImportContainer,
	stage: Stage,
	reason: ReasonFor<Stage>,
	run: () => T,
): T {
	try {
		return run();
	} catch (error) {
		return refuseImportStage(error, container, stage, reason);
	}
}

export async function importAsyncStage<T, Stage extends ImportKeyStage>(
	container: ImportContainer,
	stage: Stage,
	reason: ReasonFor<Stage>,
	run: () => Promise<T>,
): Promise<T> {
	try {
		return await run();
	} catch (error) {
		return refuseImportStage(error, container, stage, reason);
	}
}

/** Only the native import call is inside this boundary. Web IDL key-data validation may
 * throw TypeError (for example an invalid JWK key_ops enum); that is untrusted input,
 * not a JavaScript invariant failure. Algorithm/usage/buffer preparation stays outside.
 */
export async function importBackendStage(
	container: ImportContainer,
	run: (subtle: SubtleCrypto) => Promise<CryptoKey>,
): Promise<CryptoKey> {
	try {
		return await run(getCrypto().subtle);
	} catch (error) {
		if (error instanceof TypeError) throwImportFailure(container, 'backend', 'backend_rejected');
		rethrowIfInvariant(error);
		if (error instanceof DOMException) {
			switch (error.name) {
				case 'DataError':
				case 'SyntaxError':
					return throwImportFailure(container, 'backend', 'backend_rejected');
				case 'OperationError':
					// The provider did not say whether the key data or the operation failed.
					return throwImportFailure(container, 'backend', 'backend_rejected', 'backend_rejected');
				case 'NotSupportedError':
					throwImportFailure(container, 'backend', 'unsupported_algorithm', 'provider_failure');
			}
		}
		throwImportFailure(container, 'backend', 'provider_failure', 'provider_failure');
	}
}

/** Return structured refusals while allowing programmer errors to escape. */
export async function importResult(
	run: () => Promise<CryptoKey>,
): Promise<ImportKeyResult<CryptoKey>> {
	try {
		return successResult(await run());
	} catch (error) {
		rethrowIfInvariant(error);
		const diagnostic = importDiagnostic(error);
		if (diagnostic !== undefined && isResultError(error)) {
			return failureResult(diagnostic.code, error.error.message, diagnostic.details);
		}
		throw error;
	}
}
