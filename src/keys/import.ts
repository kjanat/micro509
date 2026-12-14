/** Structured key import diagnostics and error boundaries. @module */

import { DECODE_LIMIT_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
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
 * `limit_exceeded` covers the configured PEM input limit or a DER limit:
 * an OBJECT IDENTIFIER
 * sub-identifier encoded in more than 64 octets, a tag number of 2^53 or more,
 * or DER nested deeper than 64 levels.
 */
export type ImportKeyErrorCode = Exclude<DecodeFailureCode, 'unsupported'>;

/** Stage at which an ordinary key import refused input. */
export type ImportKeyStage = 'container' | 'pem' | 'base64' | 'asn1' | 'algorithm' | 'backend';

/** Stable diagnostic independent of human-readable messages and native backend errors. */
export type ImportKeyReason =
	| 'unsupported_container'
	| 'multiple_blocks'
	| 'encrypted_key'
	| 'invalid_input_limit'
	| 'input_too_large'
	| 'invalid_armor'
	| 'invalid_base64'
	| 'invalid_asn1'
	| 'decode_limit'
	| 'unsupported_algorithm'
	| 'algorithm_mismatch'
	| 'public_key_mismatch'
	| 'backend_rejected';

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
 * algorithm mismatches and backend refusal. `details` provides a stable stage/reason
 * through the Result and `*OrThrow`/`unwrap` forms, without backend messages. `'limit_exceeded'` is
 * for a configured input limit or an implementation limit.
 */
export type ImportKeyResult<T> =
	| { readonly ok: true; readonly value: T }
	| ErrorResult<ImportKeyErrorCode, ImportKeyErrorDetails, ImportKeyFailure>;

export type ImportContainer = ImportKeyErrorDetails['container'];

const IMPORT_STAGES: readonly ImportKeyStage[] = [
	'container',
	'pem',
	'base64',
	'asn1',
	'algorithm',
	'backend',
];
const IMPORT_REASONS: readonly ImportKeyReason[] = [
	'unsupported_container',
	'multiple_blocks',
	'encrypted_key',
	'invalid_input_limit',
	'input_too_large',
	'invalid_armor',
	'invalid_base64',
	'invalid_asn1',
	'decode_limit',
	'unsupported_algorithm',
	'algorithm_mismatch',
	'public_key_mismatch',
	'backend_rejected',
];

function importDiagnostic(error: unknown): ImportKeyErrorDetails | undefined {
	if (!isResultError(error)) return undefined;
	const details = error.error.details;
	if (
		typeof details !== 'object' ||
		details === null ||
		!('stage' in details) ||
		!('reason' in details)
	)
		return undefined;
	const stage = IMPORT_STAGES.find((value) => value === details.stage);
	const reason = IMPORT_REASONS.find((value) => value === details.reason);
	const container =
		'container' in details
			? (['pkcs8', 'pkcs1', 'sec1', 'spki', 'jwk'] as const).find(
					(value) => value === details.container,
				)
			: undefined;
	return stage === undefined || reason === undefined
		? undefined
		: { stage, reason, ...(container === undefined ? {} : { container }) };
}

export function throwImportFailure(
	container: ImportContainer,
	stage: ImportKeyStage,
	reason: ImportKeyReason,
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
		throwImportFailure(
			container,
			diagnostic.stage,
			diagnostic.reason,
			isResultError(error) && error.code === 'limit_exceeded' ? 'limit_exceeded' : 'malformed',
		);
	}
	if (decodeRefusalOf(error, DECODE_LIMIT_CODES) !== undefined)
		throwImportFailure(container, stage, 'decode_limit', 'limit_exceeded');
	throwImportFailure(container, stage, reason);
}

export function importStage<T>(
	container: ImportContainer,
	stage: ImportKeyStage,
	reason: ImportKeyReason,
	run: () => T,
): T {
	try {
		return run();
	} catch (error) {
		return refuseImportStage(error, container, stage, reason);
	}
}

export async function importAsyncStage<T>(
	container: ImportContainer,
	stage: ImportKeyStage,
	reason: ImportKeyReason,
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
	run: () => Promise<CryptoKey>,
): Promise<CryptoKey> {
	try {
		return await run();
	} catch (error) {
		if (error instanceof TypeError) throwImportFailure(container, 'backend', 'backend_rejected');
		return refuseImportStage(error, container, 'backend', 'backend_rejected');
	}
}

/** Runs a throwing key import and maps an EXPECTED failure to a `'malformed'` or `'limit_exceeded'` result; invariants rethrow. */
export async function importResult(
	run: () => Promise<CryptoKey>,
): Promise<ImportKeyResult<CryptoKey>> {
	try {
		return successResult(await run());
	} catch (error) {
		rethrowIfInvariant(error);
		const diagnostic = importDiagnostic(error);
		if (diagnostic !== undefined && isResultError(error)) {
			return failureResult(
				error.code === 'limit_exceeded' ? 'limit_exceeded' : 'malformed',
				error.error.message,
				diagnostic,
			);
		}
		throw error;
	}
}
