/** Shared import limits, comment handling and SSH errors. @module */

import { sha2ByName } from '#micro509/internal/crypto/digests';
import {
	failureResult,
	isResultError,
	rethrowIfInvariant,
	successResult,
	throwMicro509Error,
} from '#micro509/result/result';
import type {
	ResolvedImportOptions,
	SshExportErrorCode,
	SshImportOptions,
	SshResult,
} from '#micro509/ssh/model';
import { asSshErrorCode, decodeUtf8, sshFail } from '#micro509/ssh/wire';

export const MAX_MPINT_BYTES = 2049;

export const MAX_STRING_BYTES = 8192;

export const MAX_RSA_MODULUS_BITS = 16384;

const DEFAULT_MIN_RSA_MODULUS_BITS = 2048;

export function resolveImportOptions(options: SshImportOptions): ResolvedImportOptions {
	if (typeof options !== 'object' || options === null || Array.isArray(options)) {
		return sshFail('invalid_options', 'SSH import options must be an object');
	}
	const minRsaModulusBits =
		options.minRsaModulusBits === undefined
			? DEFAULT_MIN_RSA_MODULUS_BITS
			: options.minRsaModulusBits;
	if (
		!Number.isSafeInteger(minRsaModulusBits) ||
		minRsaModulusBits < 1 ||
		minRsaModulusBits > MAX_RSA_MODULUS_BITS
	) {
		return sshFail('invalid_options', 'minRsaModulusBits must be an integer from 1 to 16384');
	}
	const acceptCompressedEcPoints =
		options.acceptCompressedEcPoints === undefined ? false : options.acceptCompressedEcPoints;
	if (typeof acceptCompressedEcPoints !== 'boolean') {
		return sshFail('invalid_options', 'acceptCompressedEcPoints must be a boolean');
	}
	const rsa = options.rsa === undefined ? {} : options.rsa;
	if (typeof rsa !== 'object' || rsa === null || Array.isArray(rsa)) {
		return sshFail('invalid_options', 'rsa must be an object');
	}
	const rsaScheme = rsa.scheme === undefined ? 'pkcs1-v1_5' : rsa.scheme;
	const rsaHash = rsa.hash === undefined ? 'SHA-256' : rsa.hash;
	if (rsaScheme !== 'pkcs1-v1_5' && rsaScheme !== 'pss') {
		return sshFail('invalid_options', 'Unsupported RSA signature scheme');
	}
	if (sha2ByName(rsaHash) === undefined) {
		return sshFail('invalid_options', 'Unsupported RSA signature hash');
	}
	return { minRsaModulusBits, acceptCompressedEcPoints, rsaScheme, rsaHash };
}

export function textOf(input: string | Uint8Array, maxBytes: number): string {
	if (typeof input === 'string') {
		if (input.length > maxBytes) {
			return sshFail('limit_exceeded', `SSH key input exceeds ${maxBytes} bytes`);
		}
		const bytes = new TextEncoder().encode(input);
		if (bytes.length > maxBytes) {
			return sshFail('limit_exceeded', `SSH key input exceeds ${maxBytes} bytes`);
		}
		return input;
	}
	if (input.length > maxBytes) {
		return sshFail('limit_exceeded', `SSH key input exceeds ${maxBytes} bytes`);
	}
	return decodeUtf8(input);
}

// The PEM and base64 decoders can throw ordinary errors for malformed text.
// Keep this boundary around decoding only. Provider errors travel separately.
export function decodeSshBytes(read: () => Uint8Array): Uint8Array {
	try {
		return read();
	} catch (error) {
		rethrowIfInvariant(error);
		return sshFail('malformed', 'Invalid SSH key text encoding');
	}
}

export async function toSshResult<T>(run: () => Promise<T>): Promise<SshResult<T>> {
	try {
		return successResult(await run());
	} catch (error) {
		if (!isResultError(error)) throw error;
		const code = asSshErrorCode(error.code);
		if (code === undefined) throw error;
		return failureResult(code, error.error.message);
	}
}

export function exportFail(code: SshExportErrorCode, message: string): never {
	return throwMicro509Error<SshExportErrorCode>(code, message);
}

function validCommentText(comment: string): boolean {
	return typeof comment === 'string' && comment.isWellFormed() && !/[\r\n\0]/.test(comment);
}

function oversizedComment(comment: string): boolean {
	return (
		comment.length > MAX_STRING_BYTES || new TextEncoder().encode(comment).length > MAX_STRING_BYTES
	);
}

export function assertImportedComment(comment: string): void {
	if (!validCommentText(comment)) {
		sshFail('malformed', 'Comment must be well-formed Unicode without CR, LF or NUL');
	}
	if (oversizedComment(comment)) {
		sshFail('limit_exceeded', 'Comment exceeds 8192 UTF-8 bytes');
	}
}

export function assertComment(comment: string): void {
	if (!validCommentText(comment) || oversizedComment(comment)) {
		exportFail(
			'invalid_comment',
			'Comment must be well-formed Unicode without CR, LF or NUL and at most 8192 UTF-8 bytes',
		);
	}
}

export function assertExportable(key: CryptoKey, type: KeyType): void {
	if (key.type !== type) {
		exportFail('invalid_key', `Expected a ${type} key`);
	}
	if (!key.extractable) {
		exportFail('not_extractable', 'The key must be extractable');
	}
}
