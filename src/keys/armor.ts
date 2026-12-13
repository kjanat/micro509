/** PEM and base64 decoding with key import diagnostics. @module */

import { base64Decode } from '#micro509/internal/shared/base64';
import type { ImportContainer } from '#micro509/keys/import';
import { importStage } from '#micro509/keys/import';
import type { PemDecodeOptions } from '#micro509/pem/pem';
import { pemDecodeOrThrow } from '#micro509/pem/pem';

export function importPemBytes(
	container: ImportContainer,
	label: string,
	pem: string,
	options?: PemDecodeOptions,
): Uint8Array {
	return importStage(container, 'pem', 'invalid_armor', () =>
		pemDecodeOrThrow(label, pem, options),
	);
}

export function importBase64Bytes(container: ImportContainer, value: string): Uint8Array {
	return importStage(container, 'base64', 'invalid_base64', () => base64Decode(value));
}
