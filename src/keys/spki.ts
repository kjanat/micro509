/** DER SubjectPublicKeyInfo import and export. @module */

import { algorithmIdentifierFields } from '#micro509/internal/asn1/algorithm-identifier';
import { extractBitStringValue } from '#micro509/internal/asn1/asn1';
import { DECODE_LIMIT_CODES, rethrowDecodeRefusal } from '#micro509/internal/asn1/decode-refusal';
import { readSequenceChildren } from '#micro509/internal/asn1/der';
import { spkiFields } from '#micro509/internal/asn1/spki';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import type { KeyAlgorithmIdentifier, PublicKeyImportInput } from '#micro509/keys/algorithms';
import {
	assertRuntimeImportKind,
	keyAlgorithmMetadata,
	publicKeyUsages,
	resolveKeyImportInput,
	toImportAlgorithm,
} from '#micro509/keys/algorithms';
import type { ImportKeyResult } from '#micro509/keys/import';
import { importBackendStage, importResult, importStage } from '#micro509/keys/import';

/**
 * Export a public key as DER-encoded SubjectPublicKeyInfo.
 *
 * @see {@linkcode importSpkiDer} for the inverse operation
 * @see {@linkcode exportSpkiPem} for PEM output
 */
export async function exportSpkiDer(publicKey: CryptoKey): Promise<Uint8Array> {
	return new Uint8Array(await getCrypto().subtle.exportKey('spki', publicKey));
}

/**
 * Import a public key from DER-encoded SubjectPublicKeyInfo.
 *
 * When `algorithm` is omitted, the algorithm (and, for EC keys, the curve) is
 * inferred from the SPKI's own AlgorithmIdentifier — useful for keys whose type
 * isn't known ahead of time. Pass `algorithm` to additionally assert that the
 * DER matches an expected algorithm.
 *
 * @param der - DER-encoded SubjectPublicKeyInfo bytes
 * @param algorithm - Optional expected algorithm; must match key contents when given
 * @returns Extractable CryptoKey with `verify` usage
 *
 * @throws {Error} If DER is malformed, encodes an unsupported algorithm, or doesn't match `algorithm`
 *
 * @see {@linkcode exportSpkiDer} for the inverse operation
 * @see {@linkcode importSpkiPem} for PEM input
 */
export async function importSpkiDerOrThrow(
	der: Uint8Array,
	algorithm?: PublicKeyImportInput,
): Promise<CryptoKey> {
	assertRuntimeImportKind(algorithm, false);
	const parsedSpki = importStage('spki', 'asn1', 'invalid_asn1', () => parseSpkiDer(der));
	const importInput = importStage(
		'spki',
		'algorithm',
		algorithm === undefined ? 'unsupported_algorithm' : 'algorithm_mismatch',
		() => resolveKeyImportInput(parsedSpki, algorithm, 'spki'),
	);
	const webCryptoAlgorithm = toImportAlgorithm(importInput);
	const subtle = getCrypto().subtle;
	const usages = publicKeyUsages(importInput);
	const keyData = new Uint8Array(der);
	return await importBackendStage('spki', () =>
		subtle.importKey('spki', keyData, webCryptoAlgorithm, true, usages),
	);
}

/**
 * Import a public key from DER-encoded SubjectPublicKeyInfo.
 *
 * @see `importSpkiDerOrThrow` for the throwing variant
 */
export function importSpkiDer(
	der: Uint8Array,
	algorithm?: PublicKeyImportInput,
): Promise<ImportKeyResult<CryptoKey>> {
	return importResult(() => importSpkiDerOrThrow(der, algorithm));
}

function parseSpkiDer(der: Uint8Array): KeyAlgorithmIdentifier {
	try {
		const { algorithm, subjectPublicKey } = spkiFields(readSequenceChildren(der));
		extractBitStringValue(subjectPublicKey);
		const fields = readSequenceChildren(
			der.slice(algorithm.start - algorithm.headerLength, algorithm.end),
		);
		return keyAlgorithmMetadata(algorithmIdentifierFields(fields));
	} catch (error) {
		rethrowDecodeRefusal(error, DECODE_LIMIT_CODES);
		throw new Error('Malformed SubjectPublicKeyInfo');
	}
}
