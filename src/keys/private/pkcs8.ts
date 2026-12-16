/** PKCS#8 PrivateKeyInfo and RFC 5958 OneAsymmetricKey. @module */

import { algorithmIdentifierFields } from '#micro509/internal/asn1/algorithm-identifier';
import type { DerElement } from '#micro509/internal/asn1/der';
import {
	integer,
	octetString,
	readRootElement,
	readSequenceChildren,
	sequence,
	tlv,
} from '#micro509/internal/asn1/der';
import { publicKeyPayload } from '#micro509/internal/asn1/spki';
import { safeCurveByOid } from '#micro509/internal/crypto/safe-curves';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import { bytesEqual } from '#micro509/internal/shared/bytes';
import type { KeyAlgorithmIdentifier, PrivateKeyImportInput } from '#micro509/keys/algorithms';
import {
	assertRuntimeImportKind,
	keyAlgorithmMetadata,
	privateKeyUsages,
	resolveKeyImportInput,
	toImportAlgorithm,
} from '#micro509/keys/algorithms';
import { importBase64Bytes, importPemBytes } from '#micro509/keys/armor';
import { deriveSpkiDer } from '#micro509/keys/derive';
import type { ImportKeyResult } from '#micro509/keys/import';
import {
	importAsyncStage,
	importBackendStage,
	importResult,
	importStage,
} from '#micro509/keys/import';
import type { PemDecodeOptions } from '#micro509/pem/pem';
import { pemEncode } from '#micro509/pem/pem';

/**
 * Export a private key as DER-encoded PKCS#8 PrivateKeyInfo.
 *
 * @see {@linkcode importPkcs8Der} for the inverse operation
 * @see {@linkcode exportPkcs8Pem} for PEM output
 * @see {@linkcode exportEncryptedPkcs8Der} for password-protected export
 */
export async function exportPkcs8Der(privateKey: CryptoKey): Promise<Uint8Array> {
	return new Uint8Array(await getCrypto().subtle.exportKey('pkcs8', privateKey));
}

/**
 * Export a private key as PEM-encoded PKCS#8 PrivateKeyInfo.
 *
 * @example
 * ```ts
 * const keys = await generateKeyPair();
 * const pem = await exportPkcs8Pem(keys.privateKey);
 * // -----BEGIN PRIVATE KEY-----
 * // MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEH...
 * // -----END PRIVATE KEY-----
 * ```
 *
 * @see {@linkcode importPkcs8Pem} for the inverse operation
 * @see {@linkcode exportEncryptedPkcs8Pem} for password-protected export
 */
export async function exportPkcs8Pem(privateKey: CryptoKey): Promise<string> {
	return pemEncode('PRIVATE KEY', await exportPkcs8Der(privateKey));
}

/**
 * Import a private key from DER-encoded PKCS#8 PrivateKeyInfo.
 *
 * When `algorithm` is omitted, the algorithm (and, for EC keys, the curve) is
 * inferred from the PrivateKeyInfo's own `privateKeyAlgorithm` — useful for
 * keys whose type isn't known ahead of time. Pass `algorithm` to additionally
 * assert that the DER matches an expected algorithm.
 *
 * An RFC 5958 v2 `OneAsymmetricKey` carrying `attributes [0]` or `publicKey [1]`
 * is reduced to its v1 fields for the platform import, which Bun 1.3.14 and
 * earlier rejects outright
 * ([oven-sh/bun#35432](https://github.com/oven-sh/bun/issues/35432)). A
 * `publicKey [1]` field is checked against the private key it accompanies.
 *
 * @param der - DER-encoded PKCS#8 PrivateKeyInfo bytes
 * @param algorithm - Optional expected algorithm; must match key contents when given
 * @returns Extractable CryptoKey with `sign` usage
 *
 * @throws {Error} If DER is malformed, encodes an unsupported algorithm, doesn't match `algorithm`, or carries a `publicKey [1]` that is not the private key's own
 *
 * @see {@linkcode exportPkcs8Der} for the inverse operation
 * @see {@linkcode importPkcs8Pem} for PEM input
 * @see {@linkcode importEncryptedPkcs8Der} for encrypted PKCS#8
 */
export async function importPkcs8DerOrThrow(
	der: Uint8Array,
	algorithm?: PrivateKeyImportInput,
): Promise<CryptoKey> {
	return await importPkcs8DerKey(der, algorithm, true);
}

export async function importPkcs8DerKey(
	der: Uint8Array,
	algorithm: PrivateKeyImportInput | undefined,
	extractable: boolean,
): Promise<CryptoKey> {
	assertRuntimeImportKind(algorithm, true);
	const parsed = importStage('pkcs8', 'asn1', 'invalid_asn1', () => parsePkcs8PrivateKey(der));
	const importInput = importStage(
		'pkcs8',
		'algorithm',
		algorithm === undefined ? 'unsupported_algorithm' : 'algorithm_mismatch',
		() => resolveKeyImportInput(parsed, algorithm, 'pkcs8'),
	);
	const webCryptoAlgorithm = toImportAlgorithm(importInput);
	const usages = privateKeyUsages(importInput);
	const keyData = new Uint8Array(parsed.v1Der);
	const importPrivateKey = (keyExtractable: boolean): Promise<CryptoKey> =>
		importBackendStage('pkcs8', (subtle) =>
			subtle.importKey('pkcs8', keyData, webCryptoAlgorithm, keyExtractable, usages),
		);
	const declared = parsed.declaredPublicKey;
	if (declared === undefined) return await importPrivateKey(extractable);
	const declaredPublicKeyCheckKey = await importPrivateKey(true);
	await importAsyncStage('pkcs8', 'asn1', 'public_key_mismatch', () =>
		assertDeclaredPublicKeyMatches(declaredPublicKeyCheckKey, declared),
	);
	return extractable ? declaredPublicKeyCheckKey : await importPrivateKey(false);
}

/**
 * Reject a OneAsymmetricKey whose `publicKey [1]` field is not the public key of
 * its own `privateKey`.
 *
 * RFC 8410 Appendix A: "Key mismatch errors: If a public key is provided, it may
 * not agree with the private key because either it is wrong or the wrong
 * algorithm was used."
 */
async function assertDeclaredPublicKeyMatches(
	privateKey: CryptoKey,
	declared: Uint8Array,
): Promise<void> {
	const spki = await deriveSpkiDer(privateKey);
	const derived = publicKeyPayload(readSequenceChildren(spki)[1], 'Malformed PKCS#8 private key');
	if (bytesEqual(derived, declared)) return;
	if (privateKey.algorithm.name === 'ECDSA' && matchesCompressedPoint(derived, declared)) return;
	throw new Error('PKCS#8 publicKey does not match the private key');
}

/**
 * RFC 5480 §2.2 permits compressed EC points. WebCrypto already validated
 * the derived point, so its x coordinate and the low bit of y identify it
 * without reconstructing the curve point from untrusted input.
 */
function matchesCompressedPoint(derived: Uint8Array, declared: Uint8Array): boolean {
	const width = declared.length - 1;
	if (derived[0] !== 0x04 || width <= 0 || derived.length !== 1 + 2 * width) return false;
	const last = derived.at(-1);
	return (
		last !== undefined &&
		declared[0] === (0x02 | (last & 1)) &&
		bytesEqual(derived.subarray(1, 1 + width), declared.subarray(1))
	);
}

/**
 * Import a private key from DER-encoded PKCS#8 PrivateKeyInfo.
 *
 * @see `importPkcs8DerOrThrow` for the throwing variant
 */
export function importPkcs8Der(
	der: Uint8Array,
	algorithm?: PrivateKeyImportInput,
): Promise<ImportKeyResult<CryptoKey>> {
	return importResult(() => importPkcs8DerOrThrow(der, algorithm));
}

/**
 * Import a private key from PEM-encoded PKCS#8 PrivateKeyInfo.
 *
 * When `algorithm` is omitted, it is inferred from the key's own
 * `privateKeyAlgorithm` (see {@linkcode importPkcs8DerOrThrow}).
 * Set `options.wholeInput` to require that the input consists of one
 * unencrypted `PRIVATE KEY` block. PEM decoding and key import failures
 * reject the returned promise in either mode.
 *
 * @example
 * ```ts
 * const key = await importPkcs8PemOrThrow(pemString, { kind: 'ecdsa', curve: 'P-256' });
 * const inferred = await importPkcs8PemOrThrow(pemString);
 * ```
 */
export async function importPkcs8PemOrThrow(
	pem: string,
	algorithm?: PrivateKeyImportInput,
	options?: PemDecodeOptions,
): Promise<CryptoKey> {
	const der = importPemBytes('pkcs8', 'PRIVATE KEY', pem, options);
	return await importPkcs8DerOrThrow(der, algorithm);
}

/**
 * Import a private key from PEM-encoded PKCS#8 PrivateKeyInfo.
 * Set `options.wholeInput` to require one complete `PRIVATE KEY` block.
 *
 * @see `importPkcs8PemOrThrow` for the throwing variant
 */
export function importPkcs8Pem(
	pem: string,
	algorithm?: PrivateKeyImportInput,
	options?: PemDecodeOptions,
): Promise<ImportKeyResult<CryptoKey>> {
	return importResult(() => importPkcs8PemOrThrow(pem, algorithm, options));
}

/**
 * Import a private key from base64-encoded PKCS#8 PrivateKeyInfo (no PEM headers).
 *
 * Base64 decoding and key import failures reject the returned promise.
 *
 * @see {@linkcode exportBinaryBase64} for the inverse operation
 * @see {@linkcode importPkcs8Pem} for PEM input with headers
 */
export async function importPkcs8Base64OrThrow(
	base64: string,
	algorithm?: PrivateKeyImportInput,
): Promise<CryptoKey> {
	const der = importBase64Bytes('pkcs8', base64);
	return await importPkcs8DerOrThrow(der, algorithm);
}

/**
 * Import a private key from base64-encoded PKCS#8 PrivateKeyInfo (no PEM headers).
 *
 * @see `importPkcs8Base64OrThrow` for the throwing variant
 */
export function importPkcs8Base64(
	base64: string,
	algorithm?: PrivateKeyImportInput,
): Promise<ImportKeyResult<CryptoKey>> {
	return importResult(() => importPkcs8Base64OrThrow(base64, algorithm));
}

interface ParsedPkcs8PrivateKey extends KeyAlgorithmIdentifier {
	/** Raw DER of the inner private key (PKCS#1 for RSA, SEC 1 for EC). */
	readonly privateKeyDer: Uint8Array;
	/** The same key reduced to `version`, `privateKeyAlgorithm`, and `privateKey`. */
	readonly v1Der: Uint8Array;
	/** `publicKey [1]` octets without the BIT STRING unused-bits octet, when the field is present. */
	readonly declaredPublicKey?: Uint8Array;
}

/** Extract algorithm OID and inner key bytes from a PKCS#8 PrivateKeyInfo envelope. */
export function parsePkcs8PrivateKey(der: Uint8Array): ParsedPkcs8PrivateKey {
	const children = readSequenceChildren(der);
	const version = children[0];
	const algorithm = children[1];
	const privateKey = children[2];
	if (
		children.length < 3 ||
		version === undefined ||
		version.tag !== 0x02 ||
		algorithm === undefined ||
		algorithm.tag !== 0x30 ||
		privateKey === undefined ||
		privateKey.tag !== 0x04
	) {
		throw new Error('Malformed PKCS#8 private key');
	}
	const declaredPublicKey = validateOneAsymmetricKeyTail(children.slice(3));
	if (readPkcs8Version(version.value) !== (declaredPublicKey === undefined ? 0 : 1)) {
		throw new Error('Malformed PKCS#8 private key');
	}
	const algorithmDer = der.slice(algorithm.start - algorithm.headerLength, algorithm.end);
	const fields = algorithmIdentifierFields(
		readSequenceChildren(algorithmDer),
		'PKCS#8 private key',
	);
	if (safeCurveByOid(fields.oid) !== undefined) {
		assertCurvePrivateKey(privateKey.value);
	}
	return {
		...keyAlgorithmMetadata(fields),
		privateKeyDer: privateKey.value,
		v1Der:
			children.length === 3
				? der
				: sequence([integer(Uint8Array.of(0)), algorithmDer, octetString(privateKey.value)]),
		...(declaredPublicKey === undefined ? {} : { declaredPublicKey }),
	};
}

/**
 * Reject a `privateKey` field that does not hold exactly one DER `CurvePrivateKey`.
 *
 * RFC 8410 §7: "when encoding a OneAsymmetricKey object, the private key is
 * wrapped in a CurvePrivateKey object and wrapped by the OCTET STRING of the
 * 'privateKey' field", and `CurvePrivateKey ::= OCTET STRING`.
 */
function assertCurvePrivateKey(content: Uint8Array): void {
	const curvePrivateKey = readRootElement(content);
	if (curvePrivateKey.tag !== 0x04) {
		throw new Error('Malformed PKCS#8 private key');
	}
}

/**
 * Validate the OneAsymmetricKey tail after `privateKey` and return the
 * `publicKey [1]` octets when the field is present.
 *
 * RFC 5958 §2 encodes `attributes [0]` as an IMPLICIT constructed `SET OF`
 * (tag `A0`); RFC 8410 §7 adds `publicKey [1]` as an IMPLICIT primitive
 * `BIT STRING` (tag `81`) after it. Each appears at most once and in that order.
 * The type's two X.680 extensibility markers admit later additions, which take
 * the next context-specific numbers, so `[2]` and above are tolerated and every
 * other class is malformed.
 */
function validateOneAsymmetricKeyTail(tail: readonly DerElement[]): Uint8Array | undefined {
	let seenAttributes = false;
	let publicKey: Uint8Array | undefined;
	let seenUnknown = false;
	for (const child of tail) {
		const contextNumber = (child.tag & 0xc0) === 0x80 ? child.tagNumber : -1;
		if (contextNumber === 0) {
			if (seenAttributes || publicKey !== undefined || seenUnknown || child.tag !== 0xa0) {
				throw new Error('Malformed PKCS#8 private key');
			}
			assertOneAsymmetricKeyAttributes(child.value);
			seenAttributes = true;
		} else if (contextNumber === 1) {
			if (publicKey !== undefined || seenUnknown || child.tag !== 0x81) {
				throw new Error('Malformed PKCS#8 private key');
			}
			publicKey = readPublicKeyBitString(child.value);
		} else if (contextNumber >= 2) {
			seenUnknown = true;
		} else {
			throw new Error('Malformed PKCS#8 private key');
		}
	}
	return publicKey;
}

/**
 * Reject an `attributes [0]` field that does not hold a `SET OF Attribute`.
 *
 * RFC 5958 §2 types the field `Attributes ::= SET OF Attribute`, over the
 * `Attribute ::= SEQUENCE { attrType OBJECT IDENTIFIER, attrValues SET OF
 * AttributeValue }` of RFC 5652 §5.3. The implicit tag has replaced the SET OF
 * tag, so the members are read back under a universal constructed one.
 */
function assertOneAsymmetricKeyAttributes(content: Uint8Array): void {
	const attributes = tlv(0x30, content);
	for (const attribute of readSequenceChildren(attributes)) {
		if (attribute.tag !== 0x30) {
			throw new Error('Malformed PKCS#8 private key');
		}
		const fields = readSequenceChildren(
			attributes.slice(attribute.start - attribute.headerLength, attribute.end),
		);
		const type = fields[0];
		const values = fields[1];
		if (
			fields.length !== 2 ||
			type === undefined ||
			type.tag !== 0x06 ||
			values === undefined ||
			values.tag !== 0x31
		) {
			throw new Error('Malformed PKCS#8 private key');
		}
	}
}

/** Reject a `publicKey [1]` BIT STRING that is not octet-aligned or carries no key octets. */
function readPublicKeyBitString(content: Uint8Array): Uint8Array {
	if (content.length < 2 || content[0] !== 0x00) {
		throw new Error('Malformed PKCS#8 private key');
	}
	return content.slice(1);
}

/** Decode the canonical RFC 5958 version INTEGER content, `v1(0)` or `v2(1)`. */
function readPkcs8Version(content: Uint8Array): number {
	const value = content[0];
	if (content.length !== 1 || (value !== 0x00 && value !== 0x01)) {
		throw new Error('Malformed PKCS#8 private key');
	}
	return value;
}
