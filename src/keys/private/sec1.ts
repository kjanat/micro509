/** SEC 1 ECPrivateKey import and export via PKCS#8. @module */

import { decodeObjectIdentifier } from '#micro509/internal/asn1/asn1';
import type { DerElement } from '#micro509/internal/asn1/der';
import {
	explicitContext,
	objectIdentifier,
	octetString,
	readRootElement,
	readSequenceChildren,
	sequence,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import { primeEcByOid } from '#micro509/internal/crypto/prime-ec';
import type { ImportEcKeyInput } from '#micro509/keys/algorithms';
import { assertRuntimeImportKind, curveToOid } from '#micro509/keys/algorithms';
import { importPemBytes } from '#micro509/keys/armor';
import type { ImportKeyResult } from '#micro509/keys/import';
import { importAsyncStage, importResult, importStage } from '#micro509/keys/import';
import {
	exportPkcs8Der,
	importPkcs8DerKey,
	parsePkcs8PrivateKey,
} from '#micro509/keys/private/pkcs8';
import { pemEncode } from '#micro509/pem/pem';

/**
 * Export an EC private key as DER-encoded SEC 1 ECPrivateKey.
 *
 * SEC 1 is the legacy EC-only format. For algorithm-agnostic export, use
 * {@linkcode exportPkcs8Der}.
 *
 * The output always carries the RFC 5915 `parameters [0]` named curve
 * (matching OpenSSL), so it re-imports via {@linkcode importSec1Der} without
 * an explicit curve.
 *
 * @throws {Error} If the key is not an EC key
 *
 * @see {@linkcode importSec1Der} for the inverse operation
 * @see {@linkcode exportSec1Pem} for PEM output
 */
export async function exportSec1Der(privateKey: CryptoKey): Promise<Uint8Array> {
	const pkcs8 = await exportPkcs8Der(privateKey);
	const parsed = parsePkcs8PrivateKey(pkcs8);
	if (parsed.algorithmOid !== OIDS.ecPublicKey) {
		throw new Error('SEC1 export requires an EC private key');
	}
	return ensureSec1NamedCurveParameters(parsed.privateKeyDer, parsed.parametersOid);
}

/**
 * Export an EC private key as PEM-encoded SEC 1 ECPrivateKey.
 *
 * @throws {Error} If the key is not an EC key
 *
 * @see {@linkcode importSec1Pem} for the inverse operation
 * @see {@linkcode exportEncryptedSec1Pem} for password-protected export
 */
export async function exportSec1Pem(privateKey: CryptoKey): Promise<string> {
	return pemEncode('EC PRIVATE KEY', await exportSec1Der(privateKey));
}

/**
 * Import an EC private key from DER-encoded SEC 1 ECPrivateKey.
 *
 * SEC 1 is the legacy EC-only format. Internally converts to PKCS#8 for import.
 * When the ECPrivateKey carries the optional RFC 5915 `parameters [0]` field
 * (OpenSSL always writes it), its named-curve OID must match `algorithm.curve`;
 * when the field is absent, the caller-supplied curve is trusted.
 *
 * When `algorithm` is omitted, the curve is inferred from the embedded
 * `parameters [0]` field; a key without a supported named curve then fails.
 *
 * @throws {Error} If DER is not an ECPrivateKey, its embedded curve doesn't
 * match `algorithm`, or no curve is available (neither embedded nor supplied)
 *
 * @see {@linkcode exportSec1Der} for the inverse operation
 * @see {@linkcode importSec1Pem} for PEM input
 */
export async function importSec1DerOrThrow(
	der: Uint8Array,
	algorithm?: ImportEcKeyInput,
): Promise<CryptoKey> {
	return await importSec1DerKey(der, algorithm, true);
}

export async function importSec1DerKey(
	der: Uint8Array,
	algorithm: ImportEcKeyInput | undefined,
	extractable: boolean,
): Promise<CryptoKey> {
	assertRuntimeImportKind(algorithm, true);
	const parsed = importStage('sec1', 'asn1', 'invalid_asn1', () => parseSec1PrivateKey(der));
	const importInput = importStage(
		'sec1',
		'algorithm',
		algorithm === undefined ? 'unsupported_algorithm' : 'algorithm_mismatch',
		() => {
			if (algorithm === undefined) return inferSec1ImportInput(parsed);
			assertSec1MatchesRequestedAlgorithm(parsed, algorithm);
			return algorithm;
		},
	);
	return await importAsyncStage('sec1', 'backend', 'backend_rejected', () =>
		importPkcs8DerKey(wrapSec1InPkcs8(der, importInput.curve), importInput, extractable),
	);
}

/**
 * Import an EC private key from DER-encoded SEC 1 ECPrivateKey.
 *
 * @see `importSec1DerOrThrow` for the throwing variant
 */
export function importSec1Der(
	der: Uint8Array,
	algorithm?: ImportEcKeyInput,
): Promise<ImportKeyResult<CryptoKey>> {
	return importResult(() => importSec1DerOrThrow(der, algorithm));
}

/**
 * Import an EC private key from PEM-encoded SEC 1 ECPrivateKey.
 *
 * Expects the `-----BEGIN EC PRIVATE KEY-----` PEM label. When `algorithm` is
 * omitted, the curve is inferred from the embedded `parameters [0]` field
 * (see {@linkcode importSec1DerOrThrow}). PEM decoding and key import failures
 * reject the returned promise.
 *
 * @see {@linkcode exportSec1Pem} for the inverse operation
 * @see {@linkcode importEncryptedSec1Pem} for encrypted PEM
 */
export async function importSec1PemOrThrow(
	pem: string,
	algorithm?: ImportEcKeyInput,
): Promise<CryptoKey> {
	const der = importPemBytes('sec1', 'EC PRIVATE KEY', pem);
	return await importSec1DerOrThrow(der, algorithm);
}

/**
 * Import an EC private key from PEM-encoded SEC 1 ECPrivateKey.
 *
 * @see `importSec1PemOrThrow` for the throwing variant
 */
export function importSec1Pem(
	pem: string,
	algorithm?: ImportEcKeyInput,
): Promise<ImportKeyResult<CryptoKey>> {
	return importResult(() => importSec1PemOrThrow(pem, algorithm));
}

/**
 * Extract the optional `parameters [0]` curve identifier from a SEC 1 ECPrivateKey.
 *
 * RFC 5915 §3: `ECPrivateKey ::= SEQUENCE { version INTEGER { ecPrivkeyVer1(1) }
 * (ecPrivkeyVer1), privateKey OCTET STRING, parameters [0] ECParameters
 * {{ NamedCurve }} OPTIONAL, publicKey [1] BIT STRING OPTIONAL }`.
 */
export function parseSec1PrivateKey(der: Uint8Array): {
	/** Optional ECParameters tag inside `parameters [0]` (0x06 for a named curve). */
	readonly parametersTag?: number;
	/** Optional named-curve OID when the ECParameters choice is an OBJECT IDENTIFIER. */
	readonly parametersOid?: string;
} {
	const children = readSequenceChildren(der);
	const version = children[0];
	const privateKey = children[1];
	const third = children[2];
	const fourth = children[3];
	if (
		children.length < 2 ||
		children.length > 4 ||
		version === undefined ||
		version.tag !== 0x02 ||
		version.value.length !== 1 ||
		version.value[0] !== 0x01 ||
		privateKey === undefined ||
		privateKey.tag !== 0x04 ||
		(third !== undefined && third.tag !== 0xa0 && third.tag !== 0xa1) ||
		(fourth !== undefined && (third?.tag !== 0xa0 || fourth.tag !== 0xa1))
	) {
		throw new Error('Malformed SEC 1 private key');
	}
	const parameters = third?.tag === 0xa0 ? third : undefined;
	if (parameters === undefined) {
		return {};
	}
	const ecParameters = readRootElement(parameters.value);
	return {
		parametersTag: ecParameters.tag,
		...(ecParameters.tag === 0x06
			? { parametersOid: decodeObjectIdentifier(ecParameters.value) }
			: {}),
	};
}

/**
 * Ensure a SEC 1 ECPrivateKey carries the RFC 5915 `parameters [0]` named
 * curve. WebCrypto's PKCS#8 export omits it from the inner ECPrivateKey (the
 * curve lives in the envelope's privateKeyAlgorithm), but RFC 5915 wants it in
 * standalone SEC 1 — and OpenSSL always writes it. Injecting it keeps exports
 * self-describing, so they re-import without an explicit curve.
 */
function ensureSec1NamedCurveParameters(
	sec1Der: Uint8Array,
	curveOid: string | undefined,
): Uint8Array {
	const children = readSequenceChildren(sec1Der);
	if (children.some((child) => child.tag === 0xa0)) {
		return new Uint8Array(sec1Der);
	}
	if (curveOid === undefined) {
		throw new Error('SEC1 export requires a named curve in the PKCS#8 privateKeyAlgorithm');
	}
	const raw = (child: DerElement): Uint8Array =>
		sec1Der.slice(child.start - child.headerLength, child.end);
	// RFC 5915 field order: version, privateKey, parameters [0], publicKey [1].
	return sequence([
		...children.slice(0, 2).map(raw),
		explicitContext(0, objectIdentifier(curveOid)),
		...children.slice(2).map(raw),
	]);
}

/** Wrap a SEC 1 ECPrivateKey in a PKCS#8 PrivateKeyInfo envelope for WebCrypto import. */
function wrapSec1InPkcs8(der: Uint8Array, curve: ImportEcKeyInput['curve']): Uint8Array {
	return sequence([
		Uint8Array.of(0x02, 0x01, 0x00),
		sequence([objectIdentifier(OIDS.ecPublicKey), objectIdentifier(curveToOid(curve))]),
		octetString(new Uint8Array(der)),
	]);
}

/**
 * Derive the import curve from a SEC 1 ECPrivateKey's own RFC 5915
 * `parameters [0]` field. SEC 1 encodes no algorithm family (it is EC by
 * definition), so only the named curve needs recovering — and it may be
 * absent, in which case the caller must supply it.
 */
function inferSec1ImportInput(parsedSec1: {
	readonly parametersTag?: number;
	readonly parametersOid?: string;
}): ImportEcKeyInput {
	const curve =
		parsedSec1.parametersTag === 0x06 && parsedSec1.parametersOid !== undefined
			? primeEcByOid(parsedSec1.parametersOid)?.name
			: undefined;
	if (curve === undefined) {
		throw new Error(
			'SEC 1 private key does not encode a supported named curve; pass the algorithm explicitly',
		);
	}
	return { kind: 'ecdsa', curve };
}

function assertSec1MatchesRequestedAlgorithm(
	parsedSec1: {
		readonly parametersTag?: number;
		readonly parametersOid?: string;
	},
	algorithm: ImportEcKeyInput,
): void {
	if (parsedSec1.parametersTag === undefined) {
		// Parameters field absent: nothing encoded to cross-check, trust the caller.
		return;
	}
	if (
		parsedSec1.parametersTag !== 0x06 ||
		parsedSec1.parametersOid !== curveToOid(algorithm.curve)
	) {
		throw new Error('SEC 1 private key curve does not match requested import algorithm');
	}
}
