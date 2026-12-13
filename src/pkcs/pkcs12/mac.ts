/**
 * PKCS#12 MAC data creation and verification.
 *
 * Computes and verifies the password-based integrity check of a PFX: the
 * RFC 7292 HMAC-SHA-256 MAC keyed by the PKCS#12 key-derivation scheme, and
 * PBMAC1 (RFC 9879) keyed by PBKDF2.
 *
 * @module
 */

import { decodeAlgorithmFields } from '#micro509/internal/asn1/algorithm-identifier';
import { decodeIntegerMagnitude, toArrayBuffer, toHex } from '#micro509/internal/asn1/asn1';
import { DECODE_LIMIT_CODES, decodeFailureResult } from '#micro509/internal/asn1/decode-refusal';
import {
	concatBytes,
	nullValue,
	objectIdentifier,
	readSequenceChildren,
	sequence,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import { describeHashAlgorithm } from '#micro509/internal/crypto/algorithm-names';
import { DIGESTS } from '#micro509/internal/crypto/digests';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import type { KdfBudget, KdfLimitOptions } from '#micro509/internal/password/budget';
import {
	chargeKdfBudget,
	createKdfBudget,
	DEFAULT_MAX_KDF_ITERATIONS,
	isKdfIterationLimitError,
} from '#micro509/internal/password/budget';
import { equalDigestBytes } from '#micro509/pkcs/compare';
import type { ParsedPkcs12MacData, Pkcs12MacOptions } from '#micro509/pkcs/pkcs12/mac-data';
import {
	encodeMacData,
	hmac,
	throwMacDataError,
	throwPkcs12MacError,
} from '#micro509/pkcs/pkcs12/mac-data';
import { createPbmac1MacData, verifyPbmac1MacData } from '#micro509/pkcs/pkcs12/pbmac1';
import type { DecodeFailureCode, ErrorResult, Micro509Error } from '#micro509/result/result';
import {
	failureResult,
	isResultError,
	rethrowIfInvariant,
	successResult,
} from '#micro509/result/result';

/**
 * Upper bound on PKCS#12 KDF iteration counts accepted from untrusted input.
 * RFC 7292 Appendix B hashes once per round, and each round is a separate
 * WebCrypto digest call, so a round costs more than a PBKDF2 round.
 */
const DEFAULT_MAX_PKCS12_MAC_ITERATIONS = 100_000;

const SHA256 = DIGESTS['SHA-256'];

/**
 * Computes a PKCS#12 MAC over the AuthenticatedSafe and returns the DER-encoded MacData
 * block alongside its parsed representation.
 *
 * @throws {ResultError} with code `invalid_iterations` when `iterations` is out of range,
 * `password_not_bmp_string` when a `'pkcs12-kdf'` password contains a UTF-16 surrogate, U+FFFE
 * or U+FFFF, and `password_not_utf8` when a `'pbmac1'` password contains an unpaired UTF-16
 * surrogate.
 */
export async function createPkcs12MacData(
	authenticatedSafe: Uint8Array,
	options: Pkcs12MacOptions,
): Promise<{
	/** DER-encoded MacData SEQUENCE. */
	readonly der: Uint8Array;
	/** Structured representation of the MAC parameters and digest. */
	readonly parsed: ParsedPkcs12MacData;
}> {
	if (options.type === 'pbmac1') {
		return await createPbmac1MacData(authenticatedSafe, options);
	}
	const iterations = options.iterations ?? 2048;
	if (!Number.isSafeInteger(iterations) || iterations <= 0) {
		throwPkcs12MacError(
			'invalid_iterations',
			`MacData iterations must be a positive safe integer, got ${iterations}`,
		);
	}
	const salt = options.salt ?? getCrypto().getRandomValues(new Uint8Array(16));
	const mac = await computePkcs12Mac(authenticatedSafe, options.password, salt, iterations);
	const der = encodeMacData(
		sequence([objectIdentifier(SHA256.oid), nullValue()]),
		mac,
		salt,
		iterations,
	);
	return {
		der,
		parsed: {
			type: 'pkcs12-kdf',
			digestAlgorithmOid: SHA256.oid,
			digestAlgorithmName: SHA256.name,
			digestHex: toHex(mac),
			saltHex: toHex(salt),
			iterations,
			verification: 'valid',
		},
	};
}

/** Machine-readable failure reason for {@linkcode parsePkcs12MacData}. */
export type ParsePkcs12MacDataErrorCode =
	| Exclude<DecodeFailureCode, 'unsupported'>
	| 'kdf_iterations_exceeded'
	| 'password_not_bmp_string'
	| 'password_not_utf8'
	| 'unsupported_mac_algorithm'
	| 'weak_mac_key_length';

type ThrownMacDataErrorCode = Exclude<
	ParsePkcs12MacDataErrorCode,
	DecodeFailureCode | 'kdf_iterations_exceeded'
>;

const THROWN_MAC_DATA_ERROR_CODES = [
	'password_not_bmp_string',
	'password_not_utf8',
	'unsupported_mac_algorithm',
	'weak_mac_key_length',
] as const satisfies readonly ThrownMacDataErrorCode[];

/** Options for {@linkcode parsePkcs12MacData} and {@linkcode parsePkcs12MacDataOrThrow}. */
export type ParsePkcs12MacDataOptions = KdfLimitOptions;

/** Structured failure payload for MacData parsing. */
export interface ParsePkcs12MacDataFailure extends Micro509Error<ParsePkcs12MacDataErrorCode> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/** Success-or-failure result from {@linkcode parsePkcs12MacData}. */
export type ParsePkcs12MacDataResult =
	| { readonly ok: true; readonly value: ParsedPkcs12MacData }
	| ErrorResult<ParsePkcs12MacDataErrorCode, Record<never, never>, ParsePkcs12MacDataFailure>;

/**
 * Throwing core for {@linkcode parsePkcs12MacData}. When `password` is
 * provided, verifies the MAC and reports the outcome in `verification`, and
 * throws before deriving when the iteration count exceeds
 * `options.maxKdfIterations` or {@linkcode Number.MAX_SAFE_INTEGER}. The
 * default limit is `100_000` for the PKCS#12 KDF and `2_000_000` for the
 * PBKDF2 behind PBMAC1. Without `password` no key is derived, so
 * `options.maxKdfIterations` is not applied and `verification` is
 * `'unchecked'`. Throws a {@linkcode ResultError} carrying a
 * {@linkcode ParsePkcs12MacDataErrorCode} for an unsupported MAC, a PBMAC1 key
 * length below 20 octets, or a password the MAC cannot encode.
 */
export async function parsePkcs12MacDataOrThrow(
	der: Uint8Array,
	authenticatedSafe: Uint8Array,
	password?: string,
	options?: ParsePkcs12MacDataOptions,
): Promise<ParsedPkcs12MacData> {
	const pkcs12Budget = createKdfBudget(options, DEFAULT_MAX_PKCS12_MAC_ITERATIONS);
	const pbkdf2Budget = createKdfBudget(options, DEFAULT_MAX_KDF_ITERATIONS);
	const top = readSequenceChildren(der);
	const digestInfo = top[0];
	const salt = top[1];
	const iterations = top[2];
	if (
		(top.length !== 2 && top.length !== 3) ||
		digestInfo === undefined ||
		salt === undefined ||
		salt.tag !== 0x04 ||
		(iterations !== undefined && iterations.tag !== 0x02)
	) {
		throw new Error('Malformed MacData');
	}
	const digestInfoDer = der.slice(digestInfo.start - digestInfo.headerLength, digestInfo.end);
	const digestInfoChildren = readSequenceChildren(digestInfoDer);
	const algorithm = digestInfoChildren[0];
	const digest = digestInfoChildren[1];
	if (
		digestInfoChildren.length !== 2 ||
		algorithm === undefined ||
		digest === undefined ||
		digest.tag !== 0x04
	) {
		throw new Error('Malformed DigestInfo');
	}
	const algorithmDer = digestInfoDer.slice(algorithm.start - algorithm.headerLength, algorithm.end);
	const algorithmChildren = readSequenceChildren(algorithmDer);
	if (algorithmChildren.length !== 1 && algorithmChildren.length !== 2) {
		throw new Error('MacData algorithm missing');
	}
	const { oid: digestAlgorithmOid, parameters } = decodeAlgorithmFields(
		algorithmChildren,
		'MacData algorithm',
	);
	if (digestAlgorithmOid === OIDS.pbmac1) {
		return await verifyPbmac1MacData(
			algorithmDer,
			parameters,
			digest.value,
			authenticatedSafe,
			password,
			pbkdf2Budget,
		);
	}
	if (digestAlgorithmOid !== SHA256.oid) {
		throwMacDataError(
			'unsupported_mac_algorithm',
			`Only SHA-256 PKCS#12 MAC and PBMAC1 are supported, got ${describeHashAlgorithm(digestAlgorithmOid)}`,
		);
	}
	const parsedIterations =
		iterations === undefined
			? 1
			: decodeMacIterations(iterations.value, pkcs12Budget, password, 'MacData iterations');
	if (parsedIterations === 0) {
		throw new Error('MacData iterations must be a positive safe integer');
	}
	const unchecked = {
		type: 'pkcs12-kdf',
		digestAlgorithmOid,
		digestAlgorithmName: describeHashAlgorithm(digestAlgorithmOid),
		digestHex: toHex(digest.value),
		saltHex: toHex(salt.value),
		iterations: parsedIterations,
		verification: 'unchecked',
	} as const;
	if (password === undefined) {
		return unchecked;
	}
	chargeKdfBudget(pkcs12Budget, parsedIterations);
	const expected = await computePkcs12Mac(
		authenticatedSafe,
		password,
		salt.value,
		parsedIterations,
	);
	return {
		...unchecked,
		verification: equalDigestBytes(expected, digest.value) ? 'valid' : 'invalid',
	};
}

/**
 * Decodes a DER-encoded MacData block. When `password` is provided, verifies
 * the MAC and reports the outcome in `verification`.
 *
 * Returns a typed failure (`code: 'malformed'`) on malformed input, an
 * iteration count below 1, or a PBMAC1 iteration count above 4294967295,
 * `'unsupported_mac_algorithm'` for a MAC other than
 * the RFC 7292 SHA-256 MAC or a PBMAC1 variant this implementation does not
 * handle, `'weak_mac_key_length'` for a PBMAC1 key length below 20 octets,
 * `'password_not_bmp_string'` when an RFC 7292 password contains a UTF-16
 * surrogate, U+FFFE or U+FFFF, and `'password_not_utf8'` when a PBMAC1 password contains an
 * unpaired UTF-16 surrogate. With a `password`, returns
 * `code: 'kdf_iterations_exceeded'` when the iteration count exceeds
 * `options.maxKdfIterations`, or an RFC 7292 MAC count exceeds
 * {@linkcode Number.MAX_SAFE_INTEGER}. Without a `password` no key is derived:
 * `options.maxKdfIterations` is not applied, an RFC 7292 MAC count above
 * {@linkcode Number.MAX_SAFE_INTEGER} is `'malformed'`, and `verification` is
 * `'unchecked'`. For the throwing form use {@linkcode parsePkcs12MacDataOrThrow}.
 */
export async function parsePkcs12MacData(
	der: Uint8Array,
	authenticatedSafe: Uint8Array,
	password?: string,
	options?: ParsePkcs12MacDataOptions,
): Promise<ParsePkcs12MacDataResult> {
	try {
		return successResult(
			await parsePkcs12MacDataOrThrow(der, authenticatedSafe, password, options),
		);
	} catch (error) {
		rethrowIfInvariant(error);
		if (isKdfIterationLimitError(error)) {
			return failureResult('kdf_iterations_exceeded', error.message);
		}
		if (isResultError(error)) {
			const code = THROWN_MAC_DATA_ERROR_CODES.find((candidate) => candidate === error.code);
			if (code !== undefined) {
				return failureResult(code, error.error.message);
			}
		}
		return decodeFailureResult(error, DECODE_LIMIT_CODES, 'Malformed MacData');
	}
}

function decodeMacIterations(
	content: Uint8Array,
	budget: KdfBudget,
	password: string | undefined,
	label: string,
): number {
	const magnitude = decodeIntegerMagnitude(content, label);
	if (magnitude.type === 'safe') {
		return magnitude.value;
	}
	if (password !== undefined) {
		chargeKdfBudget(budget, Number.POSITIVE_INFINITY);
	}
	throw new Error(`${label} too large for safe number (${content.length} bytes)`);
}

/** Derives an HMAC-SHA-256 key via the PKCS#12 KDF and signs the AuthenticatedSafe. */
async function computePkcs12Mac(
	authenticatedSafe: Uint8Array,
	password: string,
	salt: Uint8Array,
	iterations: number,
): Promise<Uint8Array> {
	const keyBytes = await derivePkcs12Key(password, salt, iterations, 3, SHA256.bytes);
	return await hmac(authenticatedSafe, keyBytes, SHA256.name);
}

/**
 * PKCS#12 key derivation with SHA-256 (RFC 7292 Appendix B). `id` selects the purpose:
 * 1 for key material, 2 for an IV, 3 for a MAC key.
 *
 * @throws {ResultError} with code `password_not_bmp_string` when the password contains a
 * UTF-16 surrogate, U+FFFE or U+FFFF.
 */
export async function derivePkcs12Key(
	password: string,
	salt: Uint8Array,
	iterations: number,
	id: 1 | 2 | 3,
	length: number,
): Promise<Uint8Array> {
	const { bytes: u, blockBytes: v } = SHA256;
	const D = new Uint8Array(v).fill(id);
	const passwordBytes = encodePkcs12Password(password);
	const I = concatBytes([repeatToMultiple(salt, v), repeatToMultiple(passwordBytes, v)]);
	const blocks = Math.ceil(length / u);
	const output = new Uint8Array(blocks * u);
	for (let index = 0; index < blocks; index += 1) {
		let A = await digestSha256(concatBytes([D, I]));
		for (let round = 1; round < iterations; round += 1) {
			A = await digestSha256(A);
		}
		output.set(A, index * u);
		if (index + 1 === blocks) {
			break;
		}
		const B = repeatToLength(A, v);
		for (let offset = 0; offset < I.length; offset += v) {
			addBlockInPlace(I.subarray(offset, offset + v), B);
		}
	}
	return output.slice(0, length);
}

/** SHA-256 hash via WebCrypto. */
async function digestSha256(bytes: Uint8Array): Promise<Uint8Array> {
	return new Uint8Array(await getCrypto().subtle.digest(SHA256.name, toArrayBuffer(bytes)));
}

/** Encodes a password as a null-terminated BMPString, two big-endian bytes per character (RFC 7292 B.1). */
function encodePkcs12Password(password: string): Uint8Array {
	const out = new Uint8Array((password.length + 1) * 2);
	for (let index = 0; index < password.length; index += 1) {
		const code = password.charCodeAt(index);
		if (code >= 0xd800 && code <= 0xdfff) {
			throwPkcs12MacError(
				'password_not_bmp_string',
				`PKCS#12 password is not a BMPString: UTF-16 surrogate 0x${code.toString(16)} at index ${index}`,
			);
		}
		if (code >= 0xfffe) {
			throwPkcs12MacError(
				'password_not_bmp_string',
				`PKCS#12 password is not a BMPString: U+${code.toString(16).toUpperCase()} at index ${index}`,
			);
		}
		out[index * 2] = code >> 8;
		out[index * 2 + 1] = code & 0xff;
	}
	return out;
}

/** Repeats `bytes` to the nearest multiple of `size`. */
function repeatToMultiple(bytes: Uint8Array, size: number): Uint8Array {
	if (bytes.length === 0) {
		return new Uint8Array();
	}
	return repeatToLength(bytes, size * Math.ceil(bytes.length / size));
}

/** Cyclically repeats `bytes` to fill exactly `length` bytes. */
function repeatToLength(bytes: Uint8Array, length: number): Uint8Array {
	const out = new Uint8Array(length);
	for (let index = 0; index < length; index += 1) {
		out[index] = bytes[index % bytes.length] ?? 0;
	}
	return out;
}

/** Big-endian add-with-carry of `addend` into `block`, modifying `block` in place. */
function addBlockInPlace(block: Uint8Array, addend: Uint8Array): void {
	let carry = 1;
	for (let index = block.length - 1; index >= 0; index -= 1) {
		const sum = (block[index] ?? 0) + (addend[index] ?? 0) + carry;
		block[index] = sum & 0xff;
		carry = sum >> 8;
	}
}
