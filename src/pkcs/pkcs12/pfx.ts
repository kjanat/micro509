/**
 * PKCS#12/PFX container creation and parsing.
 *
 * Builds and decodes PFX archives containing certificate bags, private-key bags,
 * optional PBES2 encryption, and PKCS#12 MAC integrity verification.
 *
 * @module
 */

import { decodeIntegerNumber, decodeObjectIdentifier } from '#micro509/internal/asn1/asn1';
import type { BerElement } from '#micro509/internal/asn1/ber';
import {
	berPrimitiveContent,
	berSequenceChildren,
	berStringContent,
	berToDefiniteLength,
	readBerRoot,
} from '#micro509/internal/asn1/ber';
import {
	DECODE_LIMIT_CODES,
	DECODE_REFUSAL_CODES,
	decodeRefusalOf,
} from '#micro509/internal/asn1/decode-refusal';
import {
	explicitContext,
	integerFromNumber,
	objectIdentifier,
	octetString,
	sequence,
	tlv,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import type { KdfBudget, KdfLimitOptions } from '#micro509/internal/password/budget';
import { createKdfBudget, isKdfIterationLimitError } from '#micro509/internal/password/budget';
import { isWrongPasswordError } from '#micro509/internal/password/errors';
import { decryptPbes2, encryptPbes2 } from '#micro509/internal/password/pbes2';
import { base64Encode } from '#micro509/internal/shared/base64';
import type { EncryptedPkcs8Options } from '#micro509/keys/private/encrypted-pkcs8';
import { exportPkcs8Der } from '#micro509/keys/private/pkcs8';
import { pemEncode, splitPemBlocksOrThrow } from '#micro509/pem/pem';
import type {
	ParsedPfxBag,
	PfxCertificateBagInput,
	PfxCertificateSource,
	PfxPrivateKeyBagInput,
	PfxPrivateKeySource,
} from '#micro509/pkcs/pkcs12/bags';
import {
	createCertificateBag,
	createPrivateKeyBag,
	parseSafeBag,
} from '#micro509/pkcs/pkcs12/bags';
import { extractContextChild, extractContextOctetString } from '#micro509/pkcs/pkcs12/ber';
import { createPkcs12MacData, parsePkcs12MacData } from '#micro509/pkcs/pkcs12/mac';
import type { ParsedPkcs12MacData, Pkcs12MacOptions } from '#micro509/pkcs/pkcs12/mac-data';
import type { DecodeFailureCode, ErrorResult, Micro509Error } from '#micro509/result/result';
import { failureResult, isResultError, rethrowIfInvariant } from '#micro509/result/result';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';

/** Input for {@linkcode createPfx}. */
export interface CreatePfxInput {
	/** Certificates to include as certBag entries. */
	readonly certificates?: readonly PfxCertificateBagInput[];
	/** Private keys to include as keyBag entries. */
	readonly privateKeys?: readonly PfxPrivateKeyBagInput[];
	/** PBES2 encryption settings for the key-bag ContentInfo. Omit for unencrypted. */
	readonly encryption?: PfxEncryptionOptions;
	/** PKCS#12 MAC integrity settings: the RFC 7292 MAC or RFC 9879 PBMAC1. Omit to skip MAC generation. */
	readonly mac?: Pkcs12MacOptions;
}

/** PBES2 encryption settings for PFX key-bag protection. Alias of {@linkcode EncryptedPkcs8Options}. */
export type PfxEncryptionOptions = EncryptedPkcs8Options;

/** Options for {@linkcode parsePfxDer} and {@linkcode parsePfxPem}. */
export interface ParsePfxOptions extends KdfLimitOptions {
	/** Password used to decrypt PBES2-encrypted ContentInfo entries. Also used for MAC verification when `macPassword` is omitted. */
	readonly password?: string;
	/** Separate password for MAC verification. Falls back to `password` when omitted. */
	readonly macPassword?: string;
}

/** DER, PEM, and base64 encodings of a PFX container produced by {@linkcode createPfx}. */
export interface PfxMaterial {
	/** Raw DER-encoded PFX bytes. */
	readonly der: Uint8Array;
	/** PEM-armored PFX (`-----BEGIN PKCS12-----`). */
	readonly pem: string;
	/** Base64-encoded DER (no PEM armor). */
	readonly base64: string;
}

/** Fully decoded PFX container returned by {@linkcode parsePfxDer} / {@linkcode parsePfxPem}. */
export interface ParsedPfx {
	/** All SafeBags in the PFX, including unknown types. */
	readonly bags: readonly ParsedPfxBag[];
	/** Convenience: only the parsed certificates extracted from certBag entries. */
	readonly certificates: readonly ParsedCertificate[];
	/** Convenience: raw PKCS#8 DER of each private key extracted from keyBag entries. */
	readonly privateKeys: readonly Uint8Array[];
	/** MAC verification metadata, present when the PFX includes a MacData block. */
	readonly macData?: ParsedPkcs12MacData;
}

// Result types for PFX parsing

/** Error codes returned by {@linkcode parsePfxDer} and {@linkcode parsePfxPem}. */
export type ParsePfxErrorCode =
	| DecodeFailureCode
	| 'invalid_password'
	| 'provider_failure'
	| 'password_required'
	| 'kdf_iterations_exceeded'
	| 'password_not_bmp_string'
	| 'password_not_utf8'
	| 'unsupported_mac_algorithm'
	| 'weak_mac_key_length';

/** Error payload for a failed PFX parse. */
export interface ParsePfxFailure extends Micro509Error<ParsePfxErrorCode> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/** Success-or-failure result from {@linkcode parsePfxDer} / {@linkcode parsePfxPem}. */
export type ParsePfxResult =
	| {
			/** Parse succeeded. */
			readonly ok: true;
			/** Decoded PFX container. */
			readonly value: ParsedPfx;
	  }
	| ErrorResult<ParsePfxErrorCode, Record<never, never>, ParsePfxFailure>;

// Result types for PFX creation

/**
 * Caller-correctable failure code from {@linkcode createPfx}.
 *
 * The only parse boundary in creation is the certificate source: it is
 * normalized from untrusted PEM/DER. Private keys are either a WebCrypto
 * `CryptoKey` (platform errors stay throws) or raw PKCS#8 bytes passed through
 * unvalidated, so there is no distinct `invalid_private_key` failure to model.
 */
export type CreatePfxErrorCode = 'invalid_certificate';

/** Error payload for a failed PFX creation. */
export interface CreatePfxFailure extends Micro509Error<CreatePfxErrorCode> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/** Success-or-failure result from {@linkcode createPfx}. */
export type CreatePfxResult =
	| {
			/** Creation succeeded. */
			readonly ok: true;
			/** DER, PEM, and base64 forms of the PFX container. */
			readonly value: PfxMaterial;
	  }
	| ErrorResult<CreatePfxErrorCode, Record<never, never>, CreatePfxFailure>;

// createPfx

/**
 * Builds a PKCS#12/PFX archive containing certificates and/or private keys.
 *
 * When `encryption` is provided, the key-bag ContentInfo is PBES2-encrypted.
 * When `mac` is provided, a PKCS#12 MAC integrity block is appended.
 *
 * Returns a {@linkcode CreatePfxResult}: the container material on success, or a
 * typed `invalid_certificate` failure when a certificate source is not a single
 * PEM/DER certificate.
 *
 * When `mac` is provided, `mac.type` selects the RFC 7292 MAC (the default) or
 * RFC 9879 PBMAC1.
 *
 * @throws {ResultError} with a {@linkcode CreatePkcs12MacDataErrorCode} when `mac.iterations`
 * is out of range or `mac.password` cannot be encoded for the selected MAC, and with
 * {@linkcode PfxEncoderErrorCode} `invalid_friendly_name` when a bag `friendlyName` is not a
 * BMPString of 1 to 255 characters.
 *
 * @example
 * ```ts
 * import { createPfx, unwrap } from 'micro509';
 *
 * const result = await createPfx({
 *   certificates: [{ certificate: certPem }],
 *   privateKeys: [{ privateKey: keyPair.privateKey }],
 *   encryption: { password: 's3cret' },
 *   mac: { password: 's3cret' },
 * });
 * if (result.ok) {
 *   const pfx = result.value; // pfx.der, pfx.pem, pfx.base64
 * }
 * // or, when inputs are already validated: const pfx = unwrap(result);
 * ```
 */
export async function createPfx(input: CreatePfxInput): Promise<CreatePfxResult> {
	const certificateBags: Uint8Array[] = [];
	const privateKeyBags: Uint8Array[] = [];
	for (const certificate of input.certificates ?? []) {
		// normalizeCertificate parses untrusted PEM/DER and throws on malformed
		// input — a caller-correctable trust boundary, so map it to a typed failure.
		let certificateDer: Uint8Array;
		try {
			certificateDer = normalizeCertificate(certificate.certificate);
		} catch {
			return pfxCreationFailure(
				'invalid_certificate',
				'Each PFX certificate source must be a single PEM or DER certificate',
			);
		}
		certificateBags.push(createCertificateBag(certificateDer, certificate.attributes));
	}
	for (const privateKey of input.privateKeys ?? []) {
		privateKeyBags.push(
			createPrivateKeyBag(await normalizePrivateKey(privateKey.privateKey), privateKey.attributes),
		);
	}
	const contentInfos: Uint8Array[] = [];
	if (certificateBags.length > 0) {
		contentInfos.push(createDataContentInfo(sequence(certificateBags)));
	}
	if (privateKeyBags.length > 0) {
		const safeContents = sequence(privateKeyBags);
		contentInfos.push(
			input.encryption === undefined
				? createDataContentInfo(safeContents)
				: await createEncryptedDataContentInfo(safeContents, input.encryption),
		);
	}
	const authenticatedSafe = sequence(contentInfos);
	const macData =
		input.mac === undefined ? undefined : await createPkcs12MacData(authenticatedSafe, input.mac);
	const der = sequence([
		integerFromNumber(3),
		createDataContentInfo(authenticatedSafe),
		...(macData === undefined ? [] : [macData.der]),
	]);
	return {
		ok: true,
		value: {
			der,
			pem: pemEncode('PKCS12', der),
			base64: base64Encode(der),
		},
	};
}

/** Shorthand for constructing a PFX creation failure result. */
function pfxCreationFailure(
	code: CreatePfxErrorCode,
	message: string,
): ErrorResult<CreatePfxErrorCode, Record<never, never>, CreatePfxFailure> {
	return failureResult(code, message);
}

// parsePfxDer / parsePfxPem — Result-returning

/**
 * Decodes a BER- or DER-encoded PKCS#12/PFX container into its constituent bags.
 *
 * The PFX, AuthenticatedSafe and SafeContents layers accept BER: indefinite and
 * non-minimal lengths and constructed OCTET STRINGs. The MAC is verified over the
 * AuthenticatedSafe octets as received. Certificates and private keys inside the
 * bags must be DER.
 *
 * Returns a result union — check `ok` before accessing `value`.
 * Encrypted containers require `options.password`. MAC verification uses
 * `options.macPassword` (falls back to `options.password`).
 *
 * @example
 * ```ts
 * import { parsePfxDer } from 'micro509';
 *
 * const result = await parsePfxDer(pfxBytes, { password: 's3cret' });
 * if (result.ok) {
 *   console.log(result.value.certificates.length);
 * }
 * ```
 */
export async function parsePfxDer(
	der: Uint8Array,
	options?: ParsePfxOptions,
): Promise<ParsePfxResult> {
	return await parsePfxDerWithBudget(der, options, createKdfBudget(options));
}

async function parsePfxDerWithBudget(
	der: Uint8Array,
	options: ParsePfxOptions | undefined,
	budget: KdfBudget,
): Promise<ParsePfxResult> {
	try {
		const topLevel = berSequenceChildren(readBerRoot(der));
		if (topLevel.length < 2 || topLevel.length > 3) {
			return pfxFailure('malformed', 'Malformed PFX structure');
		}
		const version = topLevel[0];
		const authSafe = topLevel[1];
		if (version === undefined || authSafe === undefined) {
			return pfxFailure('malformed', 'Malformed PFX structure');
		}
		if (decodeIntegerNumber(berPrimitiveContent(der, version, 0x02)) !== 3) {
			return pfxFailure('malformed', 'Unsupported PFX version');
		}
		const authenticatedSafeOctets = extractContentInfoData(der, authSafe);
		const macElement = topLevel[2];
		let macData: ParsedPkcs12MacData | undefined;
		if (macElement !== undefined) {
			const macResult = await verifyPfxMacData(
				berToDefiniteLength(der, macElement),
				authenticatedSafeOctets,
				options,
			);
			if (macResult.error !== undefined) {
				return macResult.error;
			}
			macData = macResult.macData;
		}
		// All encrypted SafeContents share this budget. MacData applies its own
		// limit for the selected integrity profile before any bags are read.
		const bags: ParsedPfxBag[] = [];
		for (const contentInfo of berSequenceChildren(readBerRoot(authenticatedSafeOctets))) {
			const safeContentsResult = await extractSafeContents(
				authenticatedSafeOctets,
				contentInfo,
				options,
				budget,
			);
			if (safeContentsResult.error !== undefined) {
				return safeContentsResult.error;
			}
			const safeContents = safeContentsResult.data;
			for (const bag of berSequenceChildren(safeContentsResult.root)) {
				bags.push(parseSafeBag(safeContents, bag));
			}
		}
		return {
			ok: true,
			value: {
				bags,
				certificates: bags.flatMap((bag) => (bag.kind === 'certificate' ? [bag.certificate] : [])),
				privateKeys: bags.flatMap((bag) => (bag.kind === 'privateKey' ? [bag.pkcs8Der] : [])),
				...(macData === undefined ? {} : { macData }),
			},
		};
	} catch (error) {
		rethrowIfInvariant(error);
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? pfxFailure('malformed', 'Malformed PFX structure')
			: pfxFailure(refusal.code, refusal.message);
	}
}

/**
 * Decodes a PEM-armored PKCS#12/PFX container. Expects exactly one `PKCS12` block.
 *
 * Delegates to {@linkcode parsePfxDer} after PEM decoding.
 *
 * @example
 * ```ts
 * import { parsePfxPem } from 'micro509';
 *
 * const result = await parsePfxPem(pfxPemString, { password: 's3cret' });
 * if (result.ok) {
 *   console.log(result.value.privateKeys.length);
 * }
 * ```
 */
export async function parsePfxPem(pem: string, options?: ParsePfxOptions): Promise<ParsePfxResult> {
	const budget = createKdfBudget(options);
	let bytes: Uint8Array;
	try {
		const blocks = splitPemBlocksOrThrow(pem).filter((block) => block.label === 'PKCS12');
		const block = blocks[0];
		if (block === undefined || blocks.length !== 1) {
			return pfxFailure('malformed', 'Expected exactly one PKCS12 PEM block');
		}
		bytes = block.bytes;
	} catch {
		return pfxFailure('malformed', 'Expected exactly one PKCS12 PEM block');
	}
	return await parsePfxDerWithBudget(bytes, options, budget);
}

// Private: PFX helpers

/** Shorthand for constructing a PFX parse failure result. */
function pfxFailure(
	code: ParsePfxErrorCode,
	message: string,
): ErrorResult<ParsePfxErrorCode, Record<never, never>, ParsePfxFailure> {
	return failureResult(code, message);
}

/** Unwraps a `data` ContentInfo to its inner OCTET STRING payload. */
function extractContentInfoData(source: Uint8Array, contentInfo: BerElement): Uint8Array {
	const { oid, content } = readContentInfo(source, contentInfo);
	if (oid !== OIDS.pkcs7Data) {
		throw new Error('Only passwordless data ContentInfo is supported');
	}
	return extractContextOctetString(source, content);
}

function readContentInfo(
	source: Uint8Array,
	contentInfo: BerElement,
): { readonly oid: string; readonly content: BerElement } {
	const children = berSequenceChildren(contentInfo);
	const contentType = children[0];
	const content = children[1];
	if (contentType === undefined || content === undefined || children.length !== 2) {
		throw new Error('Malformed ContentInfo');
	}
	return {
		oid: decodeObjectIdentifier(berPrimitiveContent(source, contentType, 0x06)),
		content,
	};
}

/** Extracts SafeContents bytes from a ContentInfo, decrypting if EncryptedData. */
async function extractSafeContents(
	source: Uint8Array,
	contentInfo: BerElement,
	options: ParsePfxOptions | undefined,
	budget: KdfBudget,
): Promise<
	| {
			readonly data: Uint8Array;
			readonly root: BerElement;
			readonly error?: undefined;
	  }
	| {
			readonly data?: undefined;
			readonly root?: undefined;
			readonly error: ErrorResult<ParsePfxErrorCode, Record<never, never>, ParsePfxFailure>;
	  }
> {
	let oid: string;
	let content: BerElement;
	try {
		({ oid, content } = readContentInfo(source, contentInfo));
	} catch (error) {
		rethrowIfInvariant(error);
		const refusal = decodeRefusalOf(error, DECODE_LIMIT_CODES);
		return {
			error:
				refusal === undefined
					? pfxFailure('malformed', 'Malformed ContentInfo')
					: pfxFailure(refusal.code, refusal.message),
		};
	}
	if (oid === OIDS.pkcs7Data) {
		const data = extractContextOctetString(source, content);
		return { data, root: readBerRoot(data) };
	}
	if (oid !== OIDS.pkcs7EncryptedData) {
		return {
			error: pfxFailure('malformed', 'Unsupported PFX ContentInfo type'),
		};
	}
	if (options?.password === undefined) {
		return {
			error: pfxFailure('password_required', 'Password required for encrypted PFX content'),
		};
	}
	const encryptedData = extractContextChild(content);
	let decrypted: Uint8Array;
	try {
		decrypted = await decryptEncryptedData(source, encryptedData, options.password, budget);
	} catch (error) {
		rethrowIfInvariant(error);
		if (isResultError(error) && error.code === 'provider_failure') {
			return { error: pfxFailure('provider_failure', error.error.message) };
		}
		if (isWrongPasswordError(error)) {
			return {
				error: pfxFailure('invalid_password', 'Invalid PFX password or encrypted content'),
			};
		}
		if (isKdfIterationLimitError(error)) {
			return { error: pfxFailure('kdf_iterations_exceeded', error.message) };
		}
		const refusal = decodeRefusalOf(error, DECODE_LIMIT_CODES);
		return {
			error:
				refusal === undefined
					? pfxFailure('malformed', 'Malformed PFX encrypted content')
					: pfxFailure(refusal.code, refusal.message),
		};
	}
	try {
		const root = readBerRoot(decrypted);
		berSequenceChildren(root);
		return { data: decrypted, root };
	} catch (error) {
		rethrowIfInvariant(error);
		const refusal = decodeRefusalOf(error, DECODE_LIMIT_CODES);
		if (refusal !== undefined) {
			return { error: pfxFailure(refusal.code, refusal.message) };
		}
		// AES-CBC padding is unauthenticated: a wrong key passes the padding
		// check ~1/256 of the time and "decrypts" to random bytes that are not
		// a SafeContents SEQUENCE — a wrong password, not malformed input.
		return {
			error: pfxFailure('invalid_password', 'Invalid PFX password or encrypted content'),
		};
	}
}

/** Wraps raw bytes in a `pkcs7-data` ContentInfo SEQUENCE. */
function createDataContentInfo(data: Uint8Array): Uint8Array {
	return sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(data))]);
}

/** PBES2-encrypts data and wraps it in a `pkcs7-encryptedData` ContentInfo. */
async function createEncryptedDataContentInfo(
	data: Uint8Array,
	options: PfxEncryptionOptions,
): Promise<Uint8Array> {
	const encryption = await encryptPbes2(data, options);
	const encryptedData = sequence([
		integerFromNumber(0),
		sequence([
			objectIdentifier(OIDS.pkcs7Data),
			encryption.algorithmIdentifierDer,
			tlv(0x80, encryption.encryptedData),
		]),
	]);
	return sequence([objectIdentifier(OIDS.pkcs7EncryptedData), explicitContext(0, encryptedData)]);
}

/** Exports a `CryptoKey` to PKCS#8 DER, or passes raw bytes through. */
function normalizePrivateKey(source: PfxPrivateKeySource): Promise<Uint8Array> {
	return source instanceof CryptoKey
		? exportPkcs8Der(source)
		: Promise.resolve(new Uint8Array(source));
}

/** Extracts DER bytes from a PEM string, or passes raw DER through. */
function normalizeCertificate(source: PfxCertificateSource): Uint8Array {
	if (typeof source === 'string') {
		const block = splitPemBlocksOrThrow(source).find(
			(candidate) => candidate.label === 'CERTIFICATE',
		);
		if (block === undefined) {
			throw new Error('Certificate PEM required');
		}
		return new Uint8Array(block.bytes);
	}
	if (source instanceof Uint8Array) {
		return new Uint8Array(source);
	}
	return new Uint8Array(source.der);
}

/** Parses the MacData block and verifies it against the AuthenticatedSafe when a password is given. */
async function verifyPfxMacData(
	macDataDer: Uint8Array,
	authenticatedSafe: Uint8Array,
	options: ParsePfxOptions | undefined,
): Promise<
	| { readonly macData: ParsedPkcs12MacData; readonly error?: undefined }
	| {
			readonly macData?: undefined;
			readonly error: ErrorResult<ParsePfxErrorCode, Record<never, never>, ParsePfxFailure>;
	  }
> {
	const macResult = await parsePkcs12MacData(
		macDataDer,
		authenticatedSafe,
		options?.macPassword ?? options?.password,
		options,
	);
	if (!macResult.ok) {
		return {
			error:
				macResult.code === 'malformed'
					? pfxFailure('malformed', 'Malformed PFX MacData')
					: pfxFailure(macResult.code, macResult.message),
		};
	}
	if (macResult.value.verification === 'invalid') {
		return {
			error: pfxFailure('invalid_password', 'Invalid PFX MAC password or corrupted content'),
		};
	}
	return { macData: macResult.value };
}

/** Decrypts a PKCS#7 EncryptedData structure using PBES2 with the given password. */
function decryptEncryptedData(
	source: Uint8Array,
	encryptedData: BerElement,
	password: string,
	budget: KdfBudget,
): Promise<Uint8Array> {
	const topLevel = berSequenceChildren(encryptedData);
	const version = topLevel[0];
	const encryptedContentInfo = topLevel[1];
	if (topLevel.length !== 2 || version === undefined || encryptedContentInfo === undefined) {
		throw new Error('Malformed EncryptedData');
	}
	if (decodeIntegerNumber(berPrimitiveContent(source, version, 0x02)) !== 0) {
		throw new Error('Malformed EncryptedData');
	}
	const contentInfoChildren = berSequenceChildren(encryptedContentInfo);
	const contentType = contentInfoChildren[0];
	const algorithm = contentInfoChildren[1];
	const encryptedContent = contentInfoChildren[2];
	if (
		contentType === undefined ||
		algorithm === undefined ||
		encryptedContent === undefined ||
		contentInfoChildren.length !== 3
	) {
		throw new Error('Malformed EncryptedContentInfo');
	}
	berPrimitiveContent(source, contentType, 0x06);
	return decryptPbes2(
		berToDefiniteLength(source, algorithm),
		berStringContent(source, encryptedContent, 0x80, 0x04),
		password,
		budget,
	);
}
