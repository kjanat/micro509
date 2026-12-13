/**
 * Decode certificates and certificate chains from DER and PEM.
 *
 * @module
 */

import {
	childrenOf,
	decodeIntegerNumber,
	parseTime,
	requireElement,
	signatureBits,
	toHex,
} from '#micro509/internal/asn1/asn1';
import { DECODE_REFUSAL_CODES, decodeFailureResult } from '#micro509/internal/asn1/decode-refusal';
import type { DerElement } from '#micro509/internal/asn1/der';
import { DEFAULT_MAX_DER_DEPTH, readSequenceChildren } from '#micro509/internal/asn1/der';
import {
	describePublicKeyAlgorithm,
	describeSignatureAlgorithm,
} from '#micro509/internal/crypto/algorithm-names';
import { optionalBytesEqual } from '#micro509/internal/shared/bytes';
import { pemDecodeOrThrow, splitPemBlocksOrThrow } from '#micro509/pem/pem';
import { rethrowIfInvariant, successResult } from '#micro509/result/result';
import type { ParsedAlgorithmIdentifier } from '#micro509/x509/algorithms';
import { parseAlgorithmIdentifier, parseSubjectPublicKeyInfo } from '#micro509/x509/algorithms';
import type {
	ParseCertificateChainResult,
	ParseCertificateResult,
	ParsedCertificate,
} from '#micro509/x509/certificate/model';
import type { ExtensionDecoderMap, ParseOptions } from '#micro509/x509/extensions/model';
import type { ParsedExtensions } from '#micro509/x509/extensions/read';
import { parseExtensionSequence, projectExtensionFields } from '#micro509/x509/extensions/read';
import { parseName } from '#micro509/x509/names/read';

interface ParsedTbsCertificateFields {
	readonly version: number;
	readonly serialNumber: DerElement;
	readonly tbsSignatureAlgorithm: DerElement;
	readonly issuer: DerElement;
	readonly validity: DerElement;
	readonly subject: DerElement;
	readonly subjectPublicKeyInfo: DerElement;
	readonly extensions?: DerElement;
}

interface ParsedCertificateVersionField {
	readonly version: number;
	readonly nextIndex: number;
}

/**
 * Throwing core for {@linkcode parseCertificateDer}.
 *
 * Decodes a DER-encoded X.509 certificate into a {@linkcode ParsedCertificate},
 * throwing on malformed input. All built-in extensions (basicConstraints,
 * keyUsage, subjectAltNames, etc.) are decoded automatically.\
 * Pass {@linkcode ParseOptions} to also decode custom extensions.
 *
 * @param der Raw DER bytes of an X.509 certificate.
 * @param options Custom extension decoders to apply during parsing.
 */
export function parseCertificateDerOrThrow<TMap extends ExtensionDecoderMap = Record<never, never>>(
	der: Uint8Array,
	options?: ParseOptions<TMap>,
): ParsedCertificate<TMap> {
	const topLevel = readSequenceChildren(der, { maxDepth: DEFAULT_MAX_DER_DEPTH });
	if (topLevel.length !== 3) {
		throw new Error('Malformed Certificate');
	}
	const tbsCertificate = requireElement(topLevel[0], 'TBSCertificate');
	const signatureAlgorithm = requireElement(topLevel[1], 'signatureAlgorithm');
	const signatureValue = requireElement(topLevel[2], 'signatureValue');
	const fields = parseTbsCertificateFields(der, tbsCertificate);
	const parsedExtensions = parseExtensionContainer(der, fields.extensions);
	const parsedValidity = parseValidity(der, fields.validity);
	const parsedSpki = parseSubjectPublicKeyInfo(der, fields.subjectPublicKeyInfo);
	const parsedTbsSignatureAlgorithm = parseAlgorithmIdentifier(der, fields.tbsSignatureAlgorithm);
	const parsedSignatureAlgorithm = parseAlgorithmIdentifier(der, signatureAlgorithm);
	assertMatchingCertificateSignatureAlgorithms(
		parsedTbsSignatureAlgorithm,
		parsedSignatureAlgorithm,
	);
	const extensionFields = projectExtensionFields(parsedExtensions, options);

	return {
		der: new Uint8Array(der),
		version: fields.version,
		serialNumberHex: toHex(fields.serialNumber.value),
		tbsCertificateDer: der.slice(
			tbsCertificate.start - tbsCertificate.headerLength,
			tbsCertificate.end,
		),
		subjectPublicKeyInfoDer: der.slice(
			fields.subjectPublicKeyInfo.start - fields.subjectPublicKeyInfo.headerLength,
			fields.subjectPublicKeyInfo.end,
		),
		...signatureBits(signatureValue),
		issuer: parseName(der, fields.issuer),
		subject: parseName(der, fields.subject),
		notBefore: parsedValidity.notBefore,
		notAfter: parsedValidity.notAfter,
		signatureAlgorithmOid: parsedSignatureAlgorithm.oid,
		signatureAlgorithmName: describeSignatureAlgorithm(
			parsedSignatureAlgorithm.oid,
			parsedSignatureAlgorithm.parametersDer,
		),
		...(parsedSignatureAlgorithm.parametersDer !== undefined
			? { signatureAlgorithmParametersDer: parsedSignatureAlgorithm.parametersDer }
			: {}),
		publicKeyAlgorithmOid: parsedSpki.oid,
		publicKeyAlgorithmName: describePublicKeyAlgorithm(parsedSpki.oid, parsedSpki.parametersOid),
		...(parsedSpki.parametersDer !== undefined
			? { publicKeyAlgorithmParametersDer: parsedSpki.parametersDer }
			: {}),
		...(parsedSpki.parametersOid !== undefined
			? { publicKeyParametersOid: parsedSpki.parametersOid }
			: {}),
		extensions: parsedExtensions.all,
		...extensionFields,
	};
}

/** Extracts and validates the structural fields of a TBSCertificate sequence. */
function parseTbsCertificateFields(
	der: Uint8Array,
	tbsCertificate: DerElement,
): ParsedTbsCertificateFields {
	const tbsChildren = childrenOf(der, tbsCertificate);
	const versionField = parseCertificateVersionField(der, tbsChildren);
	const version = versionField.version;
	const index = versionField.nextIndex;
	const serialNumber = requireElement(tbsChildren[index], 'serialNumber');
	if (serialNumber.tag !== 0x02) {
		throw new Error('serialNumber must use INTEGER');
	}
	const cursor = validateOptionalTbsCertificateFields(tbsChildren, index + 6, version);
	return {
		version,
		serialNumber,
		tbsSignatureAlgorithm: requireElement(tbsChildren[index + 1], 'TBSCertificate signature'),
		issuer: requireElement(tbsChildren[index + 2], 'issuer'),
		validity: requireElement(tbsChildren[index + 3], 'validity'),
		subject: requireElement(tbsChildren[index + 4], 'subject'),
		subjectPublicKeyInfo: requireElement(tbsChildren[index + 5], 'subjectPublicKeyInfo'),
		...(tbsChildren[cursor - 1]?.tag === 0xa3 ? { extensions: tbsChildren[cursor - 1] } : {}),
	};
}

function parseCertificateVersionField(
	der: Uint8Array,
	tbsChildren: readonly DerElement[],
): ParsedCertificateVersionField {
	const maybeVersion = tbsChildren[0];
	if (maybeVersion?.tag !== 0xa0) {
		return { version: 1, nextIndex: 0 };
	}
	const versionChildren = childrenOf(der, maybeVersion);
	const versionElement = requireElement(versionChildren[0], 'version INTEGER');
	if (versionChildren.length !== 1 || versionElement.tag !== 0x02) {
		throw new Error('version must use INTEGER');
	}
	const version = decodeIntegerNumber(versionElement.value) + 1;
	if (version < 1 || version > 3) {
		throw new Error(`Unsupported certificate version: ${String(version)}`);
	}
	return { version, nextIndex: 1 };
}

function validateOptionalTbsCertificateFields(
	tbsChildren: readonly DerElement[],
	startCursor: number,
	version: number,
): number {
	let cursor = startCursor;
	if (tbsChildren[cursor]?.tag === 0x81) {
		validateCertificateUniqueId(tbsChildren[cursor], version, 'issuerUniqueID');
		cursor += 1;
	}
	if (tbsChildren[cursor]?.tag === 0x82) {
		validateCertificateUniqueId(tbsChildren[cursor], version, 'subjectUniqueID');
		cursor += 1;
	}
	if (tbsChildren[cursor]?.tag === 0xa3) {
		if (version !== 3) {
			throw new Error('extensions require certificate version 3');
		}
		cursor += 1;
	}
	if (cursor !== tbsChildren.length) {
		throw new Error(
			`Unsupported TBSCertificate field tag: ${String(requireElement(tbsChildren[cursor], 'TBSCertificate field').tag)}`,
		);
	}
	return cursor;
}

function validateCertificateUniqueId(
	element: DerElement | undefined,
	version: number,
	label: string,
): void {
	const uniqueIdElement = requireElement(element, label);
	if (version < 2) {
		throw new Error(`${label} requires certificate version 2 or 3`);
	}
	validateImplicitBitStringContent(uniqueIdElement.value, label);
}

/**
 * Decode a DER-encoded X.509 certificate into a {@linkcode ParsedCertificate}.
 *
 * @example
 * ```ts
 * import { parseCertificateDer } from 'micro509';
 *
 * const result = parseCertificateDer(derBytes);
 * if (result.ok) {
 * 	console.log(result.value.subject.values.commonName); // "example.com"
 * }
 * ```
 *
 * @param der Raw DER bytes of an X.509 certificate.
 * @param options Custom extension decoders to apply during parsing.
 */
export function parseCertificateDer<TMap extends ExtensionDecoderMap = Record<never, never>>(
	der: Uint8Array,
	options?: ParseOptions<TMap>,
): ParseCertificateResult<TMap> {
	try {
		return successResult(parseCertificateDerOrThrow(der, options));
	} catch (error) {
		rethrowIfInvariant(error);
		return decodeFailureResult(error, DECODE_REFUSAL_CODES, 'Malformed certificate');
	}
}

/**
 * Decode a PEM-encoded X.509 certificate into a {@linkcode ParsedCertificate}.
 *
 * Expects a single `-----BEGIN CERTIFICATE-----` block. For bundles
 * containing multiple certificates, use {@linkcode parseCertificateChainPem}.
 *
 * @example
 * Throws on malformed input. For a typed failure instead, use the
 * Result-returning {@linkcode parseCertificatePem}.
 *
 * ```ts
 * const certificate = parseCertificatePemOrThrow(pemString); // throws if malformed
 * console.log(certificate.issuer.values.organization); // "Let's Encrypt"
 * ```
 *
 * @param pem PEM string with a CERTIFICATE block.
 * @param options Custom extension decoders to apply during parsing.
 */
export function parseCertificatePemOrThrow<TMap extends ExtensionDecoderMap = Record<never, never>>(
	pem: string,
	options?: ParseOptions<TMap>,
): ParsedCertificate<TMap> {
	return parseCertificateDerOrThrow(pemDecodeOrThrow('CERTIFICATE', pem), options);
}

/**
 * Decode a PEM-encoded X.509 certificate into a {@linkcode ParsedCertificate}.
 *
 * Expects a single `-----BEGIN CERTIFICATE-----` block. For bundles
 * containing multiple certificates, use {@linkcode parseCertificateChainPem}.
 *
 * **Synchronous:** returns a {@linkcode ParseCertificateResult} directly. Do
 * not `await` this function.
 *
 * @param pem PEM string with a CERTIFICATE block.
 * @param options Custom extension decoders to apply during parsing.
 */
export function parseCertificatePem<TMap extends ExtensionDecoderMap = Record<never, never>>(
	pem: string,
	options?: ParseOptions<TMap>,
): ParseCertificateResult<TMap> {
	try {
		return successResult(parseCertificatePemOrThrow(pem, options));
	} catch (error) {
		rethrowIfInvariant(error);
		return decodeFailureResult(error, DECODE_REFUSAL_CODES, 'Malformed certificate');
	}
}

/**
 * Decode a PEM bundle containing one or more certificates, throwing on malformed input.
 *
 * Non-CERTIFICATE blocks (e.g. private keys) are silently skipped.
 *
 * @param pemBundle PEM text that may contain multiple CERTIFICATE blocks.
 * @param options Custom extension decoders to apply during parsing.
 */
export function parseCertificateChainPemOrThrow<
	TMap extends ExtensionDecoderMap = Record<never, never>,
>(pemBundle: string, options?: ParseOptions<TMap>): readonly ParsedCertificate<TMap>[] {
	return splitPemBlocksOrThrow(pemBundle)
		.filter((block) => block.label === 'CERTIFICATE')
		.map((block) => parseCertificateDerOrThrow(block.bytes, options));
}

/**
 * Decode a PEM bundle containing one or more certificates.
 *
 * Non-CERTIFICATE blocks (e.g. private keys) are silently skipped. Returns a
 * typed `malformed` failure for invalid PEM or certificate DER.
 *
 * @param pemBundle PEM text that may contain multiple CERTIFICATE blocks.
 * @param options Custom extension decoders to apply during parsing.
 */
export function parseCertificateChainPem<TMap extends ExtensionDecoderMap = Record<never, never>>(
	pemBundle: string,
	options?: ParseOptions<TMap>,
): ParseCertificateChainResult<TMap> {
	try {
		return successResult(parseCertificateChainPemOrThrow(pemBundle, options));
	} catch (error) {
		rethrowIfInvariant(error);
		return decodeFailureResult(error, DECODE_REFUSAL_CODES, 'Malformed certificate chain');
	}
}

/** Decode the explicit [3] extensions wrapper from a TBSCertificate. */
function parseExtensionContainer(
	source: Uint8Array,
	container: DerElement | undefined,
): ParsedExtensions {
	if (container === undefined) {
		return { all: [] };
	}
	const sequenceElement = requireElement(childrenOf(source, container)[0], 'extensions sequence');
	return parseExtensionSequence(source, sequenceElement, 'certificate');
}

/** Decode the Validity SEQUENCE into notBefore / notAfter Dates. */
function parseValidity(
	source: Uint8Array,
	element: DerElement,
): {
	readonly notBefore: Date;
	readonly notAfter: Date;
} {
	const children = childrenOf(source, element);
	return {
		notBefore: parseTime(requireElement(children[0], 'notBefore')),
		notAfter: parseTime(requireElement(children[1], 'notAfter')),
	};
}

function assertMatchingCertificateSignatureAlgorithms(
	tbsSignatureAlgorithm: ParsedAlgorithmIdentifier,
	signatureAlgorithm: ParsedAlgorithmIdentifier,
): void {
	if (
		tbsSignatureAlgorithm.oid !== signatureAlgorithm.oid ||
		!optionalBytesEqual(tbsSignatureAlgorithm.parametersDer, signatureAlgorithm.parametersDer)
	) {
		throw new Error('Certificate signatureAlgorithm must match TBSCertificate signature');
	}
}

function validateImplicitBitStringContent(bytes: Uint8Array, label: string): void {
	const unusedBits = bytes[0];
	if (unusedBits === undefined || unusedBits > 7) {
		throw new Error(`${label} must use BIT STRING encoding`);
	}
	const bitStringBytes = bytes.slice(1);
	if (bitStringBytes.length === 0) {
		if (unusedBits !== 0) {
			throw new Error(`${label} must use BIT STRING encoding`);
		}
		return;
	}
	if (unusedBits === 0) {
		return;
	}
	const lastByte = bitStringBytes[bitStringBytes.length - 1];
	if (lastByte === undefined) {
		throw new Error(`${label} must use BIT STRING encoding`);
	}
	const paddingMask = (1 << unusedBits) - 1;
	if ((lastByte & paddingMask) !== 0) {
		throw new Error(`${label} BIT STRING must not set padding bits`);
	}
}
