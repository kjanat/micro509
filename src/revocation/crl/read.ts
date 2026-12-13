/**
 * Read signed CRL fields, revoked entries and extensions while retaining their original DER.
 *
 * @module
 */

import {
	decodeAlgorithmFields,
	encodedAlgorithmIdentifier,
} from '#micro509/internal/asn1/algorithm-identifier';
import {
	childrenOf,
	decodeBoolean,
	decodeIntegerMagnitude,
	decodeIntegerNumber,
	decodeNonNegativeIntegerBigInt,
	parseTime,
	requireElement,
	signatureBits,
	toHex,
} from '#micro509/internal/asn1/asn1';
import { DECODE_REFUSAL_CODES, decodeFailureResult } from '#micro509/internal/asn1/decode-refusal';
import type { DerElement } from '#micro509/internal/asn1/der';
import {
	DEFAULT_MAX_DER_DEPTH,
	readRootElement,
	readSequenceChildren,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import { describeSignatureAlgorithm } from '#micro509/internal/crypto/algorithm-names';
import { optionalBytesEqual } from '#micro509/internal/shared/bytes';
import { pemDecodeOrThrow } from '#micro509/pem/pem';
import { rethrowIfInvariant, successResult } from '#micro509/result/result';
import type {
	CrlSource,
	ParseCertificateRevocationListResult,
	ParsedCertificateRevocationList,
	ParsedRevocationReason,
	ParsedRevokedCertificate,
} from '#micro509/revocation/crl/model';
import { parsedRevocationReason } from '#micro509/revocation/crl/reasons';
import { readExtensionEnvelope } from '#micro509/x509/extensions';
import { parseDistributionPointReasonFlagsContent } from '#micro509/x509/extensions/bits';
import {
	parseDistributionPoint,
	parseDistributionPointName,
} from '#micro509/x509/extensions/distribution-points';
import { readAuthorityKeyIdentifierFields } from '#micro509/x509/extensions/key-identifiers';
import type {
	DistributionPointReason,
	ParsedBitFlags,
	ParsedDistributionPoint,
	ParsedDistributionPointName,
	ParsedIssuingDistributionPoint,
	ParsedIssuingDistributionPointScope,
} from '#micro509/x509/extensions/model';
import { parseGeneralNames } from '#micro509/x509/names/general';
import type { GeneralName, ParsedName } from '#micro509/x509/names/model';
import {
	readIssuerAttribute,
	readName,
	readRelativeDistinguishedName,
} from '#micro509/x509/names/read';

interface MutableIssuingDistributionPointFields {
	distributionPoint?: ParsedDistributionPointName;
	onlyContainsUserCerts?: boolean;
	onlyContainsCACerts?: boolean;
	onlySomeReasons?: ParsedBitFlags<DistributionPointReason>;
	indirectCrl?: boolean;
	onlyContainsAttributeCerts?: boolean;
}

interface ParsedCrlVersionField {
	readonly version: number;
	readonly nextIndex: number;
}

interface ParsedCrlExtensionFields {
	readonly authorityKeyIdentifier?: string;
	readonly crlNumber?: bigint;
	readonly baseCrlNumber?: bigint;
	readonly issuingDistributionPoint?: ParsedIssuingDistributionPoint;
	readonly freshestCrlDistributionPoints?: readonly ParsedDistributionPoint[];
}

interface MutableParsedCrlExtensionFields {
	authorityKeyIdentifier?: string;
	crlNumber?: bigint;
	baseCrlNumber?: bigint;
	issuingDistributionPoint?: ParsedIssuingDistributionPoint;
	freshestCrlDistributionPoints?: readonly ParsedDistributionPoint[];
}

interface MutableRevokedCertificateExtensionFields {
	reasonCode?: ParsedRevocationReason;
	invalidityDate?: Date;
	certificateIssuer?: readonly GeneralName[];
}

/**
 * Throwing core for {@linkcode parseCertificateRevocationListDer}.
 *
 * Does not verify the signature — call {@linkcode verifyCertificateRevocationListSignature} or
 * {@linkcode validateCertificateRevocationList} for that.
 */
export function parseCertificateRevocationListDerOrThrow(
	der: Uint8Array,
): ParsedCertificateRevocationList {
	const top = readSequenceChildren(der, { maxDepth: DEFAULT_MAX_DER_DEPTH });
	if (top.length !== 3) {
		throw new Error('Malformed CRL');
	}
	const tbsCertList = requireElement(top[0], 'TBSCertList');
	const signatureAlgorithm = requireElement(top[1], 'signatureAlgorithm');
	const signatureValue = requireElement(top[2], 'signatureValue');
	const signedFields = parseSignedCrlFields(
		der.slice(tbsCertList.start - tbsCertList.headerLength, tbsCertList.end),
	);
	const parsedSignatureAlgorithm = parseAlgorithmIdentifier(der, signatureAlgorithm);
	assertMatchingCrlSignatureAlgorithms(signedFields.signature, parsedSignatureAlgorithm);
	return {
		der: new Uint8Array(der),
		version: signedFields.version,
		tbsCertListDer: der.slice(tbsCertList.start - tbsCertList.headerLength, tbsCertList.end),
		...signatureBits(signatureValue),
		issuer: signedFields.issuer,
		thisUpdate: signedFields.thisUpdate,
		...(signedFields.nextUpdate === undefined ? {} : { nextUpdate: signedFields.nextUpdate }),
		signatureAlgorithmOid: parsedSignatureAlgorithm.oid,
		signatureAlgorithmName: describeSignatureAlgorithm(
			parsedSignatureAlgorithm.oid,
			parsedSignatureAlgorithm.parametersDer,
		),
		...(parsedSignatureAlgorithm.parametersDer === undefined
			? {}
			: { signatureAlgorithmParametersDer: parsedSignatureAlgorithm.parametersDer }),
		...(signedFields.authorityKeyIdentifier === undefined
			? {}
			: { authorityKeyIdentifier: signedFields.authorityKeyIdentifier }),
		...(signedFields.crlNumber === undefined ? {} : { crlNumber: signedFields.crlNumber }),
		...(signedFields.baseCrlNumber === undefined
			? {}
			: { baseCrlNumber: signedFields.baseCrlNumber }),
		...(signedFields.issuingDistributionPoint === undefined
			? {}
			: { issuingDistributionPoint: signedFields.issuingDistributionPoint }),
		...(signedFields.freshestCrlDistributionPoints === undefined
			? {}
			: { freshestCrlDistributionPoints: signedFields.freshestCrlDistributionPoints }),
		revokedCertificates: signedFields.revokedCertificates,
	};
}

/**
 * Decodes a PEM-encoded X.509 CRL (`-----BEGIN X509 CRL-----`).
 *
 * @example
 * ```ts
 * import { parseCertificateRevocationListPemOrThrow } from 'micro509';
 *
 * const crl = parseCertificateRevocationListPemOrThrow(pemString); // throws if malformed
 * console.log(crl.issuer.values.commonName, crl.revokedCertificates.length);
 * ```
 */
export function parseCertificateRevocationListPemOrThrow(
	pem: string,
): ParsedCertificateRevocationList {
	return parseCertificateRevocationListDerOrThrow(pemDecodeOrThrow('X509 CRL', pem));
}

/**
 * Decodes a DER-encoded X.509 CRL into a structured {@linkcode ParsedCertificateRevocationList}.
 *
 * Returns a typed failure (`code: 'malformed'`) on malformed input. For the
 * throwing form use {@linkcode parseCertificateRevocationListDerOrThrow}.
 * Does not verify the signature — call {@linkcode verifyCertificateRevocationListSignature} or
 * {@linkcode validateCertificateRevocationList} for that.
 */
export function parseCertificateRevocationListDer(
	der: Uint8Array,
): ParseCertificateRevocationListResult {
	try {
		return successResult(parseCertificateRevocationListDerOrThrow(der));
	} catch (error) {
		rethrowIfInvariant(error);
		return decodeFailureResult(error, DECODE_REFUSAL_CODES, 'Malformed CRL');
	}
}

/**
 * Decodes a PEM-encoded X.509 CRL (`-----BEGIN X509 CRL-----`).
 *
 * Returns a typed failure (`code: 'malformed'`) on malformed input. For the
 * throwing form use {@linkcode parseCertificateRevocationListPemOrThrow}.
 */
export function parseCertificateRevocationListPem(
	pem: string,
): ParseCertificateRevocationListResult {
	try {
		return successResult(parseCertificateRevocationListPemOrThrow(pem));
	} catch (error) {
		rethrowIfInvariant(error);
		return decodeFailureResult(error, DECODE_REFUSAL_CODES, 'Malformed CRL');
	}
}

/** Decodes per-entry CRL extensions (reasonCode, invalidityDate, certificateIssuer). */
function parseRevokedCertificateExtensions(
	entryDer: Uint8Array | undefined,
	element: DerElement | undefined,
): {
	readonly reasonCode?: ParsedRevocationReason;
	readonly invalidityDate?: Date;
	readonly certificateIssuer?: readonly GeneralName[];
} {
	if (entryDer === undefined || element === undefined) {
		return {};
	}
	const fields: MutableRevokedCertificateExtensionFields = {};
	const seenOids = new Set<string>();
	for (const extension of childrenOf(entryDer, element)) {
		const { oid, critical, value } = readCrlExtension(
			entryDer,
			extension,
			seenOids,
			'revoked certificate extension',
		);
		if (critical && !isSupportedRevokedCertificateExtensionOid(oid)) {
			throw new Error(`Unsupported critical revoked certificate extension OID: ${oid}`);
		}
		applyRevokedCertificateExtensionValue(oid, value, critical, fields);
	}
	return {
		...(fields.reasonCode === undefined ? {} : { reasonCode: fields.reasonCode }),
		...(fields.invalidityDate === undefined ? {} : { invalidityDate: fields.invalidityDate }),
		...(fields.certificateIssuer === undefined
			? {}
			: { certificateIssuer: fields.certificateIssuer }),
	};
}

/** Both CRLs and their entries reject duplicate OIDs before decoding the critical flag. */
function readCrlExtension(
	source: Uint8Array,
	extension: DerElement,
	seenOids: Set<string>,
	label: 'revoked certificate extension' | 'CRL extension',
): { readonly oid: string; readonly critical: boolean; readonly value: Uint8Array } {
	const { oid, flag, value } = readExtensionEnvelope(source, extension, label);
	if (seenOids.has(oid)) {
		throw new Error(`Duplicate ${label} OID: ${oid}`);
	}
	seenOids.add(oid);
	const critical = flag === undefined ? false : decodeBoolean(flag.value);
	if (value.tag !== 0x04) {
		throw new Error(
			label === 'CRL extension'
				? 'CRL extension value must use OCTET STRING'
				: 'Revoked certificate extension value must use OCTET STRING',
		);
	}
	return { oid, critical, value: value.value };
}

function isSupportedRevokedCertificateExtensionOid(oid: string): boolean {
	return oid === OIDS.cRLReason || oid === OIDS.invalidityDate || oid === OIDS.certificateIssuer;
}

function applyRevokedCertificateExtensionValue(
	oid: string,
	value: Uint8Array,
	critical: boolean,
	fields: MutableRevokedCertificateExtensionFields,
): void {
	if (oid === OIDS.cRLReason) {
		const enumerated = readRootElement(value, { maxDepth: DEFAULT_MAX_DER_DEPTH });
		if (enumerated.tag !== 0x0a) {
			throw new Error('cRLReason must use ENUMERATED');
		}
		const reasonCode = parsedRevocationReason(
			decodeNonNegativeIntegerBigInt(enumerated.value, 'cRLReason'),
		);
		if (critical && typeof reasonCode !== 'string') {
			throw new Error(
				`Critical cRLReason holds unrecognized reason code ${String(reasonCode.code)}`,
			);
		}
		fields.reasonCode = reasonCode;
	}
	if (oid === OIDS.invalidityDate) {
		fields.invalidityDate = parseTime(readRootElement(value, { maxDepth: DEFAULT_MAX_DER_DEPTH }));
	}
	if (oid === OIDS.certificateIssuer) {
		const generalNames = readRootElement(value, { maxDepth: DEFAULT_MAX_DER_DEPTH });
		if (generalNames.tag !== 0x30) {
			throw new Error('certificateIssuer must use SEQUENCE');
		}
		fields.certificateIssuer = parseGeneralNames(value, generalNames);
	}
}

/** Decodes the IssuingDistributionPoint extension from its OCTET STRING content. */
function parseIssuingDistributionPoint(valueDer: Uint8Array): ParsedIssuingDistributionPoint {
	const sequenceElement = readRootElement(valueDer, { maxDepth: DEFAULT_MAX_DER_DEPTH });
	const fields: MutableIssuingDistributionPointFields = {};
	for (const child of childrenOf(valueDer, sequenceElement)) {
		parseIssuingDistributionPointField(valueDer, child, fields);
	}
	return {
		...(fields.distributionPoint === undefined
			? {}
			: { distributionPoint: fields.distributionPoint }),
		...(fields.onlySomeReasons === undefined ? {} : { onlySomeReasons: fields.onlySomeReasons }),
		...(fields.indirectCrl === undefined ? {} : { indirectCrl: fields.indirectCrl }),
		...parseIssuingDistributionPointScope(fields),
	};
}

/** RFC 5280 §5.2.5: at most one `onlyContains*` flag may be TRUE. */
function parseIssuingDistributionPointScope(
	fields: MutableIssuingDistributionPointFields,
): ParsedIssuingDistributionPointScope {
	const userCerts = fields.onlyContainsUserCerts;
	const caCerts = fields.onlyContainsCACerts;
	const attributeCerts = fields.onlyContainsAttributeCerts;
	if (userCerts === true) {
		if (caCerts === true || attributeCerts === true) {
			throw new Error(IDP_SCOPE_CONFLICT);
		}
		return { onlyContainsUserCerts: true, ...unselectedScopeFlags({ caCerts, attributeCerts }) };
	}
	if (caCerts === true) {
		if (attributeCerts === true) {
			throw new Error(IDP_SCOPE_CONFLICT);
		}
		return { onlyContainsCACerts: true, ...unselectedScopeFlags({ userCerts, attributeCerts }) };
	}
	if (attributeCerts === true) {
		return { onlyContainsAttributeCerts: true, ...unselectedScopeFlags({ userCerts, caCerts }) };
	}
	return unselectedScopeFlags({ userCerts, caCerts, attributeCerts });
}

/** Keeps the explicit-FALSE flags the encoding carried, omitting the ones it left out. */
function unselectedScopeFlags(flags: {
	readonly userCerts?: false;
	readonly caCerts?: false;
	readonly attributeCerts?: false;
}): {
	readonly onlyContainsUserCerts?: false;
	readonly onlyContainsCACerts?: false;
	readonly onlyContainsAttributeCerts?: false;
} {
	return {
		...(flags.userCerts === undefined ? {} : { onlyContainsUserCerts: flags.userCerts }),
		...(flags.caCerts === undefined ? {} : { onlyContainsCACerts: flags.caCerts }),
		...(flags.attributeCerts === undefined
			? {}
			: { onlyContainsAttributeCerts: flags.attributeCerts }),
	};
}

const IDP_SCOPE_CONFLICT = 'IssuingDistributionPoint scope booleans are mutually exclusive';

function parseIssuingDistributionPointField(
	valueDer: Uint8Array,
	child: DerElement,
	fields: MutableIssuingDistributionPointFields,
): void {
	switch (child.tag) {
		case 0xa0: {
			if (fields.distributionPoint !== undefined) {
				throw new Error('IssuingDistributionPoint distributionPoint must not repeat');
			}
			fields.distributionPoint = parseDistributionPointName(
				valueDer,
				child,
				readRelativeDistinguishedName,
			);
			return;
		}
		case 0x81:
			fields.onlyContainsUserCerts = parseUniqueIssuingDistributionPointBoolean(
				fields.onlyContainsUserCerts,
				child,
				'onlyContainsUserCerts',
			);
			return;
		case 0x82:
			fields.onlyContainsCACerts = parseUniqueIssuingDistributionPointBoolean(
				fields.onlyContainsCACerts,
				child,
				'onlyContainsCACerts',
			);
			return;
		case 0x83:
			if (fields.onlySomeReasons !== undefined) {
				throw new Error('IssuingDistributionPoint onlySomeReasons must not repeat');
			}
			fields.onlySomeReasons = parseDistributionPointReasonFlagsContent(child.value);
			return;
		case 0x84:
			fields.indirectCrl = parseUniqueIssuingDistributionPointBoolean(
				fields.indirectCrl,
				child,
				'indirectCrl',
			);
			return;
		case 0x85:
			fields.onlyContainsAttributeCerts = parseUniqueIssuingDistributionPointBoolean(
				fields.onlyContainsAttributeCerts,
				child,
				'onlyContainsAttributeCerts',
			);
			return;
		default:
			throw new Error(`Unsupported IssuingDistributionPoint field tag: ${String(child.tag)}`);
	}
}

function parseUniqueIssuingDistributionPointBoolean(
	existing: boolean | undefined,
	child: DerElement,
	fieldName: string,
): boolean {
	if (existing !== undefined) {
		throw new Error(`IssuingDistributionPoint ${fieldName} must not repeat`);
	}
	return decodeBoolean(child.value);
}

/** Decodes a SEQUENCE OF DistributionPoint from DER. */
function parseDistributionPoints(valueDer: Uint8Array): readonly ParsedDistributionPoint[] {
	const sequenceElement = readRootElement(valueDer, { maxDepth: DEFAULT_MAX_DER_DEPTH });
	if (sequenceElement.tag !== 0x30) {
		throw new Error('DistributionPoints must use SEQUENCE');
	}
	const elements = childrenOf(valueDer, sequenceElement);
	if (elements.length === 0) {
		throw new Error('DistributionPoints must not be empty');
	}
	return elements.map((distributionPoint) =>
		parseDistributionPoint(valueDer, distributionPoint, readRelativeDistinguishedName),
	);
}

/** RFC 5280 §5.2.3: a received CRLNumber of any length, since verifiers MUST handle up to 20 octets. */
function decodeCrlNumber(value: Uint8Array): bigint {
	const element = readRootElement(value, { maxDepth: DEFAULT_MAX_DER_DEPTH });
	if (element.tag !== 0x02) {
		throw new Error('CRLNumber must be an INTEGER');
	}
	decodeIntegerMagnitude(element.value, 'CRLNumber');
	return BigInt(`0x${toHex(element.value)}`);
}

/** Extracts the keyIdentifier field from an AuthorityKeyIdentifier extension value. */
function parseAuthorityKeyIdentifier(bytes: Uint8Array): string | undefined {
	const sequenceElement = readRootElement(bytes, {
		maxDepth: DEFAULT_MAX_DER_DEPTH,
		allowOpaqueConstructedTags: [0xa1, 0xa2],
	});
	if (sequenceElement.tag !== 0x30) {
		throw new Error('authorityKeyIdentifier must use SEQUENCE');
	}
	return readAuthorityKeyIdentifierFields(
		bytes,
		childrenOf(bytes, sequenceElement),
		parseGeneralNames,
	).keyIdentifier;
}

/** An AlgorithmIdentifier decoded to its OID and the DER of its parameters. */
interface ParsedCrlAlgorithmIdentifier {
	readonly oid: string;
	readonly parametersDer?: Uint8Array;
}

/** RFC 5280 §5.1.1.2: signatureAlgorithm MUST equal the tbsCertList signature field. */
function assertMatchingCrlSignatureAlgorithms(
	signature: ParsedCrlAlgorithmIdentifier,
	signatureAlgorithm: ParsedCrlAlgorithmIdentifier,
): void {
	if (
		signature.oid !== signatureAlgorithm.oid ||
		!optionalBytesEqual(signature.parametersDer, signatureAlgorithm.parametersDer)
	) {
		throw new Error('CRL signatureAlgorithm must match TBSCertList signature');
	}
}

/** Extracts the algorithm OID from an AlgorithmIdentifier SEQUENCE. */
function parseAlgorithmIdentifier(
	source: Uint8Array,
	element: DerElement,
): ParsedCrlAlgorithmIdentifier {
	const children = childrenOf(source, element);
	return encodedAlgorithmIdentifier(source, decodeAlgorithmFields(children, 'algorithm OID'));
}

/**
 * Parses PEM, DER, or an already-parsed CRL's `der`, so every decoded field
 * comes from the signed bytes.
 *
 * @internal
 */
export function normalizeCrl(source: CrlSource): ParsedCertificateRevocationList {
	if (typeof source === 'string') {
		return parseCertificateRevocationListPemOrThrow(source);
	}
	if (source instanceof Uint8Array) {
		return parseCertificateRevocationListDerOrThrow(new Uint8Array(source));
	}
	if (hasReparseableCrlShape(source)) {
		return parseCertificateRevocationListDerOrThrow(new Uint8Array(source.der));
	}
	throw new Error('certificate revocation list input is malformed');
}

function parseSignedCrlFields(tbsCertListDer: Uint8Array): {
	readonly version: number;
	readonly signature: ParsedCrlAlgorithmIdentifier;
	readonly issuer: ParsedName;
	readonly thisUpdate: Date;
	readonly nextUpdate?: Date;
	readonly authorityKeyIdentifier?: string;
	readonly crlNumber?: bigint;
	readonly baseCrlNumber?: bigint;
	readonly issuingDistributionPoint?: ParsedIssuingDistributionPoint;
	readonly freshestCrlDistributionPoints?: readonly ParsedDistributionPoint[];
	readonly revokedCertificates: readonly ParsedRevokedCertificate[];
} {
	const tbsCertList = readRootElement(tbsCertListDer, { maxDepth: DEFAULT_MAX_DER_DEPTH });
	const tbsChildren = childrenOf(tbsCertListDer, tbsCertList);
	const versionField = parseCrlVersionField(tbsChildren);
	const version = versionField.version;
	const signatureElement = requireElement(tbsChildren[versionField.nextIndex], 'signature');
	const index = versionField.nextIndex + 1;
	const issuerElement = requireElement(tbsChildren[index], 'issuer');
	const thisUpdateElement = requireElement(tbsChildren[index + 1], 'thisUpdate');
	let cursor = index + 2;
	const maybeNextUpdate = tbsChildren[cursor];
	const nextUpdate =
		maybeNextUpdate !== undefined && (maybeNextUpdate.tag === 0x17 || maybeNextUpdate.tag === 0x18)
			? parseTime(maybeNextUpdate)
			: undefined;
	if (nextUpdate !== undefined) {
		cursor += 1;
	}
	const maybeRevoked = tbsChildren[cursor];
	const revokedCertificates =
		maybeRevoked?.tag === 0x30
			? parseRevokedCertificates(tbsCertListDer, maybeRevoked, version)
			: [];
	if (maybeRevoked?.tag === 0x30) {
		cursor += 1;
	}
	const maybeExtensions = tbsChildren[cursor];
	const parsedExtensions = parseCrlExtensionFields(tbsCertListDer, maybeExtensions, version);
	return {
		version,
		signature: parseAlgorithmIdentifier(tbsCertListDer, signatureElement),
		issuer: readName(tbsCertListDer, issuerElement, readIssuerAttribute),
		thisUpdate: parseTime(thisUpdateElement),
		...(nextUpdate === undefined ? {} : { nextUpdate }),
		...(parsedExtensions.authorityKeyIdentifier === undefined
			? {}
			: { authorityKeyIdentifier: parsedExtensions.authorityKeyIdentifier }),
		...(parsedExtensions.crlNumber === undefined ? {} : { crlNumber: parsedExtensions.crlNumber }),
		...(parsedExtensions.baseCrlNumber === undefined
			? {}
			: { baseCrlNumber: parsedExtensions.baseCrlNumber }),
		...(parsedExtensions.issuingDistributionPoint === undefined
			? {}
			: { issuingDistributionPoint: parsedExtensions.issuingDistributionPoint }),
		...(parsedExtensions.freshestCrlDistributionPoints === undefined
			? {}
			: { freshestCrlDistributionPoints: parsedExtensions.freshestCrlDistributionPoints }),
		revokedCertificates,
	};
}

function parseCrlVersionField(tbsChildren: readonly DerElement[]): ParsedCrlVersionField {
	const firstChild = tbsChildren[0];
	if (firstChild !== undefined && firstChild.tag !== 0x02 && firstChild.tag !== 0x30) {
		throw new Error('version must use INTEGER');
	}
	if (firstChild?.tag !== 0x02) {
		return { version: 1, nextIndex: 0 };
	}
	const version = decodeIntegerNumber(firstChild.value) + 1;
	if (version !== 2) {
		throw new Error(`Unsupported CRL version: ${String(version)}`);
	}
	return { version, nextIndex: 1 };
}

function parseRevokedCertificates(
	tbsCertListDer: Uint8Array,
	revokedSequence: DerElement,
	version: number,
): readonly ParsedRevokedCertificate[] {
	return childrenOf(tbsCertListDer, revokedSequence).map((entry) =>
		parseRevokedCertificateEntry(tbsCertListDer, entry, version),
	);
}

function parseRevokedCertificateEntry(
	tbsCertListDer: Uint8Array,
	entry: DerElement,
	version: number,
): ParsedRevokedCertificate {
	const entryDer = tbsCertListDer.slice(entry.start - entry.headerLength, entry.end);
	const parts = readSequenceChildren(entryDer);
	const serialNumber = requireElement(parts[0], 'revoked serialNumber');
	if (serialNumber.tag !== 0x02) {
		throw new Error('revoked serialNumber must use INTEGER');
	}
	const entryExtensions = parts[2];
	if (entryExtensions !== undefined && version !== 2) {
		throw new Error('revoked certificate extensions require CRL version 2');
	}
	const parsedEntryExtensions = parseRevokedCertificateExtensions(entryDer, entryExtensions);
	return {
		serialNumberHex: toHex(serialNumber.value),
		revocationDate: parseTime(requireElement(parts[1], 'revocationDate')),
		...(parsedEntryExtensions.reasonCode === undefined
			? {}
			: { reasonCode: parsedEntryExtensions.reasonCode }),
		...(parsedEntryExtensions.invalidityDate === undefined
			? {}
			: { invalidityDate: parsedEntryExtensions.invalidityDate }),
		...(parsedEntryExtensions.certificateIssuer === undefined
			? {}
			: { certificateIssuer: parsedEntryExtensions.certificateIssuer }),
	};
}

function parseCrlExtensionFields(
	tbsCertListDer: Uint8Array,
	maybeExtensions: DerElement | undefined,
	version: number,
): ParsedCrlExtensionFields {
	if (maybeExtensions?.tag !== 0xa0) {
		return {};
	}
	if (version !== 2) {
		throw new Error('CRL extensions require version 2');
	}
	const fields: MutableParsedCrlExtensionFields = {};
	const seenOids = new Set<string>();
	const extensionSequence = requireElement(
		childrenOf(tbsCertListDer, maybeExtensions)[0],
		'crl extensions',
	);
	for (const extension of childrenOf(tbsCertListDer, extensionSequence)) {
		const { oid, critical, value } = readCrlExtension(
			tbsCertListDer,
			extension,
			seenOids,
			'CRL extension',
		);
		if (critical && !isSupportedCrlExtensionOid(oid)) {
			throw new Error(`Unsupported critical CRL extension OID: ${oid}`);
		}
		applyParsedCrlExtensionField(oid, value, fields);
	}
	return fields;
}

function isSupportedCrlExtensionOid(oid: string): boolean {
	return (
		oid === OIDS.authorityKeyIdentifier ||
		oid === OIDS.cRLNumber ||
		oid === OIDS.deltaCRLIndicator ||
		oid === OIDS.issuingDistributionPoint ||
		oid === OIDS.freshestCRL
	);
}

function applyParsedCrlExtensionField(
	oid: string,
	value: Uint8Array,
	fields: MutableParsedCrlExtensionFields,
): void {
	if (oid === OIDS.authorityKeyIdentifier) {
		const authorityKeyIdentifier = parseAuthorityKeyIdentifier(value);
		if (authorityKeyIdentifier !== undefined) {
			fields.authorityKeyIdentifier = authorityKeyIdentifier;
		}
	}
	if (oid === OIDS.cRLNumber) {
		fields.crlNumber = decodeCrlNumber(value);
	}
	if (oid === OIDS.deltaCRLIndicator) {
		fields.baseCrlNumber = decodeCrlNumber(value);
	}
	if (oid === OIDS.issuingDistributionPoint) {
		fields.issuingDistributionPoint = parseIssuingDistributionPoint(value);
	}
	if (oid === OIDS.freshestCRL) {
		fields.freshestCrlDistributionPoints = parseDistributionPoints(value);
	}
}

function hasReparseableCrlShape(
	crl: ParsedCertificateRevocationList,
): crl is ParsedCertificateRevocationList & { readonly der: Uint8Array } {
	return 'der' in crl && crl.der instanceof Uint8Array;
}
