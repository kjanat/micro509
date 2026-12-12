/**
 * Read PKCS#7/CMS SignedData and preserve every CertificateChoices alternative.
 *
 * @module
 */

import {
	algorithmIdentifierFields,
	decodeAlgorithmFields,
	encodedAlgorithmIdentifier,
} from '#micro509/internal/asn1/algorithm-identifier';
import {
	childrenOf,
	decodeIntegerNumber,
	decodeObjectIdentifier,
	requireElement,
	toHex,
} from '#micro509/internal/asn1/asn1';
import { DECODE_REFUSAL_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
import type { DerElement } from '#micro509/internal/asn1/der';
import {
	DEFAULT_MAX_DER_DEPTH,
	readElement,
	readRootElement,
	readSequenceChildren,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import {
	describeHashAlgorithm,
	describeSignatureAlgorithm,
} from '#micro509/internal/crypto/algorithm-names';
import { splitPemBlocksOrThrow } from '#micro509/pem/pem';
import type { DecodeFailureCode, ErrorResult, Micro509Error } from '#micro509/result/result';
import { failureResult, rethrowIfInvariant } from '#micro509/result/result';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import { parseCertificateDerOrThrow } from '#micro509/x509/certificate/read';
import type { ParsedName } from '#micro509/x509/names/model';
import { readIssuerAttribute, readName } from '#micro509/x509/names/read';
import { validateImplicitSerialNumberEncoding } from '#micro509/x509/serial';

/** RFC 7468 Section 8 armors an RFC 2315 ContentInfo; Section 9 armors an RFC 5652 one. */
const CONTENT_INFO_PEM_LABELS = ['PKCS7', 'CMS'] as const;

/**
 * RFC 5652 §5.3 `SignerIdentifier ::= CHOICE { issuerAndSerialNumber,
 * subjectKeyIdentifier [0] }`, which locates the signer's certificate.
 */
export type ParsedSignerIdentifier =
	| {
			/** Issuer name plus serial number. */
			readonly type: 'issuerAndSerialNumber';
			/** Parsed issuer distinguished name. */
			readonly issuer: ParsedName;
			/** Hex-encoded certificate serial number. */
			readonly serialNumberHex: string;
	  }
	| {
			/** SubjectKeyIdentifier (`[0]`). */
			readonly type: 'subjectKeyIdentifier';
			/** Hex-encoded SubjectKeyIdentifier of the signer certificate. */
			readonly subjectKeyIdentifier: string;
	  };

/** Fields shared by every decoded SignerInfo, regardless of signed-attribute presence. */
export interface ParsedPkcs7SignerInfoBase {
	/** CMS SignerInfo version (typically 1 for issuerAndSerialNumber). */
	readonly version: number;
	/** Which of the two RFC 5652 §5.3 SignerIdentifier alternatives this SignerInfo uses. */
	readonly signerIdentifier: ParsedSignerIdentifier;
	/** OID of the digest algorithm used to hash the content. */
	readonly digestAlgorithmOid: string;
	/** Human-readable digest algorithm name (e.g. `"SHA-256"`). */
	readonly digestAlgorithmName: string;
	/** OID of the algorithm used to produce the signature. */
	readonly signatureAlgorithmOid: string;
	/** Human-readable signature algorithm name. */
	readonly signatureAlgorithmName: string;
	/** Raw DER of the signature AlgorithmIdentifier parameters, if present. */
	readonly signatureAlgorithmParametersDer?: Uint8Array;
	/** Hex-encoded raw signature bytes. */
	readonly signatureHex: string;
	/** Raw signature bytes. */
	readonly signature: Uint8Array;
}

/**
 * A single SignerInfo decoded from a PKCS#7 SignedData structure.
 *
 * Discriminated on `hasSignedAttrs`: when `true`, `signedAttrsDer` is always
 * present; when `false`, it cannot exist.
 */
export type ParsedPkcs7SignerInfo =
	| (ParsedPkcs7SignerInfoBase & {
			/** This SignerInfo includes authenticated (signed) attributes. */
			readonly hasSignedAttrs: true;
			/** Raw DER of signedAttrs with original IMPLICIT [0] tag (0xa0). */
			readonly signedAttrsDer: Uint8Array;
	  })
	| (ParsedPkcs7SignerInfoBase & {
			/** This SignerInfo has no authenticated attributes. */
			readonly hasSignedAttrs: false;
			/** Never present without signed attributes. */
			readonly signedAttrsDer?: undefined;
	  });

interface ParsedSignedDataOptionalFields {
	readonly certificates?: DerElement;
	readonly crls?: DerElement;
}

/**
 * One RFC 5652 §10.2.2 CertificateChoices alternative.
 *
 * X.509 is the only alternative this library decodes. The rest keep their DER,
 * including the context tag, so a CertificateSet round-trips and a caller can
 * tell an X.509-only bag from one carrying attribute certificates. RFC 5652
 * marks `extendedCertificate` and `attributeCertificateV1` obsolete.
 */
export type ParsedCertificateChoice =
	| {
			/** X.509 certificate (untagged `Certificate`). */
			readonly type: 'certificate';
			/** The decoded certificate. */
			readonly certificate: ParsedCertificate;
	  }
	| {
			/** PKCS #6 extended certificate (`[0]`), obsolete. */
			readonly type: 'extendedCertificate';
			/** Raw DER of the element, including its context tag. */
			readonly der: Uint8Array;
	  }
	| {
			/** Version 1 X.509 attribute certificate (`[1]`), obsolete. */
			readonly type: 'attributeCertificateV1';
			/** Raw DER of the element, including its context tag. */
			readonly der: Uint8Array;
	  }
	| {
			/** Version 2 X.509 attribute certificate (`[2]`). */
			readonly type: 'attributeCertificateV2';
			/** Raw DER of the element, including its context tag. */
			readonly der: Uint8Array;
	  }
	| {
			/** Any other certificate format (`[3] OtherCertificateFormat`). */
			readonly type: 'other';
			/** `otherCertFormat` OID identifying the format. */
			readonly formatOid: string;
			/** Raw DER of the element, including its context tag. */
			readonly der: Uint8Array;
	  };

/** Decoded PKCS#7 SignedData content, including certificates and signer info. */
export interface ParsedPkcs7SignedData {
	/** Original DER bytes when this object came from {@linkcode parsePkcs7SignedDataDer} or PEM parsing. */
	readonly der?: Uint8Array;
	/** Outer ContentInfo type OID (always `pkcs7-signedData`). */
	readonly contentTypeOid: string;
	/** SignedData version number. */
	readonly version: number;
	/** OIDs of digest algorithms declared in `digestAlgorithms`. */
	readonly digestAlgorithmOids: readonly string[];
	/** Human-readable digest algorithm names declared in `digestAlgorithms`. */
	readonly digestAlgorithmNames: readonly string[];
	/** OID of the encapsulated content type (e.g. `pkcs7-data`). */
	readonly encapsulatedContentTypeOid: string;
	/** Raw encapsulated content bytes. Absent in degenerate (certs-only) bags. */
	readonly encapsulatedContent?: Uint8Array;
	/** RFC 5652 §10.2.2 CertificateChoices entries from the SignedData certificate set. */
	readonly certificateChoices: readonly ParsedCertificateChoice[];
	/** Decoded signer info entries. Empty for degenerate cert bags. */
	readonly signerInfos: readonly ParsedPkcs7SignerInfo[];
}

// Result types for PKCS#7 parsing

/**
 * Error codes for PKCS#7 parse failures.
 *
 * `unsupported` is a signer issuer name value micro509 does not decode, a
 * TeletexString octet outside the X.690 §8.23.5.2 initial state.
 * `limit_exceeded` is an implementation limit: an OBJECT IDENTIFIER
 * sub-identifier encoded in more than 64 octets, a tag number of 2^53 or more,
 * or DER nested deeper than 64 levels.
 */
export type ParsePkcs7ErrorCode = DecodeFailureCode | 'not_signed_data';

/** Error payload for a failed PKCS#7 parse. */
export interface ParsePkcs7Failure extends Micro509Error<ParsePkcs7ErrorCode> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/** Success-or-failure result from {@linkcode parsePkcs7SignedDataDer} / {@linkcode parsePkcs7SignedDataPem}. */
export type ParsePkcs7SignedDataResult =
	| {
			/** Parse succeeded. */
			readonly ok: true;
			/** Decoded SignedData. */
			readonly value: ParsedPkcs7SignedData;
	  }
	| ErrorResult<ParsePkcs7ErrorCode, Record<never, never>, ParsePkcs7Failure>;

/** Success-or-failure result from {@linkcode parsePkcs7CertBagDer} / {@linkcode parsePkcs7CertBagPem}. */
export type ParsePkcs7CertBagResult =
	| {
			/** Parse succeeded. */
			readonly ok: true;
			/** Parsed certificates from the cert bag. */
			readonly value: readonly ParsedCertificate[];
	  }
	| ErrorResult<ParsePkcs7ErrorCode, Record<never, never>, ParsePkcs7Failure>;

/** Parses a DER-encoded PKCS#7 cert bag, returning the contained certificates. */
export function parsePkcs7CertBagDer(der: Uint8Array): ParsePkcs7CertBagResult {
	const result = parsePkcs7SignedDataDer(der);
	if (!result.ok) {
		return result;
	}
	return { ok: true, value: x509CertificatesOf(result.value.certificateChoices) };
}

/** The DER of the single `PKCS7` or `CMS` block in `pem`, or a typed failure. */
function contentInfoPemBytes(
	pem: string,
):
	| { readonly ok: true; readonly bytes: Uint8Array }
	| ErrorResult<ParsePkcs7ErrorCode, Record<never, never>, ParsePkcs7Failure> {
	try {
		const blocks = splitPemBlocksOrThrow(pem).filter((block) =>
			CONTENT_INFO_PEM_LABELS.some((label) => label === block.label),
		);
		const block = blocks[0];
		if (block === undefined || blocks.length !== 1) {
			return pkcs7Failure('malformed', 'Expected exactly one PKCS7 or CMS PEM block');
		}
		return { ok: true, bytes: block.bytes };
	} catch {
		return pkcs7Failure('malformed', 'Expected exactly one PKCS7 or CMS PEM block');
	}
}

/** Parses a PEM-armored PKCS#7/CMS cert bag. Expects exactly one `PKCS7` or `CMS` PEM block. */
export function parsePkcs7CertBagPem(pem: string): ParsePkcs7CertBagResult {
	const block = contentInfoPemBytes(pem);
	if (!block.ok) return block;
	return parsePkcs7CertBagDer(block.bytes);
}

// parsePkcs7SignedData — Result-returning

/** Decodes a DER-encoded PKCS#7 ContentInfo expecting `signedData` content type. */
export function parsePkcs7SignedDataDer(der: Uint8Array): ParsePkcs7SignedDataResult {
	try {
		const contentInfo = readSequenceChildren(der, { maxDepth: DEFAULT_MAX_DER_DEPTH });
		const contentType = contentInfo[0];
		const content = contentInfo[1];
		if (contentType === undefined || contentInfo.length > 2 || contentType.tag !== 0x06) {
			return pkcs7Failure('malformed', 'Malformed PKCS#7 content info');
		}
		const children = content?.tag === 0xa0 ? childrenOf(der, content) : [];
		if (content !== undefined && children.length !== 1) {
			return pkcs7Failure('malformed', 'Malformed PKCS#7 content info');
		}
		const contentTypeOid = decodeObjectIdentifier(contentType.value);
		if (contentTypeOid !== OIDS.pkcs7SignedData) {
			return pkcs7Failure('not_signed_data', 'PKCS#7 content is not signedData');
		}
		const signedData = children[0];
		if (signedData === undefined) {
			return pkcs7Failure('malformed', 'PKCS#7 signedData content info carries no content');
		}
		const signedDataChildren = childrenOf(der, signedData);
		const version = signedDataChildren[0];
		const digestAlgorithms = signedDataChildren[1];
		const encapContentInfo = signedDataChildren[2];
		const trailingChildren = signedDataChildren.slice(3);
		const signerInfos = trailingChildren[trailingChildren.length - 1];
		const optionalFields = parseSignedDataOptionalFields(trailingChildren.slice(0, -1));
		if (!optionalFields.ok) return optionalFields;
		if (
			version === undefined ||
			digestAlgorithms === undefined ||
			encapContentInfo === undefined ||
			signerInfos === undefined ||
			signerInfos.tag !== 0x31
		) {
			return pkcs7Failure('malformed', 'Malformed SignedData');
		}
		const encapDer = der.slice(
			encapContentInfo.start - encapContentInfo.headerLength,
			encapContentInfo.end,
		);
		const encapChildren = readSequenceChildren(encapDer);
		const encapType = encapChildren[0];
		const encapContent = encapChildren[1];
		const digestAlgorithmOids = parseDigestAlgorithms(der, digestAlgorithms);
		if (encapType === undefined || encapChildren.length > 2 || encapType.tag !== 0x06) {
			return pkcs7Failure('malformed', 'Malformed EncapsulatedContentInfo');
		}
		return {
			ok: true,
			value: {
				der: new Uint8Array(der),
				contentTypeOid,
				version: decodeIntegerNumber(version.value),
				digestAlgorithmOids,
				digestAlgorithmNames: digestAlgorithmOids.map((oid) => describeHashAlgorithm(oid)),
				encapsulatedContentTypeOid: decodeObjectIdentifier(encapType.value),
				...(encapContent === undefined
					? {}
					: {
							encapsulatedContent: extractEncapsulatedContent(encapDer, encapContent),
						}),
				certificateChoices: parseCertificateSet(der, optionalFields.value.certificates),
				signerInfos: parseSignerInfos(der, signerInfos),
			},
		};
	} catch (error) {
		rethrowIfInvariant(error);
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? pkcs7Failure('malformed', 'Malformed PKCS#7 structure')
			: pkcs7Failure(refusal.code, refusal.message);
	}
}

function parseSignedDataOptionalFields(
	children: readonly DerElement[],
):
	| { readonly ok: true; readonly value: ParsedSignedDataOptionalFields }
	| ErrorResult<ParsePkcs7ErrorCode, Record<never, never>, ParsePkcs7Failure> {
	let certificates: DerElement | undefined;
	let crls: DerElement | undefined;
	for (const child of children) {
		if (child.tag === 0xa0) {
			if (crls !== undefined)
				return pkcs7Failure('malformed', 'SignedData certificates field must precede CRLs field');
			if (certificates !== undefined)
				return pkcs7Failure('malformed', 'SignedData certificates field must not repeat');
			certificates = child;
			continue;
		}
		if (child.tag === 0xa1) {
			if (crls !== undefined)
				return pkcs7Failure('malformed', 'SignedData CRLs field must not repeat');
			crls = child;
			continue;
		}
		return pkcs7Failure('malformed', 'Malformed SignedData optional field');
	}
	return {
		ok: true,
		value: {
			...(certificates === undefined ? {} : { certificates }),
			...(crls === undefined ? {} : { crls }),
		},
	};
}

/** Decodes a PEM-armored PKCS#7/CMS SignedData. Expects exactly one `PKCS7` or `CMS` PEM block. */
export function parsePkcs7SignedDataPem(pem: string): ParsePkcs7SignedDataResult {
	const block = contentInfoPemBytes(pem);
	if (!block.ok) return block;
	return parsePkcs7SignedDataDer(block.bytes);
}

/** Shorthand for constructing a PKCS#7 parse failure result. */
function pkcs7Failure(
	code: ParsePkcs7ErrorCode,
	message: string,
): ErrorResult<ParsePkcs7ErrorCode, Record<never, never>, ParsePkcs7Failure> {
	return failureResult(code, message);
}

/** The X.509 subset of a decoded CertificateSet. */
export function x509CertificatesOf(
	choices: readonly ParsedCertificateChoice[],
): readonly ParsedCertificate[] {
	return choices.flatMap((choice) => (choice.type === 'certificate' ? [choice.certificate] : []));
}

/**
 * `otherCertFormat` from an `other [3] IMPLICIT OtherCertificateFormat` entry.
 *
 * The IMPLICIT tag replaces the SEQUENCE tag, so the OID and the `ANY DEFINED BY`
 * value are direct children of the `[3]` element.
 */
function parseOtherCertificateFormatOid(source: Uint8Array, element: DerElement): string {
	const formatOid = requireElement(childrenOf(source, element)[0], 'otherCertFormat');
	if (formatOid.tag !== 0x06) {
		throw new Error('otherCertFormat must be an OBJECT IDENTIFIER');
	}
	return decodeObjectIdentifier(formatOid.value);
}

/** Decodes one RFC 5652 §10.2.2 CertificateChoices alternative. */
function parseCertificateChoice(
	source: Uint8Array,
	element: DerElement,
	der: Uint8Array,
): ParsedCertificateChoice {
	switch (element.tag) {
		case 0x30:
			return { type: 'certificate', certificate: parseCertificateDerOrThrow(der) };
		case 0xa0:
			return { type: 'extendedCertificate', der };
		case 0xa1:
			return { type: 'attributeCertificateV1', der };
		case 0xa2:
			return { type: 'attributeCertificateV2', der };
		case 0xa3:
			return {
				type: 'other',
				formatOid: parseOtherCertificateFormatOid(source, element),
				der,
			};
		default:
			throw new Error(`Unsupported CertificateChoices tag: ${element.tag}`);
	}
}

/**
 * Parses the IMPLICIT [0] certificate set from a SignedData structure as
 * RFC 5652 §10.2.3 `CertificateSet ::= SET OF CertificateChoices`.
 */
function parseCertificateSet(
	source: Uint8Array,
	certificates: DerElement | undefined,
): readonly ParsedCertificateChoice[] {
	if (certificates === undefined || certificates.tag !== 0xa0) {
		return [];
	}
	return childrenOf(source, certificates).map((element) =>
		parseCertificateChoice(
			source,
			element,
			source.slice(element.start - element.headerLength, element.end),
		),
	);
}

/** Extracts the list of digest algorithm OIDs from the digestAlgorithms SET. */
function parseDigestAlgorithms(source: Uint8Array, element: DerElement): readonly string[] {
	const digests: string[] = [];
	if (element.tag !== 0x31) {
		throw new Error('digestAlgorithms must use SET');
	}
	for (const child of childrenOf(source, element)) {
		if (child.tag !== 0x30) {
			throw new Error('digestAlgorithm must use AlgorithmIdentifier SEQUENCE');
		}
		const childDer = source.slice(child.start - child.headerLength, child.end);
		const parts = readSequenceChildren(childDer);
		digests.push(algorithmIdentifierFields(parts, 'digest AlgorithmIdentifier').oid);
	}
	return digests;
}

/** Decodes the signerInfos SET OF from a SignedData structure. */
function parseSignerInfos(
	source: Uint8Array,
	element: DerElement,
): readonly ParsedPkcs7SignerInfo[] {
	return childrenOf(source, element).map((signerInfo) => parseSignerInfo(source, signerInfo));
}

function parseSignerInfo(source: Uint8Array, signerInfo: DerElement): ParsedPkcs7SignerInfo {
	const signerDer = source.slice(signerInfo.start - signerInfo.headerLength, signerInfo.end);
	const parts = readSequenceChildren(signerDer);
	const version = parts[0];
	const sid = parts[1];
	const digestAlgorithm = parts[2];
	let index = 3;
	const signedAttrsElement = parts[index]?.tag === 0xa0 ? parts[index] : undefined;
	if (signedAttrsElement !== undefined) index += 1;
	const signatureAlgorithm = parts[index];
	const signature = parts[index + 1];
	const unauthenticatedAttributes = parts[index + 2];
	if (
		version === undefined ||
		sid === undefined ||
		digestAlgorithm === undefined ||
		signatureAlgorithm === undefined ||
		signature === undefined ||
		signature.tag !== 0x04 ||
		parts.length > index + 3 ||
		(unauthenticatedAttributes !== undefined && unauthenticatedAttributes.tag !== 0xa1)
	) {
		throw new Error('Malformed SignerInfo');
	}
	// SignerInfo historically accepts extra algorithm fields. Keep that behavior
	// separate from the strict digestAlgorithms SET reader.
	const digestDer = signerDer.slice(
		digestAlgorithm.start - digestAlgorithm.headerLength,
		digestAlgorithm.end,
	);
	const { oid: digestAlgorithmOid } = decodeAlgorithmFields(
		readSequenceChildren(digestDer),
		'digest algorithm OID',
	);
	const signatureAlgorithmDer = signerDer.slice(
		signatureAlgorithm.start - signatureAlgorithm.headerLength,
		signatureAlgorithm.end,
	);
	const { oid: signatureAlgorithmOid, parametersDer } = encodedAlgorithmIdentifier(
		signatureAlgorithmDer,
		decodeAlgorithmFields(readSequenceChildren(signatureAlgorithmDer), 'signature algorithm OID'),
	);
	const signatureAlgorithmParametersDer =
		parametersDer === undefined ? undefined : new Uint8Array(parametersDer);
	return {
		version: decodeIntegerNumber(version.value),
		signerIdentifier: parseSignerIdentifier(signerDer.slice(sid.start - sid.headerLength, sid.end)),
		digestAlgorithmOid,
		digestAlgorithmName: describeHashAlgorithm(digestAlgorithmOid),
		signatureAlgorithmOid,
		signatureAlgorithmName: describeSignatureAlgorithm(
			signatureAlgorithmOid,
			signatureAlgorithmParametersDer,
		),
		...(signatureAlgorithmParametersDer === undefined ? {} : { signatureAlgorithmParametersDer }),
		signatureHex: toHex(signature.value),
		signature: new Uint8Array(signature.value),
		...(signedAttrsElement === undefined
			? { hasSignedAttrs: false as const }
			: {
					hasSignedAttrs: true as const,
					signedAttrsDer: new Uint8Array(
						signerDer.slice(
							signedAttrsElement.start - signedAttrsElement.headerLength,
							signedAttrsElement.end,
						),
					),
				}),
	};
}

/** Unwraps the OCTET STRING inside the EXPLICIT [0] encapsulated content. */
function extractEncapsulatedContent(encapDer: Uint8Array, element: DerElement): Uint8Array {
	if (element.tag !== 0xa0) {
		throw new Error('Unexpected encapsulated content tag');
	}
	const inner = readElement(encapDer, element.start);
	if (inner.tag !== 0x04) {
		throw new Error('Expected encapsulated OCTET STRING');
	}
	if (inner.end !== element.end) {
		throw new Error('Encapsulated content must hold exactly one element');
	}
	return inner.value;
}

/** Extracts issuer Name and serial number from an issuerAndSerialNumber SEQUENCE, or subjectKeyIdentifier from [0] IMPLICIT. */
function parseSignerIdentifier(der: Uint8Array): ParsedSignerIdentifier {
	const element = readRootElement(der, { maxDepth: DEFAULT_MAX_DER_DEPTH });
	// [0] IMPLICIT SubjectKeyIdentifier
	if (element.tag === 0x80) {
		if (element.value.length === 0) {
			throw new Error('SignerIdentifier subjectKeyIdentifier must not be empty');
		}
		return {
			type: 'subjectKeyIdentifier',
			subjectKeyIdentifier: toHex(element.value),
		};
	}
	// SEQUENCE { issuer Name, serialNumber INTEGER }
	if (element.tag === 0x30) {
		const top = readSequenceChildren(der);
		const issuerElement = top[0];
		const serial = top[1];
		if (issuerElement === undefined || serial === undefined || top.length !== 2) {
			throw new Error('SignerIdentifier issuerAndSerialNumber is malformed');
		}
		if (issuerElement.tag !== 0x30) {
			throw new Error('SignerIdentifier issuer must use Name SEQUENCE');
		}
		if (serial.tag !== 0x02) {
			throw new Error('SignerIdentifier serialNumber must use INTEGER');
		}
		validateImplicitSerialNumberEncoding(serial.value, 'SignerIdentifier serialNumber');
		return {
			type: 'issuerAndSerialNumber',
			issuer: readName(der, issuerElement, (source, attribute) =>
				readIssuerAttribute(source, attribute, 'signer issuer attribute'),
			),
			serialNumberHex: toHex(serial.value),
		};
	}
	throw new Error(`Unsupported SignerIdentifier tag: ${String(element.tag)}`);
}
