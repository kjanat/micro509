/**
 * CRL distribution points, names and reason flags.
 *
 * @module
 */

import { childrenOf, requireElement } from '#micro509/internal/asn1/asn1';
import type { DerElement } from '#micro509/internal/asn1/der';
import {
	concatBytes,
	DEFAULT_MAX_DER_DEPTH,
	implicitConstructedContext,
	implicitPrimitiveContext,
	readElement,
	readRootElement,
	sequence,
} from '#micro509/internal/asn1/der';
import { encodeSubjectAltName } from '#micro509/x509/extensions/alternative-names';
import {
	encodeDistributionPointReasonFlagsContent,
	parseDistributionPointReasonFlagsContent,
} from '#micro509/x509/extensions/bits';
import { throwExtensionEncoderError } from '#micro509/x509/extensions/errors';
import type {
	DistributionPoint,
	DistributionPointName,
	DistributionPointReason,
	ParsedBitFlags,
	ParsedDistributionPoint,
	ParsedDistributionPointName,
} from '#micro509/x509/extensions/model';
import { encodeRelativeDistinguishedName } from '#micro509/x509/names/encode';
import { parseGeneralName, parseGeneralNames } from '#micro509/x509/names/general';
import type { GeneralName } from '#micro509/x509/names/model';
import { parseRelativeDistinguishedName } from '#micro509/x509/names/read';

/** The subset of a DistributionPointName the RFC 5280 §4.2.1.13 rules read. */
type ProfileDistributionPointName<TRelativeName> =
	| { readonly type: 'fullName'; readonly fullName: readonly GeneralName[] }
	| { readonly type: 'relativeName'; readonly relativeName: TRelativeName };

/** The subset of a distribution point the RFC 5280 §4.2.1.13 rules read. */
interface ProfileDistributionPoint<TRelativeName> {
	/** Where to fetch the CRL. */
	readonly distributionPoint?: ProfileDistributionPointName<TRelativeName>;
	/** Entity that signed the CRL, when different from the certificate issuer. */
	readonly crlIssuer?: readonly GeneralName[];
}

/**
 * DER-encode a CRL Distribution Points SEQUENCE.
 *
 * @param points Distribution points to encode.
 */
export function encodeCrlDistributionPoints(points: readonly DistributionPoint[]): Uint8Array {
	assertCrlDistributionPointsProfile(points);
	return sequence(points.map((point) => sequence(encodeDistributionPoint(point))));
}

/**
 * @internal RFC 5280 §4.2.1.13 profile rules for a CRLDistributionPoints value,
 * stated over the fields a typed {@linkcode DistributionPoint} and a decoded
 * `ParsedDistributionPoint` share.
 *
 * `TRelativeName` differs between the two: builder input carries an unencoded RDN,
 * a decoded point carries the parsed one. The rules only read its presence.
 */
export function assertCrlDistributionPointsProfile<TRelativeName>(
	points: readonly ProfileDistributionPoint<TRelativeName>[],
): void {
	if (points.length === 0) {
		throwExtensionEncoderError(
			'crl_distribution_points_empty',
			'cRLDistributionPoints must not be empty',
		);
	}
	for (const point of points) {
		assertDistributionPointProfile(point);
	}
}

/** RFC 5280 §4.2.1.13 rules for one distribution point. */
function assertDistributionPointProfile<TRelativeName>(
	point: ProfileDistributionPoint<TRelativeName>,
): void {
	if (point.crlIssuer !== undefined && point.crlIssuer.length === 0) {
		throwExtensionEncoderError(
			'distribution_point_crl_issuer_empty',
			'DistributionPoint crlIssuer must not be empty',
		);
	}
	if (point.distributionPoint === undefined && point.crlIssuer === undefined) {
		throwExtensionEncoderError(
			'distribution_point_empty',
			'DistributionPoint must contain distributionPoint or crlIssuer',
		);
	}
	assertCrlIssuerDistinguishedNames(point);
	if (
		point.distributionPoint?.type === 'fullName' &&
		point.distributionPoint.fullName.length === 0
	) {
		throwExtensionEncoderError(
			'distribution_point_full_name_empty',
			'DistributionPointName fullName must not be empty',
		);
	}
}

/**
 * RFC 5280 §4.2.1.13: cRLIssuer, when present, only contains the CRL issuer's
 * distinguished name; nameRelativeToCRLIssuer additionally requires exactly one.
 *
 * Applies to a typed {@linkcode DistributionPoint} and to a decoded
 * {@linkcode ParsedDistributionPoint} alike, so the rule holds whether the value
 * arrives through `crlDistributionPoints` or through `customExtensions`.
 */
function assertCrlIssuerDistinguishedNames<TRelativeName>(
	point: ProfileDistributionPoint<TRelativeName>,
): void {
	if (point.crlIssuer === undefined) {
		return;
	}
	if (point.crlIssuer.some((name) => name.type !== 'directoryName')) {
		throwExtensionEncoderError(
			'distribution_point_crl_issuer_not_directory_name',
			'DistributionPoint cRLIssuer must only contain directoryName entries',
		);
	}
	if (point.distributionPoint?.type === 'relativeName' && point.crlIssuer.length > 1) {
		throwExtensionEncoderError(
			'distribution_point_relative_name_multiple_crl_issuers',
			'DistributionPointName relativeName requires at most one cRLIssuer distinguished name',
		);
	}
}

/** DER-encode the fields of a single DistributionPoint, already profile-checked. */
function encodeDistributionPoint(point: DistributionPoint): Uint8Array[] {
	const fields: Uint8Array[] = [];
	if (point.distributionPoint !== undefined) {
		fields.push(
			implicitConstructedContext(0, encodeDistributionPointName(point.distributionPoint)),
		);
	}
	if (point.reasons !== undefined && point.reasons.length > 0) {
		fields.push(
			implicitPrimitiveContext(1, encodeDistributionPointReasonFlagsContent(point.reasons)),
		);
	}
	if (point.crlIssuer !== undefined) {
		fields.push(
			implicitConstructedContext(2, concatBytes(point.crlIssuer.map(encodeSubjectAltName))),
		);
	}
	return fields;
}

/** DER-encode a DistributionPointName (fullName or relativeName). */
export function encodeDistributionPointName(name: DistributionPointName): Uint8Array {
	switch (name.type) {
		case 'fullName': {
			if (name.fullName.length === 0) {
				throwExtensionEncoderError(
					'distribution_point_full_name_empty',
					'DistributionPointName fullName must not be empty',
				);
			}
			return implicitConstructedContext(0, concatBytes(name.fullName.map(encodeSubjectAltName)));
		}
		case 'relativeName': {
			const relativeName = encodeRelativeDistinguishedName(name.relativeName);
			const relativeNameElement = readElement(relativeName);
			return implicitConstructedContext(
				1,
				relativeName.slice(relativeNameElement.start, relativeNameElement.end),
			);
		}
		default: {
			const _exhaustive: never = name;
			throw new Error(`Unhandled DistributionPointName type: ${String(_exhaustive)}`);
		}
	}
}

interface MutableDistributionPointFields {
	distributionPoint?: ParsedDistributionPointName;
	reasons?: ParsedBitFlags<DistributionPointReason>;
	crlIssuer?: readonly GeneralName[];
}

/** Decodes the CRL Distribution Points extension value. */
export function parseCrlDistributionPoints(bytes: Uint8Array): readonly ParsedDistributionPoint[] {
	const sequenceElement = requireElement(
		readRootElement(bytes, { maxDepth: DEFAULT_MAX_DER_DEPTH }),
		'CRLDistributionPoints sequence',
	);
	if (sequenceElement.tag !== 0x30) {
		throw new Error('CRLDistributionPoints must use SEQUENCE');
	}
	const elements = childrenOf(bytes, sequenceElement);
	if (elements.length === 0) {
		throw new Error('CRLDistributionPoints must not be empty');
	}
	const points: ParsedDistributionPoint[] = [];
	for (const distributionPoint of elements) {
		points.push(parseDistributionPoint(bytes, distributionPoint, parseRelativeDistinguishedName));
	}
	return points;
}

/** The certificate and CRL profiles check the relative name's attributes differently. */
type RelativeNameReader = typeof parseRelativeDistinguishedName;

/** Decode a single DistributionPoint SEQUENCE. */
export function parseDistributionPoint(
	source: Uint8Array,
	element: DerElement,
	readRelativeName: RelativeNameReader,
): ParsedDistributionPoint {
	if (element.tag !== 0x30) {
		throw new Error('DistributionPoint must use SEQUENCE');
	}
	const fields: MutableDistributionPointFields = {};
	for (const child of childrenOf(source, element)) {
		parseDistributionPointField(source, child, fields, readRelativeName);
	}
	if (fields.distributionPoint === undefined && fields.crlIssuer === undefined) {
		throw new Error('DistributionPoint must include distributionPoint or crlIssuer');
	}
	return {
		...(fields.distributionPoint === undefined
			? {}
			: { distributionPoint: fields.distributionPoint }),
		...(fields.reasons === undefined ? {} : { reasons: fields.reasons }),
		...(fields.crlIssuer === undefined ? {} : { crlIssuer: fields.crlIssuer }),
	};
}

function parseDistributionPointField(
	source: Uint8Array,
	child: DerElement,
	fields: MutableDistributionPointFields,
	readRelativeName: RelativeNameReader,
): void {
	switch (child.tag) {
		case 0xa0:
			if (fields.distributionPoint !== undefined)
				throw new Error('DistributionPoint distributionPoint must not repeat');
			fields.distributionPoint = parseDistributionPointName(source, child, readRelativeName);
			return;
		case 0x81:
			if (fields.reasons !== undefined)
				throw new Error('DistributionPoint reasons must not repeat');
			fields.reasons = parseDistributionPointReasonFlagsContent(child.value);
			return;
		case 0xa2:
			if (fields.crlIssuer !== undefined)
				throw new Error('DistributionPoint crlIssuer must not repeat');
			fields.crlIssuer = parseGeneralNames(source, child);
			return;
		default:
			throw new Error(`Unsupported DistributionPoint field tag: ${String(child.tag)}`);
	}
}

/** Decode a DistributionPointName (fullName or relativeName). */
export function parseDistributionPointName(
	source: Uint8Array,
	element: DerElement,
	readRelativeName: RelativeNameReader,
): ParsedDistributionPointName {
	const children = childrenOf(source, element);
	if (children.length !== 1) {
		throw new Error('distributionPointName must contain exactly one choice');
	}
	const distributionPointName = requireElement(children[0], 'distributionPointName');
	if (distributionPointName.tag === 0xa0) {
		const fullName = childrenOf(source, distributionPointName);
		if (fullName.length === 0) {
			throw new Error('distributionPointName fullName must not be empty');
		}
		for (const name of fullName) {
			if ((name.tag & 0xc0) !== 0x80) {
				throw new Error('distributionPointName fullName must contain GeneralName entries');
			}
		}
		return {
			type: 'fullName',
			fullName: fullName.map((name) => parseGeneralName(source, name)),
		};
	}
	if (distributionPointName.tag === 0xa1) {
		return {
			type: 'relativeName',
			relativeName: readRelativeName(source, distributionPointName),
		};
	}
	throw new Error(`Unsupported distributionPointName tag: ${distributionPointName.tag}`);
}
