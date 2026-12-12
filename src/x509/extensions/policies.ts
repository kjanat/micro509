/**
 * Certificate policies, qualifiers, mappings and policy constraints.
 *
 * @module
 */

import {
	childrenOf,
	decodeNonNegativeIntegerNumber,
	decodeObjectIdentifier,
	decodeString,
	decodeVisibleString,
	requireElement,
	toHex,
} from '#micro509/internal/asn1/asn1';
import type { DerElement } from '#micro509/internal/asn1/der';
import {
	bmpString,
	DEFAULT_MAX_DER_DEPTH,
	hasLoneSurrogate,
	ia5String,
	implicitPrimitiveContext,
	integerFromNumber,
	objectIdentifier,
	readElement,
	readRootElement,
	sequence,
	utf8String,
	visibleString,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import { throwExtensionEncoderError, validateOid } from '#micro509/x509/extensions/errors';
import type {
	CertificatePolicies,
	DisplayTextType,
	InhibitAnyPolicy,
	OversizedDisplayText,
	PolicyConstraints,
	PolicyInformation,
	PolicyMappings,
	PolicyNoticeReference,
	PolicyQualifierInfo,
	UserNoticePolicyQualifierInfo,
} from '#micro509/x509/extensions/model';

/**
 * DER-encode a Certificate Policies extension value.
 *
 * @param policies Non-empty array of policy information entries.
 */
export function encodeCertificatePolicies(policies: CertificatePolicies): Uint8Array {
	if (policies.length === 0) {
		throwExtensionEncoderError(
			'certificate_policies_empty',
			'certificatePolicies must not be empty',
		);
	}
	const seen = new Set<string>();
	for (const policy of policies) {
		const key = validatePolicyOid(policy.policyIdentifier);
		if (seen.has(key)) {
			throwExtensionEncoderError(
				'duplicate_policy_oid',
				`Duplicate certificate policy OID: ${policy.policyIdentifier}`,
			);
		}
		seen.add(key);
	}
	return sequence(policies.map(encodePolicyInformation));
}

/**
 * DER-encode a Policy Mappings extension value.
 *
 * @param mappings Non-empty array of issuer-to-subject policy pairs. Neither OID may be anyPolicy.
 */
export function encodePolicyMappings(mappings: PolicyMappings): Uint8Array {
	if (mappings.length === 0) {
		throwExtensionEncoderError('policy_mappings_empty', 'policyMappings must not be empty');
	}
	return sequence(
		mappings.map((mapping) => {
			const issuerDomainPolicy = validatePolicyOid(mapping.issuerDomainPolicy);
			const subjectDomainPolicy = validatePolicyOid(mapping.subjectDomainPolicy);
			if (issuerDomainPolicy === OIDS.anyPolicy || subjectDomainPolicy === OIDS.anyPolicy) {
				throwExtensionEncoderError(
					'policy_mappings_any_policy',
					'policyMappings must not use anyPolicy',
				);
			}
			return sequence([
				objectIdentifier(mapping.issuerDomainPolicy),
				objectIdentifier(mapping.subjectDomainPolicy),
			]);
		}),
	);
}

/**
 * DER-encode a Policy Constraints extension value.
 *
 * @param constraints At least one of `requireExplicitPolicy` or `inhibitPolicyMapping` must be set.
 */
export function encodePolicyConstraints(constraints: PolicyConstraints): Uint8Array {
	const fields: Uint8Array[] = [];
	if (constraints.requireExplicitPolicy !== undefined) {
		fields.push(
			implicitPrimitiveContext(0, encodeIntegerContent(constraints.requireExplicitPolicy)),
		);
	}
	if (constraints.inhibitPolicyMapping !== undefined) {
		fields.push(
			implicitPrimitiveContext(1, encodeIntegerContent(constraints.inhibitPolicyMapping)),
		);
	}
	if (fields.length === 0) {
		throwExtensionEncoderError(
			'policy_constraints_empty',
			'policyConstraints must set requireExplicitPolicy or inhibitPolicyMapping',
		);
	}
	return sequence(fields);
}

/**
 * DER-encode an Inhibit anyPolicy extension value (single INTEGER).
 *
 * @param input The skipCerts threshold.
 */
export function encodeInhibitAnyPolicy(input: InhibitAnyPolicy): Uint8Array {
	return integerFromNumber(input.skipCerts);
}

/** DER-encode a single PolicyInformation SEQUENCE. */
function encodePolicyInformation(policy: PolicyInformation): Uint8Array {
	validatePolicyOid(policy.policyIdentifier);
	const fields = [objectIdentifier(policy.policyIdentifier)];
	if (policy.policyQualifiers !== undefined && policy.policyQualifiers.length > 0) {
		fields.push(sequence(policy.policyQualifiers.map(encodePolicyQualifierInfo)));
	}
	return sequence(fields);
}

/** DER-encode a single PolicyQualifierInfo SEQUENCE. */
function encodePolicyQualifierInfo(qualifier: PolicyQualifierInfo): Uint8Array {
	switch (qualifier.type) {
		case 'cps':
			return sequence([objectIdentifier(OIDS.cpsPolicyQualifier), ia5String(qualifier.uri)]);
		case 'userNotice':
			return sequence([
				objectIdentifier(OIDS.userNoticePolicyQualifier),
				encodeUserNoticePolicyQualifierInfo(qualifier),
			]);
		case 'oid': {
			validateOid(qualifier.oid);
			const encodedOid = objectIdentifier(qualifier.oid);
			const canonicalOid = toHex(encodedOid);
			if (
				canonicalOid === toHex(objectIdentifier(OIDS.cpsPolicyQualifier)) ||
				canonicalOid === toHex(objectIdentifier(OIDS.userNoticePolicyQualifier))
			) {
				throwExtensionEncoderError(
					'reserved_policy_qualifier_oid',
					'Policy qualifier must use the typed cps or userNotice variant, not a built-in OID',
				);
			}
			return sequence([encodedOid, new Uint8Array(qualifier.qualifierDer)]);
		}
		default: {
			const _exhaustive: never = qualifier;
			throw new Error(`Unhandled PolicyQualifierInfo type: ${String(_exhaustive)}`);
		}
	}
}

/** DER-encode a UserNotice qualifier SEQUENCE. */
function assertDisplayText(value: string): void {
	if (hasLoneSurrogate(value)) {
		throwExtensionEncoderError(
			'display_text_lone_surrogate',
			'DisplayText must not hold a lone UTF-16 surrogate',
		);
	}
	const length = [...value].length;
	if (length === 0 || length > 200) {
		throwExtensionEncoderError(
			'display_text_out_of_range',
			'DisplayText must be 1 to 200 characters',
		);
	}
}

function encodeUserNoticePolicyQualifierInfo(qualifier: UserNoticePolicyQualifierInfo): Uint8Array {
	const fields: Uint8Array[] = [];
	if (qualifier.noticeRef !== undefined) {
		fields.push(encodePolicyNoticeReference(qualifier.noticeRef));
	}
	if (qualifier.explicitText !== undefined) {
		assertDisplayText(qualifier.explicitText);
		fields.push(encodeExplicitText(qualifier.explicitText, qualifier.explicitTextType));
	}
	return sequence(fields);
}

/**
 * RFC 6818 §3, replacing the explicitText paragraph of RFC 5280 §4.2.1.4:
 * UTF8String is preferred, VisibleString and BMPString are acceptable,
 * IA5String is forbidden, control characters should not appear, and UTF8String
 * and BMPString text should be in Unicode normalization form C.
 */
function encodeExplicitText(text: string, type: DisplayTextType = 'utf8String'): Uint8Array {
	if ([...text].some(isControlCharacter)) {
		throwExtensionEncoderError(
			'display_text_control_character',
			'explicitText must not contain control characters',
		);
	}
	switch (type) {
		case 'utf8String':
			assertNormalizationFormC(text);
			return utf8String(text);
		case 'bmpString':
			assertNormalizationFormC(text);
			return encodeBmpDisplayText(text);
		case 'visibleString':
			return encodeVisibleDisplayText(text);
		case 'ia5String':
			return throwExtensionEncoderError(
				'display_text_ia5_string',
				'explicitText must not be encoded as IA5String',
			);
		default: {
			const _exhaustive: never = type;
			throw new Error(`Unhandled DisplayText type: ${String(_exhaustive)}`);
		}
	}
}

function isControlCharacter(character: string): boolean {
	const codePoint = character.codePointAt(0) ?? 0;
	return codePoint <= 0x1f || (codePoint >= 0x7f && codePoint <= 0x9f);
}

function assertNormalizationFormC(text: string): void {
	if (text.normalize('NFC') !== text) {
		throwExtensionEncoderError(
			'display_text_not_nfc',
			'explicitText must be in Unicode normalization form C',
		);
	}
}

function encodeVisibleDisplayText(text: string): Uint8Array {
	try {
		return visibleString(text);
	} catch {
		return throwExtensionEncoderError(
			'invalid_visible_string',
			'VisibleString explicitText must be printable ASCII',
		);
	}
}

function encodeBmpDisplayText(text: string): Uint8Array {
	try {
		return bmpString(text);
	} catch {
		return throwExtensionEncoderError(
			'invalid_bmp_string',
			'BMPString explicitText must hold Basic Multilingual Plane characters other than surrogates, U+FFFE and U+FFFF',
		);
	}
}

/** DER-encode a NoticeReference SEQUENCE. */
function encodePolicyNoticeReference(reference: PolicyNoticeReference): Uint8Array {
	assertDisplayText(reference.organization);
	return sequence([
		utf8String(reference.organization),
		sequence(reference.noticeNumbers.map((noticeNumber) => integerFromNumber(noticeNumber))),
	]);
}

/** Encode an INTEGER and return only the content bytes (no TLV wrapper). */
function encodeIntegerContent(value: number): Uint8Array {
	return readElement(integerFromNumber(value)).value;
}

/** Validate a policy OID and return its canonical spelling. */
function validatePolicyOid(oid: string): string {
	return validateOid(oid);
}

/** Decodes the Certificate Policies extension value. */
export function parseCertificatePolicies(bytes: Uint8Array): CertificatePolicies {
	const sequenceElement = requireElement(
		readRootElement(bytes, { maxDepth: DEFAULT_MAX_DER_DEPTH }),
		'certificatePolicies sequence',
	);
	const policyElements = childrenOf(bytes, sequenceElement);
	if (policyElements.length === 0) {
		throw new Error('certificatePolicies must not be empty');
	}
	return policyElements.map((policyElement) => parsePolicyInformation(bytes, policyElement));
}

/** Decode a single PolicyInformation SEQUENCE (OID + optional qualifiers). */
function parsePolicyInformation(source: Uint8Array, element: DerElement) {
	const children = childrenOf(source, element);
	const policyIdentifier = decodeObjectIdentifier(
		requireElement(children[0], 'policyIdentifier').value,
	);
	const qualifiersElement = children[1];
	if (children.length > 2) {
		throw new Error('policyInformation has unexpected trailing fields');
	}
	if (qualifiersElement === undefined) {
		return { policyIdentifier };
	}
	const qualifiers = childrenOf(source, qualifiersElement);
	if (qualifiers.length === 0) {
		throw new Error('policyQualifiers must not be empty');
	}
	return {
		policyIdentifier,
		policyQualifiers: qualifiers.map((qualifierElement) =>
			parsePolicyQualifierInfo(source, qualifierElement),
		),
	};
}

/** Decode a PolicyQualifierInfo (CPS URI, UserNotice, or opaque OID). */
function parsePolicyQualifierInfo(source: Uint8Array, element: DerElement) {
	const children = childrenOf(source, element);
	const qualifierId = decodeObjectIdentifier(
		requireElement(children[0], 'policyQualifierId').value,
	);
	const qualifierValue = requireElement(children[1], 'policyQualifier');
	if (children.length > 2) {
		throw new Error('policyQualifierInfo has unexpected trailing fields');
	}
	if (qualifierId === OIDS.cpsPolicyQualifier) {
		if (qualifierValue.tag !== 0x16) {
			throw new Error('cps policy qualifier must use IA5String');
		}
		return { type: 'cps' as const, uri: decodeString(qualifierValue.tag, qualifierValue.value) };
	}
	if (qualifierId === OIDS.userNoticePolicyQualifier) {
		return {
			type: 'userNotice' as const,
			...parseUserNoticePolicyQualifierInfo(source, qualifierValue),
		};
	}
	return {
		type: 'oid' as const,
		oid: qualifierId,
		qualifierDer: source.slice(
			qualifierValue.start - qualifierValue.headerLength,
			qualifierValue.end,
		),
	};
}

/** Decode a UserNotice qualifier (optional noticeRef + optional explicitText). */
function parseUserNoticePolicyQualifierInfo(
	source: Uint8Array,
	element: DerElement,
): {
	readonly noticeRef?: ParsedNoticeReference;
	readonly explicitText?: string;
	readonly explicitTextType?: DisplayTextType;
	readonly oversizedExplicitText?: OversizedDisplayText;
} {
	const children = childrenOf(source, element);
	let noticeRef: ParsedNoticeReference | undefined;
	let explicitText: ParsedExplicitText | undefined;
	for (const child of children) {
		if (child.tag === 0x30) {
			if (noticeRef !== undefined) {
				throw new Error('userNotice must not contain multiple noticeRef values');
			}
			noticeRef = parsePolicyNoticeReference(source, child);
			continue;
		}
		if (explicitText !== undefined) {
			throw new Error('userNotice must not contain multiple explicitText values');
		}
		explicitText = parseExplicitText(child);
	}
	return {
		...(noticeRef === undefined ? {} : { noticeRef }),
		...explicitText,
	};
}

interface ParsedExplicitText {
	readonly explicitText: string;
	readonly explicitTextType: DisplayTextType;
	readonly oversizedExplicitText?: OversizedDisplayText;
}

function parseExplicitText(element: DerElement): ParsedExplicitText {
	const { text, oversized } = parseDisplayText(element);
	return {
		explicitText: text,
		explicitTextType: displayTextType(element.tag),
		...(oversized === undefined ? {} : { oversizedExplicitText: oversized }),
	};
}

interface ParsedNoticeReference {
	readonly organization: string;
	readonly noticeNumbers: readonly number[];
	readonly oversizedOrganization?: OversizedDisplayText;
}

/** Decode a NoticeReference (organization name + notice number list). */
function parsePolicyNoticeReference(
	source: Uint8Array,
	element: DerElement,
): ParsedNoticeReference {
	if (element.tag !== 0x30) {
		throw new Error('noticeRef must use SEQUENCE');
	}
	const children = childrenOf(source, element);
	const organization = parseDisplayText(requireElement(children[0], 'noticeRef organization'));
	const noticeNumbersElement = requireElement(children[1], 'noticeRef noticeNumbers');
	if (children.length > 2) {
		throw new Error('noticeRef has unexpected trailing fields');
	}
	return {
		organization: organization.text,
		noticeNumbers: parsePolicyNoticeNumbers(source, noticeNumbersElement),
		...(organization.oversized === undefined
			? {}
			: { oversizedOrganization: organization.oversized }),
	};
}

/** Decode a SEQUENCE OF INTEGER notice numbers. */
function parsePolicyNoticeNumbers(source: Uint8Array, element: DerElement): readonly number[] {
	if (element.tag !== 0x30) {
		throw new Error('noticeRef noticeNumbers must use SEQUENCE');
	}
	const noticeNumberElements = childrenOf(source, element);
	if (noticeNumberElements.length === 0) {
		throw new Error('noticeRef noticeNumbers must not be empty');
	}
	return noticeNumberElements.map((noticeNumberElement) => {
		if (noticeNumberElement.tag !== 0x02) {
			throw new Error('noticeRef noticeNumber must use INTEGER');
		}
		return decodeNonNegativeIntegerNumber(noticeNumberElement.value, 'noticeRef noticeNumber');
	});
}

/** Decodes the Policy Mappings extension value. */
export function parsePolicyMappings(bytes: Uint8Array): PolicyMappings {
	const sequenceElement = requireElement(
		readRootElement(bytes, { maxDepth: DEFAULT_MAX_DER_DEPTH }),
		'policyMappings sequence',
	);
	const mappingElements = childrenOf(bytes, sequenceElement);
	if (mappingElements.length === 0) {
		throw new Error('policyMappings must not be empty');
	}
	return mappingElements.map((mappingElement) => {
		const children = childrenOf(bytes, mappingElement);
		const issuerDomainPolicy = decodeObjectIdentifier(
			requireElement(children[0], 'policyMappings issuerDomainPolicy').value,
		);
		const subjectDomainPolicy = decodeObjectIdentifier(
			requireElement(children[1], 'policyMappings subjectDomainPolicy').value,
		);
		if (children.length > 2) {
			throw new Error('policyMappings entry has unexpected trailing fields');
		}
		if (issuerDomainPolicy === OIDS.anyPolicy || subjectDomainPolicy === OIDS.anyPolicy) {
			throw new Error('policyMappings must not use anyPolicy');
		}
		return { issuerDomainPolicy, subjectDomainPolicy };
	});
}

/** Decodes the Policy Constraints extension value. */
export function parsePolicyConstraints(bytes: Uint8Array): PolicyConstraints {
	const sequenceElement = requireElement(
		readRootElement(bytes, { maxDepth: DEFAULT_MAX_DER_DEPTH }),
		'policyConstraints sequence',
	);
	let requireExplicitPolicy: number | undefined;
	let inhibitPolicyMapping: number | undefined;
	for (const child of childrenOf(bytes, sequenceElement)) {
		if (child.tag === 0x80) {
			if (requireExplicitPolicy !== undefined) {
				throw new Error('policyConstraints must not repeat requireExplicitPolicy');
			}
			requireExplicitPolicy = decodeNonNegativeIntegerNumber(
				child.value,
				'policyConstraints requireExplicitPolicy',
			);
			continue;
		}
		if (child.tag === 0x81) {
			if (inhibitPolicyMapping !== undefined) {
				throw new Error('policyConstraints must not repeat inhibitPolicyMapping');
			}
			inhibitPolicyMapping = decodeNonNegativeIntegerNumber(
				child.value,
				'policyConstraints inhibitPolicyMapping',
			);
			continue;
		}
		throw new Error(`Unsupported policyConstraints field tag: ${child.tag}`);
	}
	if (requireExplicitPolicy === undefined && inhibitPolicyMapping === undefined) {
		throw new Error('policyConstraints must set requireExplicitPolicy or inhibitPolicyMapping');
	}
	return {
		...(requireExplicitPolicy === undefined ? {} : { requireExplicitPolicy }),
		...(inhibitPolicyMapping === undefined ? {} : { inhibitPolicyMapping }),
	};
}

/** Decodes the Inhibit anyPolicy extension (single INTEGER). */
export function parseInhibitAnyPolicy(bytes: Uint8Array): InhibitAnyPolicy {
	const integerElement = requireElement(
		readRootElement(bytes, { maxDepth: DEFAULT_MAX_DER_DEPTH }),
		'inhibitAnyPolicy integer',
	);
	if (integerElement.tag !== 0x02) {
		throw new Error('inhibitAnyPolicy must be an INTEGER');
	}
	return {
		skipCerts: decodeNonNegativeIntegerNumber(integerElement.value, 'inhibitAnyPolicy skipCerts'),
	};
}

/** The DisplayText alternative a tag names. Call only after `decodeDisplayText` accepted the tag. */
function displayTextType(tag: number): DisplayTextType {
	switch (tag) {
		case 0x16:
			return 'ia5String';
		case 0x1a:
			return 'visibleString';
		case 0x1e:
			return 'bmpString';
		default:
			return 'utf8String';
	}
}

interface ParsedDisplayText {
	readonly text: string;
	readonly oversized?: OversizedDisplayText;
}

/** RFC 5280 §4.2.1.4: `DisplayText` is an IA5String, VisibleString, BMPString or UTF8String of SIZE (1..200). */
function parseDisplayText(element: DerElement): ParsedDisplayText {
	const text = decodeDisplayText(element);
	const characters = [...text].length;
	if (characters < 1) {
		throw new Error('DisplayText must hold at least one character');
	}
	return { text, ...(characters > 200 ? { oversized: { characters, limit: 200 } } : {}) };
}

function decodeDisplayText(element: DerElement): string {
	switch (element.tag) {
		case 0x0c:
		case 0x16:
		case 0x1e:
			return decodeString(element.tag, element.value);
		case 0x1a:
			return decodeVisibleString(element.value);
		default:
			throw new Error(`Unsupported DisplayText tag: ${element.tag}`);
	}
}
