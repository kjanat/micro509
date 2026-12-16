/**
 * Subject and issuer alternative names and their encoding rules.
 *
 * @module
 */

import { checkStrictDer, hexToBytes, requireElement } from '#micro509/internal/asn1/asn1';
import {
	concatBytes,
	DEFAULT_MAX_DER_DEPTH,
	explicitContext,
	ia5Bytes,
	objectIdentifier,
	readRootElement,
	sequence,
	tlv,
	utf8String,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import { domainToAscii } from '#micro509/internal/shared/idna';
import { parseIpAddressToBytes } from '#micro509/internal/shared/ip';
import { isMailboxDomain, isSmtpUtf8LocalPart } from '#micro509/internal/shared/mailbox';
import { throwExtensionEncoderError, validateOid } from '#micro509/x509/extensions/errors';
import { parseGeneralNames, typedOtherName } from '#micro509/x509/names/general';
import type { GeneralNameContentCheck, SubjectAltName } from '#micro509/x509/names/model';
import {
	checkEdiPartyName,
	checkOrAddress,
	normalizeLabelSeparators,
	parsePresentedSrvName,
	parseSrvNameRestriction,
} from '#micro509/x509/names/profile';
import { GENERAL_NAME_TAGS, generalNameTypeByWireTag } from '#micro509/x509/names/tags';

export function encodeIa5Content(value: string): Uint8Array {
	try {
		return ia5Bytes(value);
	} catch {
		throwExtensionEncoderError(
			'invalid_ia5_string',
			'Invalid IA5String: contains non-ASCII characters',
		);
	}
}

/** RFC 5280 §4.2.1.6: reject an empty GeneralName string value (empty dNSName, rfc822Name, URI, or SRV name). */
function requireNonEmptyName(value: string): string {
	if (value.length === 0) {
		throwExtensionEncoderError('empty_general_name_value', 'GeneralName value must not be empty');
	}
	return value;
}

/**
 * RFC 9598 §3: a SmtpUTF8Mailbox carries no Byte Order Mark, is used only when
 * the Local-part holds a non-ASCII character, and stores its domain as
 * lowercase A-labels and NR-LDH labels.
 */
function assertSmtpUtf8Mailbox(value: string): string {
	const at = requireNonEmptyName(value).lastIndexOf('@');
	const localPart = at > 0 ? value.slice(0, at) : '';
	const domain = toAsciiDomain(value.slice(at + 1));
	if (
		localPart.length === 0 ||
		value.includes('\ufeff') ||
		!isMailboxDomain(domain, 'registration')
	) {
		throwExtensionEncoderError(
			'invalid_smtp_utf8_mailbox',
			'SmtpUTF8Mailbox must be Local-part@Domain with no Byte Order Mark and a domain of lowercase A-labels and NR-LDH labels',
		);
	}
	if (![...localPart].some((character) => (character.codePointAt(0) ?? 0) > 0x7f)) {
		throwExtensionEncoderError(
			'smtp_utf8_mailbox_ascii_local_part',
			'A mailbox with an ASCII Local-part must use rfc822Name (type email)',
		);
	}
	if (!isSmtpUtf8LocalPart(localPart)) {
		throwExtensionEncoderError(
			'invalid_smtp_utf8_mailbox',
			'SmtpUTF8Mailbox Local-part must be an RFC 6531 Dot-string or Quoted-string',
		);
	}
	return `${localPart}@${domain}`;
}

/**
 * @internal A decoded SAN or IAN entry of a custom extension, which is emitted
 * as given: the typed builder's rules, with a SmtpUTF8Mailbox domain already
 * stored in A-labels.
 */
function assertStoredSubjectAltName(name: SubjectAltName): void {
	encodeSubjectAltName(name);
	if (name.type === 'smtpUtf8Mailbox' && assertSmtpUtf8Mailbox(name.value) !== name.value) {
		throwExtensionEncoderError(
			'invalid_smtp_utf8_mailbox',
			'SmtpUTF8Mailbox domain must be stored as lowercase A-labels and NR-LDH labels',
		);
	}
}

/** RFC 5891 §4: the domain with each U-label converted to its A-label and each A-label checked. */
function toAsciiDomain(domain: string): string {
	const converted = domainToAscii(domain, 'registration');
	if (!converted.ok) {
		return throwExtensionEncoderError(
			'invalid_idn',
			`Domain name is not valid IDNA2008 (${converted.reason})`,
		);
	}
	return converted.value;
}

/** RFC 5280 §4.2.1.6 dNSName and rfc822Name domains take the RFC 1034 §3.5 preferred name syntax, which has no trailing root dot. */
function requireRelativeDomain(domain: string): string {
	if (domain.endsWith('.')) {
		throwExtensionEncoderError(
			'domain_trailing_dot',
			'A dNSName or rfc822Name domain must not end in "." (RFC 5280 §4.2.1.6)',
		);
	}
	return domain;
}

/** A dNSName or dNSName constraint with its leading `*.` or `.` kept and its domain in A-labels. */
export function toAsciiDnsName(value: string): string {
	const prefix = value.startsWith('*.') ? '*.' : value.startsWith('.') ? '.' : '';
	return `${prefix}${toAsciiDomain(requireRelativeDomain(value.slice(prefix.length)))}`;
}

/**
 * RFC 4985 §3: a SRVName or SRVName restriction with its label separators
 * normalized, its `_Service` label kept, and its Name in A-labels.
 */
function toAsciiSrvComponents(value: string): string {
	const normalized = normalizeLabelSeparators(value);
	const dot = normalized.indexOf('.');
	if (!normalized.startsWith('_')) {
		return toAsciiDomain(normalized);
	}
	if (dot < 0) {
		return normalized;
	}
	const name = normalized.slice(dot + 1);
	return `${normalized.slice(0, dot + 1)}${name.length === 0 ? '' : toAsciiDomain(name)}`;
}

/** RFC 4985 §2 and RFC 6335 §5.1: a presented SRVName is `_Service.Name`. */
function toAsciiSrvName(value: string): string {
	const ascii = toAsciiSrvComponents(value);
	if (parsePresentedSrvName(ascii) === undefined) {
		throwExtensionEncoderError(
			'invalid_srv_name',
			'A SRVName is _Service.Name with an RFC 6335 service and an LDH Name (RFC 4985 §2)',
		);
	}
	return ascii;
}

/** RFC 4985 §4: a SRVName constraint is `_Service.Name`, `_Service`, or `Name`. */
export function toAsciiSrvNameConstraint(value: string): string {
	const ascii = toAsciiSrvComponents(value);
	if (parseSrvNameRestriction(ascii) === undefined) {
		throwExtensionEncoderError(
			'invalid_srv_name_constraint',
			'A SRVName constraint is _Service.Name, _Service, or Name (RFC 4985 §4)',
		);
	}
	return ascii;
}

/** RFC 4120 §5.2.1 KerberosString content: IA5String characters in a GeneralString, without code-extension controls. */
function kerberosString(value: string, field: string): Uint8Array {
	const outside = (unit: number) => unit > 0x7f || unit === 0x0e || unit === 0x0f || unit === 0x1b;
	if ([...value].some((character) => outside(character.codePointAt(0) ?? 0))) {
		throwExtensionEncoderError(
			'invalid_krb5_principal_name',
			`KRB5PrincipalName ${field} must hold IA5String characters other than SO, SI and ESC (RFC 4120 §5.2.1)`,
		);
	}
	return tlv(0x1b, new TextEncoder().encode(value));
}

/** RFC 4120 §5.2.4 Int32 as a DER-minimal two's-complement INTEGER. */
function int32(value: number): Uint8Array {
	if (!Number.isInteger(value) || value < -2147483648 || value > 2147483647) {
		throwExtensionEncoderError(
			'invalid_krb5_principal_name',
			'KRB5PrincipalName nameType must be an Int32 (RFC 4120 §5.2.4)',
		);
	}
	const octets: number[] = [];
	let rest = value;
	do {
		octets.unshift(rest & 0xff);
		rest >>= 8;
	} while (!(rest === 0 && (octets[0] ?? 0) < 0x80) && !(rest === -1 && (octets[0] ?? 0) >= 0x80));
	return tlv(0x02, Uint8Array.from(octets));
}

/** RFC 4556 §3.2.2 KRB5PrincipalName in the EXPLICIT tagging of RFC 4120's module. */
function encodeKrb5PrincipalName(
	name: Extract<SubjectAltName, { readonly type: 'krb5PrincipalName' }>,
): Uint8Array {
	if (name.realm.includes('\0')) {
		throwExtensionEncoderError(
			'invalid_krb5_principal_name',
			'KRB5PrincipalName realm must not contain NUL (RFC 4120 §5.2.2)',
		);
	}
	return sequence([
		explicitContext(0, kerberosString(name.realm, 'realm')),
		explicitContext(
			1,
			sequence([
				explicitContext(0, int32(name.nameType)),
				explicitContext(
					1,
					sequence(name.nameString.map((component) => kerberosString(component, 'nameString'))),
				),
			]),
		),
	]);
}

/** An otherName type-id that has no dedicated {@linkcode SubjectAltName} variant. */
function validateOtherNameTypeId(typeId: string): string {
	const oid = validateOid(typeId);
	if (oid === OIDS.idOnDnsSrv || oid === OIDS.idOnSmtpUtf8Mailbox) {
		throwExtensionEncoderError(
			'other_name_type_id_has_variant',
			`otherName type-id ${oid} is encoded through its dedicated SubjectAltName variant`,
		);
	}
	return oid;
}

function requireGeneralNameContent(
	element: Uint8Array,
	form: 'x400Address' | 'ediPartyName',
	check: (element: Uint8Array) => GeneralNameContentCheck,
): Uint8Array {
	const result = check(element);
	if (!result.ok) {
		throwExtensionEncoderError(
			'invalid_general_name_content',
			result.reason === 'unsupported'
				? `${form} contents use an encoding micro509 cannot validate`
				: `${form} contents do not match the ${form === 'x400Address' ? 'ORAddress' : 'EDIPartyName'} ASN.1 (RFC 5280)`,
		);
	}
	return element;
}

function requireSingleDerElement(value: Uint8Array): Uint8Array {
	const verdict = checkStrictDer(value);
	if (verdict !== 'valid') {
		throwExtensionEncoderError(
			'invalid_other_name_value',
			verdict === 'unsupported'
				? 'otherName value uses an encoding micro509 cannot validate'
				: 'otherName value must be exactly one DER element',
		);
	}
	return value;
}

/** RFC 9549 §2.5: an rfc822Name or rfc822Name constraint with its host in A-labels. */
export function toAsciiMailbox(value: string): string {
	const at = value.lastIndexOf('@');
	return at < 0
		? toAsciiDnsName(value)
		: `${value.slice(0, at + 1)}${toAsciiDomain(requireRelativeDomain(value.slice(at + 1)))}`;
}

/**
 * DER-encode a single {@linkcode SubjectAltName} GeneralName element.
 *
 * @param value The SAN entry to encode.
 */
export function encodeSubjectAltName(value: SubjectAltName): Uint8Array {
	switch (value.type) {
		case 'dns':
			return tlv(
				GENERAL_NAME_TAGS.dns.wireTag,
				encodeIa5Content(toAsciiDnsName(requireNonEmptyName(value.value))),
			);
		case 'email':
			return tlv(
				GENERAL_NAME_TAGS.email.wireTag,
				encodeIa5Content(toAsciiMailbox(requireNonEmptyName(value.value))),
			);
		case 'uri':
			return tlv(GENERAL_NAME_TAGS.uri.wireTag, encodeIa5Content(requireNonEmptyName(value.value)));
		case 'srv':
			return tlv(
				GENERAL_NAME_TAGS.otherName.wireTag,
				concatBytes([
					objectIdentifier(OIDS.idOnDnsSrv),
					explicitContext(
						0,
						tlv(0x16, encodeIa5Content(toAsciiSrvName(requireNonEmptyName(value.value)))),
					),
				]),
			);
		case 'smtpUtf8Mailbox':
			return tlv(
				GENERAL_NAME_TAGS.otherName.wireTag,
				concatBytes([
					objectIdentifier(OIDS.idOnSmtpUtf8Mailbox),
					explicitContext(0, utf8String(assertSmtpUtf8Mailbox(value.value))),
				]),
			);
		case 'upn':
			return tlv(
				GENERAL_NAME_TAGS.otherName.wireTag,
				concatBytes([
					objectIdentifier(OIDS.ntPrincipalName),
					explicitContext(0, utf8String(requireNonEmptyName(value.value))),
				]),
			);
		case 'krb5PrincipalName':
			return tlv(
				GENERAL_NAME_TAGS.otherName.wireTag,
				concatBytes([
					objectIdentifier(OIDS.idPkinitSan),
					explicitContext(0, encodeKrb5PrincipalName(value)),
				]),
			);
		case 'ip':
			return tlv(GENERAL_NAME_TAGS.ip.wireTag, parseIpAddressToBytes(value.value));
		case 'directoryName':
			return tlv(GENERAL_NAME_TAGS.directoryName.wireTag, decodeDirectoryNameHex(value.derHex));
		case 'otherName': {
			const typeId = validateOtherNameTypeId(value.typeId);
			const element = requireSingleDerElement(value.value);
			if (typedOtherName(typeId, element, readRootElement(element)) !== undefined) {
				throwExtensionEncoderError(
					'other_name_type_id_has_variant',
					`otherName type-id ${typeId} with this value is encoded through its dedicated SubjectAltName variant`,
				);
			}
			return tlv(
				GENERAL_NAME_TAGS.otherName.wireTag,
				concatBytes([objectIdentifier(typeId), explicitContext(0, element)]),
			);
		}
		case 'x400Address':
			return requireGeneralNameContent(
				tlv(GENERAL_NAME_TAGS.x400Address.wireTag, value.value),
				'x400Address',
				checkOrAddress,
			);
		case 'ediPartyName':
			return requireGeneralNameContent(
				tlv(GENERAL_NAME_TAGS.ediPartyName.wireTag, value.value),
				'ediPartyName',
				checkEdiPartyName,
			);
		case 'registeredID':
			return tlv(
				GENERAL_NAME_TAGS.registeredID.wireTag,
				readRootElement(objectIdentifier(validateOid(value.value))).value,
			);
		case 'unknown':
			if (generalNameTypeByWireTag(value.tag) === undefined) {
				throwExtensionEncoderError(
					'invalid_general_name_tag',
					`Invalid GeneralName tag: ${value.tag}`,
				);
			}
			return tlv(value.tag, value.value);
		default: {
			const _exhaustive: never = value;
			throw new Error(`Unhandled SubjectAltName type: ${String(_exhaustive)}`);
		}
	}
}

/** Returns the complete Name TLV from a hex-encoded DER SEQUENCE, validating the root tag. */
export function decodeDirectoryNameHex(derHex: string): Uint8Array {
	const bytes = hexToBytes(derHex);
	const element = readRootElement(bytes, { maxDepth: DEFAULT_MAX_DER_DEPTH });
	if (element.tag !== 0x30) {
		throwExtensionEncoderError(
			'directory_name_not_sequence',
			'directoryName derHex must encode a DER SEQUENCE',
		);
	}
	return bytes.slice(element.start - element.headerLength, element.end);
}

/** Encode a nonempty GeneralNames SEQUENCE for subjectAltName or issuerAltName. */
export function encodeAlternativeNames(names: readonly SubjectAltName[]): Uint8Array {
	if (names.length === 0) {
		throwExtensionEncoderError('alternative_names_empty', 'GeneralNames must not be empty');
	}
	return sequence(names.map(encodeSubjectAltName));
}

/** Check the entries of a custom alternative-name extension before issuance. */
export function assertAlternativeNamesProfile(names: readonly SubjectAltName[]): void {
	for (const name of names) assertStoredSubjectAltName(name);
}

/** Decodes a subjectAltName or issuerAltName SEQUENCE OF GeneralName. */
export function parseSubjectAltNames(
	bytes: Uint8Array,
	label = 'subjectAltName',
): readonly SubjectAltName[] {
	const sequenceElement = requireElement(
		readRootElement(bytes, { maxDepth: DEFAULT_MAX_DER_DEPTH }),
		`${label} sequence`,
	);
	if (sequenceElement.tag !== 0x30) {
		throw new Error(`${label} must use SEQUENCE`);
	}
	return parseGeneralNames(bytes, sequenceElement);
}
