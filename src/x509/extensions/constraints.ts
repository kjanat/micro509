/**
 * Basic constraints and permitted and excluded GeneralName subtrees.
 *
 * @module
 */

import {
	childrenOf,
	decodeBoolean,
	decodeNonNegativeIntegerNumber,
	decodeObjectIdentifier,
	decodeString,
	requireElement,
	toHex,
} from '#micro509/internal/asn1/asn1';
import type { DerElement } from '#micro509/internal/asn1/der';
import {
	bool,
	concatBytes,
	DEFAULT_MAX_DER_DEPTH,
	explicitContext,
	implicitConstructedContext,
	integerFromNumber,
	objectIdentifier,
	readRootElement,
	sequence,
	tlv,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import {
	decodeDirectoryNameHex,
	encodeIa5Content,
	toAsciiDnsName,
	toAsciiMailbox,
	toAsciiSrvNameConstraint,
} from '#micro509/x509/extensions/alternative-names';
import { throwExtensionEncoderError } from '#micro509/x509/extensions/errors';
import type {
	BasicConstraints,
	GeneralSubtree,
	NameConstraintForm,
	NameConstraints,
	ParsedNameConstraintForm,
} from '#micro509/x509/extensions/model';
import { readDirectoryNameTlv } from '#micro509/x509/names/directory';
import { decodeSrvName, otherNameValueDer, readOtherName } from '#micro509/x509/names/general';
import { parseUriNameConstraint } from '#micro509/x509/names/profile';
import { GENERAL_NAME_TAGS, generalNameTypeByWireTag } from '#micro509/x509/names/tags';

/**
 * DER-encode a {@linkcode BasicConstraints} value.
 *
 * @param input CA flag and optional pathLength.
 * @returns DER SEQUENCE suitable for wrapping in an Extension OCTET STRING.
 */
export function encodeBasicConstraints(input: BasicConstraints): Uint8Array {
	const fields: Uint8Array[] = [];
	if (input.ca) {
		fields.push(bool(true));
	}
	if (input.pathLength !== undefined) {
		if (!input.ca) {
			throwExtensionEncoderError(
				'path_length_requires_ca',
				'basicConstraints pathLength requires ca = true',
			);
		}
		fields.push(integerFromNumber(input.pathLength));
	}
	return sequence(fields);
}

/**
 * DER-encode a Name Constraints extension value.
 *
 * @param constraints Permitted and/or excluded subtrees.
 */
export function encodeNameConstraints(constraints: NameConstraints): Uint8Array {
	assertNameConstraintsProfile(constraints);
	const parts: Uint8Array[] = [];
	if (constraints.permittedSubtrees !== undefined && constraints.permittedSubtrees.length > 0) {
		parts.push(
			implicitConstructedContext(
				0,
				concatBytes(constraints.permittedSubtrees.map(encodeGeneralSubtree)),
			),
		);
	}
	if (constraints.excludedSubtrees !== undefined && constraints.excludedSubtrees.length > 0) {
		parts.push(
			implicitConstructedContext(
				1,
				concatBytes(constraints.excludedSubtrees.map(encodeGeneralSubtree)),
			),
		);
	}
	return sequence(parts);
}

/**
 * @internal RFC 5280 §4.2.1.10: a nameConstraints extension states at least one
 * of permittedSubtrees and excludedSubtrees, and neither may be an empty set.
 */
export function assertNameConstraintsProfile(constraints: {
	readonly permittedSubtrees?: readonly unknown[];
	readonly excludedSubtrees?: readonly unknown[];
}): void {
	const permitted = constraints.permittedSubtrees?.length ?? 0;
	const excluded = constraints.excludedSubtrees?.length ?? 0;
	if (permitted === 0 && excluded === 0) {
		throwExtensionEncoderError(
			'name_constraints_empty',
			'nameConstraints must set permittedSubtrees or excludedSubtrees',
		);
	}
}

/** DER-encode a GeneralSubtree SEQUENCE (base name only; min/max omitted per RFC 5280). */
function encodeGeneralSubtree(subtree: GeneralSubtree): Uint8Array {
	return sequence([encodeNameConstraintForm(subtree.base)]);
}

/** DER-encode a NameConstraintForm as an implicit-tagged {@linkcode GeneralName}. */
function encodeNameConstraintForm(form: NameConstraintForm): Uint8Array {
	switch (form.type) {
		case 'dns':
			return tlv(GENERAL_NAME_TAGS.dns.wireTag, encodeIa5Content(toAsciiDnsName(form.value)));
		case 'email':
			if (form.value.includes('@')) {
				throwExtensionEncoderError(
					'email_name_constraint_names_mailbox',
					'An rfc822Name constraint names a host or a domain, not a particular mailbox (RFC 9549 §2.2)',
				);
			}
			return tlv(GENERAL_NAME_TAGS.email.wireTag, encodeIa5Content(toAsciiMailbox(form.value)));
		case 'uri':
			if (parseUriNameConstraint(form.value) === undefined) {
				throwExtensionEncoderError(
					'invalid_uri_name_constraint',
					'A uniformResourceIdentifier constraint is a fully qualified domain name, with a leading period for its subdomains (RFC 5280 §4.2.1.10)',
				);
			}
			return tlv(GENERAL_NAME_TAGS.uri.wireTag, encodeIa5Content(form.value));
		case 'ip': {
			const total = form.addressBytes.length + form.maskBytes.length;
			if (form.addressBytes.length !== form.maskBytes.length || (total !== 8 && total !== 32)) {
				throwExtensionEncoderError(
					'invalid_ip_name_constraint',
					'IP name constraint must be 8 octets (IPv4) or 32 octets (IPv6)',
				);
			}
			return tlv(GENERAL_NAME_TAGS.ip.wireTag, concatBytes([form.addressBytes, form.maskBytes]));
		}
		case 'directoryName':
			return tlv(GENERAL_NAME_TAGS.directoryName.wireTag, decodeDirectoryNameHex(form.derHex));
		case 'srv':
			return tlv(
				GENERAL_NAME_TAGS.otherName.wireTag,
				concatBytes([
					objectIdentifier(OIDS.idOnDnsSrv),
					explicitContext(0, tlv(0x16, encodeIa5Content(toAsciiSrvNameConstraint(form.value)))),
				]),
			);
		default: {
			const _exhaustive: never = form;
			throw new Error(`Unhandled NameConstraintForm type: ${String(_exhaustive)}`);
		}
	}
}

/** Decodes the Basic Constraints extension value DER. */
export function parseBasicConstraints(bytes: Uint8Array): BasicConstraints {
	const element = readRootElement(bytes, { maxDepth: DEFAULT_MAX_DER_DEPTH });
	if (element.tag !== 0x30) {
		throw new Error('basicConstraints must use SEQUENCE');
	}
	const children = childrenOf(bytes, element);
	let ca = false;
	let pathLength: number | undefined;
	let sawCa = false;
	let sawPathLength = false;
	for (const child of children) {
		if (child.tag === 0x01) {
			if (sawCa) {
				throw new Error('basicConstraints cA must not repeat');
			}
			if (sawPathLength) {
				throw new Error('basicConstraints cA must precede pathLength');
			}
			sawCa = true;
			ca = decodeBoolean(child.value);
			continue;
		}
		if (child.tag === 0x02) {
			if (sawPathLength) {
				throw new Error('basicConstraints pathLength must not repeat');
			}
			sawPathLength = true;
			pathLength = decodeNonNegativeIntegerNumber(child.value, 'basicConstraints pathLength');
			continue;
		}
		throw new Error(`Unsupported basicConstraints field tag: ${String(child.tag)}`);
	}
	if (pathLength !== undefined && ca !== true) {
		throw new Error('basicConstraints pathLength requires cA = true');
	}
	if (ca) {
		return pathLength !== undefined ? { ca: true, pathLength } : { ca: true };
	}
	return { ca: false };
}

/** Decodes the Name Constraints extension value. */
export function parseNameConstraints(bytes: Uint8Array): NameConstraints<ParsedNameConstraintForm> {
	const sequenceElement = requireElement(
		readRootElement(bytes, {
			maxDepth: DEFAULT_MAX_DER_DEPTH,
			allowOpaqueConstructedTags: [
				GENERAL_NAME_TAGS.otherName.wireTag,
				GENERAL_NAME_TAGS.x400Address.wireTag,
				GENERAL_NAME_TAGS.ediPartyName.wireTag,
			],
		}),
		'nameConstraints sequence',
	);
	if (sequenceElement.tag !== 0x30) {
		throw new Error('nameConstraints must use SEQUENCE');
	}
	let permittedSubtrees: readonly GeneralSubtree<ParsedNameConstraintForm>[] | undefined;
	let excludedSubtrees: readonly GeneralSubtree<ParsedNameConstraintForm>[] | undefined;
	for (const child of childrenOf(bytes, sequenceElement)) {
		if (child.tag === 0xa0) {
			if (permittedSubtrees !== undefined) {
				throw new Error('nameConstraints permittedSubtrees must not repeat');
			}
			permittedSubtrees = parseGeneralSubtrees(bytes, child);
		} else if (child.tag === 0xa1) {
			if (excludedSubtrees !== undefined) {
				throw new Error('nameConstraints excludedSubtrees must not repeat');
			}
			excludedSubtrees = parseGeneralSubtrees(bytes, child);
		} else {
			throw new Error(`Unsupported nameConstraints field tag: ${String(child.tag)}`);
		}
	}
	return {
		...(permittedSubtrees !== undefined ? { permittedSubtrees } : {}),
		...(excludedSubtrees !== undefined ? { excludedSubtrees } : {}),
	};
}

/** Decode a SEQUENCE OF GeneralSubtree from a permittedSubtrees or excludedSubtrees wrapper. */
function parseGeneralSubtrees(
	source: Uint8Array,
	container: DerElement,
): readonly GeneralSubtree<ParsedNameConstraintForm>[] {
	const subtrees: GeneralSubtree<ParsedNameConstraintForm>[] = [];
	const subtreeElements = childrenOf(source, container);
	if (subtreeElements.length === 0) {
		throw new Error('name constraints GeneralSubtrees must not be empty');
	}
	for (const subtreeElement of subtreeElements) {
		const form = parseGeneralSubtree(source, subtreeElement);
		if (form !== undefined) {
			subtrees.push({ base: form });
		}
	}
	return subtrees;
}

function parseGeneralSubtree(
	source: Uint8Array,
	subtreeElement: DerElement,
): ParsedNameConstraintForm | undefined {
	if (subtreeElement.tag !== 0x30) {
		throw new Error('name constraints GeneralSubtree must use SEQUENCE');
	}
	const children = childrenOf(source, subtreeElement);
	const baseElement = children[0];
	if (baseElement === undefined) {
		throw new Error('GeneralSubtree base is required');
	}
	validateGeneralSubtreeBounds(children.slice(1));
	return parseNameConstraintGeneralName(source, baseElement);
}

function validateGeneralSubtreeBounds(children: readonly DerElement[]): void {
	let sawMinimum = false;
	for (const child of children) {
		if (child.tag === 0x80) {
			if (sawMinimum) throw new Error('name constraints GeneralSubtree minimum must not repeat');
			sawMinimum = true;
			if (
				decodeNonNegativeIntegerNumber(child.value, 'name constraints GeneralSubtree minimum') !== 0
			) {
				throw new Error('name constraints GeneralSubtree minimum must be 0');
			}
			continue;
		}
		if (child.tag === 0x81)
			throw new Error('name constraints GeneralSubtree maximum is not supported');
		throw new Error(`Unsupported name constraints GeneralSubtree field tag: ${String(child.tag)}`);
	}
}

/** Decode a GeneralName for use in name constraints (IP carries address+mask). */
function parseNameConstraintGeneralName(
	source: Uint8Array,
	element: DerElement,
): ParsedNameConstraintForm | undefined {
	const type = generalNameTypeByWireTag(element.tag);
	switch (type) {
		case 'otherName': {
			const { typeId, value } = readOtherName(source, element);
			return typeId === OIDS.idOnDnsSrv
				? { type: 'srv', value: decodeSrvName(value) }
				: { type, typeId, value: otherNameValueDer(source, value) };
		}
		case 'email':
		case 'dns':
		case 'uri':
			return { type, value: decodeString(0x16, element.value) };
		case 'ip': {
			if (element.value.length === 8) {
				return {
					type,
					addressBytes: element.value.slice(0, 4),
					maskBytes: element.value.slice(4, 8),
				};
			}
			if (element.value.length === 32) {
				return {
					type,
					addressBytes: element.value.slice(0, 16),
					maskBytes: element.value.slice(16, 32),
				};
			}
			throw new Error(
				`Invalid IP name constraint: expected 8 (IPv4) or 32 (IPv6) bytes, got ${String(element.value.length)}`,
			);
		}
		case 'directoryName':
			return {
				type,
				derHex: toHex(readDirectoryNameTlv(element)),
			};
		case 'x400Address':
		case 'ediPartyName':
			return { type, value: new Uint8Array(element.value) };
		case 'registeredID':
			return { type, value: decodeObjectIdentifier(element.value) };
		case undefined:
			throw new Error(`Unsupported name constraint GeneralName tag: ${String(element.tag)}`);
	}
}
