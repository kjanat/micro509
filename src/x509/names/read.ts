/**
 * Read X.501 names and RDNs, retaining their original encodings.
 *
 * @module
 */

import {
	childrenOf,
	decodeObjectIdentifier,
	decodeString,
	requireElement,
	toHex,
} from '#micro509/internal/asn1/asn1';
import type { DerElement } from '#micro509/internal/asn1/der';
import { DEFAULT_MAX_DER_DEPTH, readRootElement } from '#micro509/internal/asn1/der';
import { nameFieldKeyFromOid } from '#micro509/x509/names/fields';
import type {
	NameFieldKey,
	ParsedName,
	ParsedNameAttribute,
	ParsedRelativeDistinguishedName,
} from '#micro509/x509/names/model';

interface NameAttributeFields {
	readonly oid: string;
	readonly valueElement: DerElement;
}

type AttributeReader = (source: Uint8Array, attribute: DerElement) => NameAttributeFields;

/** Decode a certificate or CSR Name. Directory-name constraints also require nonempty RDNs. */
export function parseName(
	source: Uint8Array,
	element: DerElement,
	requireNonEmptyRdn = false,
): ParsedName {
	if (element.tag !== 0x30) {
		throw new Error('Name must use SEQUENCE');
	}
	return collectName(source, element, (setElement) => {
		if (setElement.tag !== 0x31) {
			throw new Error('RelativeDistinguishedName must use SET');
		}
		if (requireNonEmptyRdn && setElement.start === setElement.end) {
			throw new Error('RelativeDistinguishedName must not be empty');
		}
		return parseRelativeDistinguishedName(source, setElement);
	});
}

/** Read a Name whose outer tag and attribute shape are governed by the caller. */
export function readName(
	source: Uint8Array,
	element: DerElement,
	readAttribute: AttributeReader = readNameAttribute,
): ParsedName {
	return collectName(source, element, (rdn) =>
		readRelativeDistinguishedName(source, rdn, readAttribute),
	);
}

/** Retain the exact Name DER, ordered RDNs and the first occurrence of each known field. */
function collectName(
	source: Uint8Array,
	element: DerElement,
	readRdn: (rdn: DerElement) => ParsedRelativeDistinguishedName,
): ParsedName {
	const rdns: ParsedRelativeDistinguishedName[] = [];
	const attributes: ParsedNameAttribute[] = [];
	const values: Partial<Record<NameFieldKey, string>> = {};
	for (const setElement of childrenOf(source, element)) {
		const rdn = readRdn(setElement);
		rdns.push(rdn);
		for (const attribute of rdn.attributes) {
			attributes.push(attribute);
			if (attribute.key !== undefined && values[attribute.key] === undefined) {
				values[attribute.key] = attribute.value;
			}
		}
	}
	return {
		derHex: toHex(source.slice(element.start - element.headerLength, element.end)),
		rdns,
		attributes,
		values,
	};
}

/** Decode a single RDN SET element. */
export function parseRelativeDistinguishedName(
	source: Uint8Array,
	element: DerElement,
): ParsedRelativeDistinguishedName {
	return readRelativeDistinguishedName(source, element, readCertificateAttribute);
}

/** Decode the AttributeTypeAndValue pairs within a SET element. */
export function readRelativeDistinguishedName(
	source: Uint8Array,
	setElement: DerElement,
	readAttribute: AttributeReader = readNameAttribute,
): ParsedRelativeDistinguishedName {
	const attributes: ParsedNameAttribute[] = [];
	const values: Partial<Record<NameFieldKey, string>> = {};
	for (const attributeSequence of childrenOf(source, setElement)) {
		const { oid, valueElement } = readAttribute(source, attributeSequence);
		const fieldKey = nameFieldKeyFromOid(oid);
		const fieldValue = decodeString(valueElement.tag, valueElement.value);
		const attribute: ParsedNameAttribute =
			fieldKey !== undefined
				? { oid, key: fieldKey, valueTag: valueElement.tag, value: fieldValue }
				: { oid, valueTag: valueElement.tag, value: fieldValue };
		attributes.push(attribute);
		if (fieldKey !== undefined && values[fieldKey] === undefined) {
			values[fieldKey] = fieldValue;
		}
	}
	return {
		derHex: toHex(source.slice(setElement.start - setElement.headerLength, setElement.end)),
		attributes,
		values,
	};
}

/** Certificate attributes require an exact SEQUENCE of OID and value. */
function readCertificateAttribute(source: Uint8Array, attribute: DerElement): NameAttributeFields {
	if (attribute.tag !== 0x30) {
		throw new Error('AttributeTypeAndValue must use SEQUENCE');
	}
	const parts = childrenOf(source, attribute);
	if (parts.length !== 2) {
		throw new Error('AttributeTypeAndValue must contain type and value');
	}
	const typeElement = requireElement(parts[0], 'name OID');
	if (typeElement.tag !== 0x06) {
		throw new Error('AttributeTypeAndValue type must use OBJECT IDENTIFIER');
	}
	const oid = decodeObjectIdentifier(typeElement.value);
	const valueElement = requireElement(parts[1], 'name value');
	return { oid, valueElement };
}

/** Responder names and CRL relative names decode the OID before checking for a value. */
export function readNameAttribute(source: Uint8Array, attribute: DerElement): NameAttributeFields {
	const parts = childrenOf(source, attribute);
	const oid = decodeObjectIdentifier(requireElement(parts[0], 'name OID').value);
	return { oid, valueElement: requireElement(parts[1], 'name value') };
}

/** CRL and CMS issuer names check both required fields before decoding the OID. */
export function readIssuerAttribute(
	source: Uint8Array,
	attribute: DerElement,
	label = 'issuer attribute',
): NameAttributeFields {
	const parts = childrenOf(source, attribute);
	const type = requireElement(parts[0], `${label} OID`);
	const valueElement = requireElement(parts[1], `${label} value`);
	return { oid: decodeObjectIdentifier(type.value), valueElement };
}

/** Decodes a bare DER-encoded X.501 Name, as carried in a `directoryName` GeneralName. */
export function parseDistinguishedNameDer(bytes: Uint8Array): ParsedName {
	const nameElement = requireElement(
		readRootElement(bytes, { maxDepth: DEFAULT_MAX_DER_DEPTH }),
		'distinguished name sequence',
	);
	if (nameElement.tag !== 0x30) {
		throw new Error('distinguished name must use SEQUENCE');
	}
	return parseName(bytes, nameElement);
}
