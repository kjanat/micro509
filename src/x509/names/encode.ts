/**
 * Distinguished-name input and DER encoding helpers.
 *
 * Encodes X.509 `Name` values used for certificate subjects, issuers,
 * and CSR subjects.\
 * A `Name` is a DER `SEQUENCE` of RelativeDistinguishedNames (RDNs), and each
 * RDN is a `SET OF` one or more name attributes.
 *
 * @see {@link https://datatracker.ietf.org/doc/html/rfc5280#appendix-A.1 RFC 5280 Appendix A.1}
 *
 * Use {@linkcode encodeName} for the common case where each attribute occupies
 * its own RDN.\
 * Use {@linkcode encodeRelativeDistinguishedName} when you need one
 * multi-valued RDN.
 *
 * `NameObject` favors convenience: populated fields are emitted in the
 * canonical order from `NAME_OBJECT_ORDER`.\
 * `NameAttribute` arrays favor control: caller order is preserved, but each
 * entry still becomes its own single-attribute RDN.
 *
 * Attribute OIDs and ASN.1 string encodings come from
 * `NAME_FIELD_DEFINITIONS`.
 *
 * @example
 * ```ts
 * import { encodeName } from 'micro509/x509';
 *
 * const subjectDer = encodeName({
 * 	country: 'US',
 * 	organization: 'ACME Inc',
 * 	commonName: 'example.com',
 * });
 *
 * // DER for: C=US, O=ACME Inc, CN=example.com
 * ```
 *
 * @example
 * ```ts
 * import { encodeName } from 'micro509/x509';
 *
 * const subjectDer = encodeName([
 * 	{ type: 'commonName', value: 'example.com' },
 * 	{ type: 'organization', value: 'ACME Inc' },
 * 	{ type: 'country', value: 'US' },
 * ]);
 *
 * // preserves caller-supplied attribute order
 * ```
 *
 * @example
 * ```ts
 * import { encodeRelativeDistinguishedName } from 'micro509/x509';
 *
 * const rdnDer = encodeRelativeDistinguishedName([
 * 	{ type: 'commonName', value: 'example.com' },
 * 	{ type: 'serialNumber', value: 'device-7' },
 * ]);
 *
 * // one multi-valued RDN containing CN + serialNumber
 * ```
 *
 * @module
 */

import { hasLoneSurrogate, objectIdentifier, sequence, setOf } from '#micro509/internal/asn1/der';
import { throwMicro509Error } from '#micro509/result/result';
import { NAME_FIELD_DEFINITIONS, NAME_OBJECT_ORDER } from '#micro509/x509/names/fields';
import type {
	NameAttribute,
	NameInput,
	NameObject,
	RelativeDistinguishedNameInput,
} from '#micro509/x509/names/model';

/** Machine-readable reason a distinguished-name encoder rejected its construction input. */
export type NameEncoderErrorCode =
	| 'relative_distinguished_name_empty'
	| 'unsupported_name_field'
	| 'name_attribute_empty'
	| 'name_attribute_too_long'
	| 'name_attribute_lone_surrogate'
	| 'invalid_country_code';

/** Throws a {@link ResultError} for a distinguished-name encoder input-validation failure. */
function throwNameEncoderError(code: NameEncoderErrorCode, message: string): never {
	throwMicro509Error(code, message);
}

/**
 * DER-encodes an X.509 `Name`.
 *
 * Returns a DER `SEQUENCE` of RelativeDistinguishedNames (RDNs).\
 * Each RDN emitted by this helper contains exactly one name attribute.
 *
 * @see {@link https://datatracker.ietf.org/doc/html/rfc5280#appendix-A.1 RFC 5280 Appendix A.1}
 *
 * {@linkcode NameObject} input emits populated fields in the canonical order from `NAME_OBJECT_ORDER`.\
 * {@linkcode NameAttribute} array input preserves caller-supplied ordering,
 * but each entry still becomes its own single-attribute RDN.
 *
 * Attribute OIDs and ASN.1 string encodings come from `NAME_FIELD_DEFINITIONS`.\
 * Empty strings and `undefined` fields are ignored when the input is a {@linkcode NameObject}.
 *
 * @example
 * ```ts
 * const der = encodeName({ country: 'US', commonName: 'example.com' });
 *
 * // emits two single-attribute RDNs: C=US, then CN=example.com
 * ```
 *
 * @example
 * ```ts
 * const der = encodeName([
 * 	{ type: 'country', value: 'US' },
 * 	{ type: 'commonName', value: 'example.com' },
 * ]);
 *
 * // preserves caller order: C first, then CN
 * ```
 *
 * @param input Name fields in convenience-object form or caller-ordered attribute form.
 * @returns DER-encoded X.509 `Name` bytes.
 * @throws {ResultError} If a value exceeds its RFC 5280 A.1 bound, an ordered attribute value is empty, a field key is unsupported, or a country code is not two characters. An input with no attributes encodes an empty Name (`30 00`) rather than throwing.
 */
export function encodeName(input: NameInput): Uint8Array {
	const attributes = isNameAttributes(input) ? input : nameObjectToAttributes(input);
	if (attributes.length === 0) {
		return sequence([]);
	}

	return sequence(attributes.map(encodeNameAttributeAsSet));
}

/** True when a {@linkcode NameInput} resolves to zero attributes (empty DN). */
export function isNameInputEmpty(input: NameInput): boolean {
	const attributes = isNameAttributes(input) ? input : nameObjectToAttributes(input);
	return attributes.length === 0;
}

/**
 * DER-encodes a single RelativeDistinguishedName (RDN).
 *
 * Returns a DER `SET OF` name attributes for one X.509 name segment.\
 * Use this when you need a multi-valued RDN.
 *
 * @see {@link https://datatracker.ietf.org/doc/html/rfc5280#appendix-A.1 RFC 5280 Appendix A.1}
 *
 * Attribute OIDs and ASN.1 string encodings come from
 * `NAME_FIELD_DEFINITIONS`.
 *
 * @example
 * ```ts
 * const rdn = encodeRelativeDistinguishedName([
 * 	{ type: 'commonName', value: 'example.com' },
 * 	{ type: 'serialNumber', value: 'device-7' },
 * ]);
 *
 * // emits one RDN with both attributes in the same SET
 * ```
 *
 * @param attributes Attribute list to encode inside one RDN.
 * @returns DER-encoded RelativeDistinguishedName bytes.
 * @throws {ResultError} If the attribute list is empty, contains an unsupported field key, an empty or over-long value, or an invalid country code.
 */
export function encodeRelativeDistinguishedName(
	attributes: RelativeDistinguishedNameInput,
): Uint8Array {
	if (attributes.length === 0) {
		throwNameEncoderError(
			'relative_distinguished_name_empty',
			'Relative distinguished name must contain at least one attribute',
		);
	}
	return setOf(attributes.map(encodeNameAttribute));
}

/** Narrows a {@linkcode NameInput} to the ordered-attribute-array form. */
function isNameAttributes(input: NameInput): input is readonly NameAttribute[] {
	return Array.isArray(input);
}

/** Wraps a single attribute in a SET OF for the Name SEQUENCE. */
function encodeNameAttributeAsSet(attribute: NameAttribute): Uint8Array {
	return setOf([encodeNameAttribute(attribute)]);
}

/**
 * DER-encodes one name attribute SEQUENCE.
 *
 * Throws for unsupported field keys, empty or over-long values, and invalid country codes.
 */
function encodeNameAttribute(attribute: NameAttribute): Uint8Array {
	const definition = NAME_FIELD_DEFINITIONS[attribute.type];
	if (definition === undefined) {
		throwNameEncoderError('unsupported_name_field', `Unsupported name field: ${attribute.type}`);
	}
	const length = [...attribute.value].length;
	if (length === 0) {
		throwNameEncoderError(
			'name_attribute_empty',
			`Name attribute ${attribute.type} must not be empty`,
		);
	}
	if (hasLoneSurrogate(attribute.value)) {
		throwNameEncoderError(
			'name_attribute_lone_surrogate',
			`Name attribute ${attribute.type} holds a lone UTF-16 surrogate`,
		);
	}
	if (attribute.type === 'country' && attribute.value.length !== 2) {
		throwNameEncoderError('invalid_country_code', 'Country must be a 2-character code');
	}
	if (definition.maxLength !== undefined && length > definition.maxLength) {
		throwNameEncoderError(
			'name_attribute_too_long',
			`Name attribute ${attribute.type} must be at most ${definition.maxLength} characters`,
		);
	}
	return sequence([objectIdentifier(definition.oid), definition.encode(attribute.value)]);
}

/** Converts a {@linkcode NameObject} to ordered attributes per `NAME_OBJECT_ORDER`. */
function nameObjectToAttributes(input: NameObject): readonly NameAttribute[] {
	const attributes: NameAttribute[] = [];
	for (const key of NAME_OBJECT_ORDER) {
		const value = input[key];
		if (typeof value === 'string' && value.length > 0) {
			attributes.push({ type: key, value });
		}
	}
	return attributes;
}
