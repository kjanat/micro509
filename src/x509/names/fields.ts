/**
 * Distinguished-name field metadata.
 *
 * Maps friendly {@linkcode NameFieldKey} names to their ASN.1 OIDs and string-encoding functions.
 * @module
 */

import { ia5String, printableString, utf8String } from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import type { NameFieldKey } from '#micro509/x509/names/model';

/**
 * OID and ASN.1 string encoder for one distinguished-name attribute type.
 */
export interface NameFieldDefinition {
	/** Dotted-decimal OID (e.g. `"2.5.4.3"` for commonName). */
	readonly oid: string;
	/** Encodes the attribute value to the correct ASN.1 string type (UTF8, PrintableString, IA5). */
	readonly encode: (value: string) => Uint8Array;
	/** RFC 5280 Appendix A.1 upper bound in characters, when the X.520 type defines one. */
	readonly maxLength?: number;
}

/**
 * Registry mapping every {@linkcode NameFieldKey} to its OID and ASN.1 encoder.
 *
 * Country and serialNumber use PrintableString; emailAddress uses IA5String;
 * all others use UTF8String.
 */
export const NAME_FIELD_DEFINITIONS: Record<NameFieldKey, NameFieldDefinition> = {
	commonName: { oid: OIDS.commonName, encode: utf8String, maxLength: 64 },
	surname: { oid: OIDS.surname, encode: utf8String, maxLength: 32768 },
	serialNumber: { oid: OIDS.serialNumber, encode: printableString, maxLength: 64 },
	country: { oid: OIDS.countryName, encode: printableString },
	locality: { oid: OIDS.localityName, encode: utf8String, maxLength: 128 },
	state: { oid: OIDS.stateOrProvinceName, encode: utf8String, maxLength: 128 },
	street: { oid: OIDS.streetAddress, encode: utf8String },
	organization: { oid: OIDS.organizationName, encode: utf8String, maxLength: 64 },
	organizationalUnit: { oid: OIDS.organizationalUnitName, encode: utf8String, maxLength: 64 },
	title: { oid: OIDS.title, encode: utf8String, maxLength: 64 },
	givenName: { oid: OIDS.givenName, encode: utf8String, maxLength: 32768 },
	emailAddress: { oid: OIDS.emailAddress, encode: ia5String, maxLength: 255 },
};

/**
 * Dotted-decimal attribute OIDs for the fields accepted by {@linkcode encodeName}.
 * Use {@linkcode nameFieldKeyFromOid} for the reverse lookup.
 */
export const NAME_FIELD_OIDS: Readonly<Record<NameFieldKey, string>> = Object.freeze({
	commonName: NAME_FIELD_DEFINITIONS.commonName.oid,
	surname: NAME_FIELD_DEFINITIONS.surname.oid,
	serialNumber: NAME_FIELD_DEFINITIONS.serialNumber.oid,
	country: NAME_FIELD_DEFINITIONS.country.oid,
	locality: NAME_FIELD_DEFINITIONS.locality.oid,
	state: NAME_FIELD_DEFINITIONS.state.oid,
	street: NAME_FIELD_DEFINITIONS.street.oid,
	organization: NAME_FIELD_DEFINITIONS.organization.oid,
	organizationalUnit: NAME_FIELD_DEFINITIONS.organizationalUnit.oid,
	title: NAME_FIELD_DEFINITIONS.title.oid,
	givenName: NAME_FIELD_DEFINITIONS.givenName.oid,
	emailAddress: NAME_FIELD_DEFINITIONS.emailAddress.oid,
});

/**
 * Canonical emission order when converting a {@linkcode NameObject} to RDN attributes.
 *
 * Follows the conventional `C/ST/L/STREET/O/OU/CN/…` ordering.
 */
export const NAME_OBJECT_ORDER: readonly NameFieldKey[] = [
	'country',
	'state',
	'locality',
	'street',
	'organization',
	'organizationalUnit',
	'commonName',
	'givenName',
	'surname',
	'title',
	'serialNumber',
	'emailAddress',
];

/**
 * Display keyword for a DN attribute type, keyed by OID.
 *
 * RFC 4514 [§3](https://datatracker.ietf.org/doc/html/rfc4514#section-3) defines
 * `CN`, `L`, `ST`, `O`, `OU`, `C`, `STREET`, `DC`, and `UID`; the rest are the short
 * names `openssl` prints for attribute types the RFC leaves to the dotted OID.
 */
export const DN_ATTRIBUTE_KEYWORDS: Readonly<Record<string, string>> = {
	[OIDS.commonName]: 'CN',
	[OIDS.surname]: 'SN',
	[OIDS.serialNumber]: 'serialNumber',
	[OIDS.countryName]: 'C',
	[OIDS.localityName]: 'L',
	[OIDS.stateOrProvinceName]: 'ST',
	[OIDS.streetAddress]: 'STREET',
	[OIDS.organizationName]: 'O',
	[OIDS.organizationalUnitName]: 'OU',
	[OIDS.title]: 'title',
	[OIDS.givenName]: 'GN',
	[OIDS.emailAddress]: 'emailAddress',
	[OIDS.userId]: 'UID',
	[OIDS.domainComponent]: 'DC',
};

/** Reverse lookup table: OID string → friendly {@linkcode NameFieldKey}. */
const NAME_FIELD_KEYS_BY_OID = new Map<string, NameFieldKey>();

for (const key of NAME_OBJECT_ORDER) {
	NAME_FIELD_KEYS_BY_OID.set(NAME_FIELD_OIDS[key], key);
}

/**
 * Look up a distinguished-name field by exact dotted-decimal OID.
 * Returns `undefined` for unsupported OIDs, display names such as `CN`, and aliases.
 */
export function nameFieldKeyFromOid(oid: string): NameFieldKey | undefined {
	return NAME_FIELD_KEYS_BY_OID.get(oid);
}
