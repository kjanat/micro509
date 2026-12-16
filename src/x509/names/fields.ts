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

/** Return the dotted-decimal attribute OID for a distinguished-name field. */
export function getNameFieldOid(field: NameFieldKey): string {
	return NAME_FIELD_DEFINITIONS[field].oid;
}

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

const NAME_FIELD_ALIASES = new Map<string, NameFieldKey>([
	['countryname', 'country'],
	['localityname', 'locality'],
	['stateorprovincename', 'state'],
	['streetaddress', 'street'],
	['organizationname', 'organization'],
	['organizationalunitname', 'organizationalUnit'],
	['s', 'state'],
	['t', 'title'],
	['e', 'emailAddress'],
	['email', 'emailAddress'],
]);

for (const key of NAME_OBJECT_ORDER) {
	const oid = getNameFieldOid(key);
	NAME_FIELD_KEYS_BY_OID.set(oid, key);
	NAME_FIELD_ALIASES.set(key.toLowerCase(), key);
	const keyword = DN_ATTRIBUTE_KEYWORDS[oid];
	if (keyword !== undefined) NAME_FIELD_ALIASES.set(keyword.toLowerCase(), key);
}

/**
 * Resolve a DN keyword, attribute name or field key, ignoring case and outer
 * whitespace. Unknown aliases return undefined. Use {@linkcode parseNameFieldOid}
 * for dotted-decimal OIDs.
 */
export function parseNameFieldAlias(alias: string): NameFieldKey | undefined {
	return NAME_FIELD_ALIASES.get(alias.trim().toLowerCase());
}

/**
 * Look up a distinguished-name field by exact dotted-decimal OID.
 * Returns `undefined` for unsupported OIDs, display names such as `CN`, and aliases.
 */
export function parseNameFieldOid(oid: string): NameFieldKey | undefined {
	return NAME_FIELD_KEYS_BY_OID.get(oid);
}
