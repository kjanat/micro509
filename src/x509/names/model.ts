/**
 * Name inputs, decoded RDNs, GeneralName alternatives and profile results.
 *
 * @module
 */

/**
 * Union of recognized distinguished-name attribute type shorthand names.
 *
 * Each key maps to an OID + ASN.1 string encoding in `NAME_FIELD_DEFINITIONS`.
 */
export type NameFieldKey =
	| 'commonName'
	| 'surname'
	| 'serialNumber'
	| 'country'
	| 'locality'
	| 'state'
	| 'street'
	| 'organization'
	| 'organizationalUnit'
	| 'title'
	| 'givenName'
	| 'emailAddress';

/**
 * Convenience object form of an X.501 distinguished name.
 *
 * Populated fields are emitted in the order defined by
 * `NAME_OBJECT_ORDER`.\
 * Each populated field becomes its own single-attribute RDN.
 *
 * For caller-controlled ordering, pass a {@linkcode NameAttribute} array to {@linkcode encodeName}.\
 * For multi-valued RDNs, use {@linkcode encodeRelativeDistinguishedName}.
 */
export interface NameObject {
	/** Subject or issuer common name (CN). */
	readonly commonName?: string;
	/** Subject surname (SN). */
	readonly surname?: string;
	/** Device or entity serial number — not the certificate serial. */
	readonly serialNumber?: string;
	/** ISO 3166 two-letter country code (C). Must be exactly 2 characters. */
	readonly country?: string;
	/** City or locality (L). */
	readonly locality?: string;
	/** State or province (ST). */
	readonly state?: string;
	/** Street address. */
	readonly street?: string;
	/** Organization name (O). */
	readonly organization?: string;
	/** Organizational unit (OU). Deprecated in modern CA practice. */
	readonly organizationalUnit?: string;
	/** Job title or functional designation. */
	readonly title?: string;
	/** First / given name (GN). */
	readonly givenName?: string;
	/** PKCS #9 emailAddress attribute (RFC 2985 §5.2.1). Encoded as IA5String, not UTF-8. RFC 5280 §4.1.2.6 deprecates it in favour of a subjectAltName rfc822Name. */
	readonly emailAddress?: string;
}

/**
 * Single name attribute within a distinguished name.
 *
 * RFC 5280 / X.501 call this structure an `AttributeTypeAndValue`.
 *
 * @see {@link https://datatracker.ietf.org/doc/html/rfc5280#appendix-A.1 RFC 5280 Appendix A.1}
 * {@linkcode encodeName} places each attribute in its own single-attribute RDN.\
 * {@linkcode encodeRelativeDistinguishedName} packs several attributes into one RDN.
 */
export interface NameAttribute {
	/** Which attribute type this pair represents. */
	readonly type: NameFieldKey;
	/** The string value for this attribute (encoding chosen per field definition). */
	readonly value: string;
}

/**
 * Input for {@linkcode encodeName}.
 *
 * Accepts either a {@linkcode NameObject} convenience shape or an ordered array of {@linkcode NameAttribute} pairs.\
 * Both forms encode one attribute per RDN.
 */
export type NameInput = NameObject | readonly NameAttribute[];

/**
 * Input for {@linkcode encodeRelativeDistinguishedName}.
 *
 * Each entry becomes one name attribute inside the RDN's `SET OF`.\
 * Use this shape for multi-valued RDNs.
 *
 * @see {@link https://datatracker.ietf.org/doc/html/rfc5280#appendix-A.1 RFC 5280 Appendix A.1}
 */
export type RelativeDistinguishedNameInput = readonly NameAttribute[];

/** Why a structured GeneralName value failed its profile. */
export type GeneralNameContentFailure = 'malformed' | 'unsupported';

export type GeneralNameContentCheck =
	| { readonly ok: true }
	| { readonly ok: false; readonly reason: GeneralNameContentFailure };

/**
 * RFC 5280 §4.2.1.6 Subject Alternative Name / GeneralName.
 *
 * Discriminated union keyed on `type`.
 *
 * Every GeneralName alternative has a typed variant. Parsing never produces
 * `'unknown'`, which remains as raw builder input.
 */
export type SubjectAltName =
	| {
			/** DNS hostname (dNSName [2]). */
			readonly type: 'dns';
			/** Fully-qualified domain name, e.g. `"example.com"`. */
			readonly value: string;
	  }
	| {
			/** IP address (iPAddress [7]). */
			readonly type: 'ip';
			/** Dotted-decimal IPv4 or colon-hex IPv6 string. */
			readonly value: string;
	  }
	| {
			/** Email address (rfc822Name [1]). */
			readonly type: 'email';
			/** RFC 2821 §4.1.2 Mailbox (`Local-part@Domain`), e.g. `"admin@example.com"`. */
			readonly value: string;
	  }
	| {
			/** URI (uniformResourceIdentifier [6]). */
			readonly type: 'uri';
			/** Absolute URI string. */
			readonly value: string;
	  }
	| {
			/** SRV-ID otherName (id-on-dnsSRV). */
			readonly type: 'srv';
			/** SRV service name, e.g. `"_imaps.example.com"`. */
			readonly value: string;
	  }
	| {
			/** SmtpUTF8Mailbox otherName (id-on-SmtpUTF8Mailbox, RFC 9598 §3). */
			readonly type: 'smtpUtf8Mailbox';
			/** Internationalized mailbox whose domain is in A-labels, e.g. `"用户@example.com"`. */
			readonly value: string;
	  }
	| {
			/** User principal name otherName (szOID_NT_PRINCIPAL_NAME, [MS-WCCE] §2.2.2.7.5), a UTF8String. */
			readonly type: 'upn';
			/** User principal name, e.g. `"user@example.com"`. */
			readonly value: string;
	  }
	| {
			/** Kerberos principal name otherName (id-pkinit-san, RFC 4556 §3.2.2). */
			readonly type: 'krb5PrincipalName';
			/** Kerberos realm, e.g. `"EXAMPLE.COM"`. */
			readonly realm: string;
			/** RFC 4120 §6.2 name type, e.g. `1` for NT-PRINCIPAL. */
			readonly nameType: number;
			/** Principal name components, e.g. `["host", "www.example.com"]`. */
			readonly nameString: readonly string[];
	  }
	| {
			/** X.500 directory name (directoryName [4]). */
			readonly type: 'directoryName';
			/** Hex-encoded DER of the Name SEQUENCE. */
			readonly derHex: string;
	  }
	| {
			/** otherName [0] of a type-id without a dedicated variant, or a UPN or KRB5PrincipalName value that does not fit its variant. */
			readonly type: 'otherName';
			/** Dotted-decimal type-id OID. */
			readonly typeId: string;
			/** DER of the single element inside `value [0] EXPLICIT`. */
			readonly value: Uint8Array;
	  }
	| {
			/** X.400 O/R address (x400Address [3]). */
			readonly type: 'x400Address';
			/** Content octets of the ORAddress SEQUENCE. */
			readonly value: Uint8Array;
	  }
	| {
			/** EDI party name (ediPartyName [5]). */
			readonly type: 'ediPartyName';
			/** Content octets of the EDIPartyName SEQUENCE. */
			readonly value: Uint8Array;
	  }
	| {
			/** Registered identifier (registeredID [8]). */
			readonly type: 'registeredID';
			/** Dotted-decimal OID. */
			readonly value: string;
	  }
	| {
			/** Raw {@linkcode GeneralName} builder input, encoded under its wire tag. */
			readonly type: 'unknown';
			/** Complete DER wire tag, e.g. 0x82 for DNS. Validated by the encoder. */
			readonly tag: number;
			/** Raw content bytes of the element. */
			readonly value: Uint8Array;
	  };

/** Alias for {@linkcode SubjectAltName} — used where RFC 5280 says "GeneralName". */
export type GeneralName = SubjectAltName;

/**
 * A single decoded name attribute from an X.501 RelativeDistinguishedName.
 *
 * RFC 5280 / X.501 call this structure an `AttributeTypeAndValue`.
 *
 * @see {@link https://datatracker.ietf.org/doc/html/rfc5280#appendix-A.1 RFC 5280 Appendix A.1}
 */
export interface ParsedNameAttribute {
	/** Dotted-decimal OID of the attribute type (e.g. `"2.5.4.3"` for CN). */
	readonly oid: string;
	/** Friendly key when the OID maps to a well-known field (CN, O, etc.). */
	readonly key?: NameFieldKey;
	/** ASN.1 tag of the value encoding (UTF8String = 0x0c, PrintableString = 0x13, etc.). */
	readonly valueTag: number;
	/** Decoded string content of the attribute value. */
	readonly value: string;
}

/**
 * An X.501 Distinguished Name decoded from an issuer or subject field.
 *
 * Provides three views of the same data: ordered RDNs, a flat attribute
 * list, and a convenience key-value map for well-known fields.
 */
export interface ParsedName {
	/** Hex-encoded DER of the complete Name SEQUENCE, usable for byte-exact comparisons. */
	readonly derHex: string;
	/** Ordered list of RelativeDistinguishedNames, preserving multi-valued RDN structure. */
	readonly rdns: readonly ParsedRelativeDistinguishedName[];
	/** Flat list of every attribute across all RDNs, in encounter order. */
	readonly attributes: readonly ParsedNameAttribute[];
	/** First-occurrence map of well-known fields (CN, O, OU, etc.) for quick lookups. */
	readonly values: Readonly<Partial<Record<NameFieldKey, string>>>;
}

/** A single RelativeDistinguishedName SET from an X.501 Name. */
export interface ParsedRelativeDistinguishedName {
	/** Hex-encoded DER of this RDN SET element. */
	readonly derHex: string;
	/** Attributes within this RDN (usually one, but multi-valued RDNs are legal). */
	readonly attributes: readonly ParsedNameAttribute[];
	/** First-occurrence map of well-known fields within this RDN. */
	readonly values: Readonly<Partial<Record<NameFieldKey, string>>>;
}
