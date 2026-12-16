/**
 * Internal extension registry for certificate and CSR parsing.
 *
 * Maps each supported extension OID to a definition that can decode DER,
 * encode input, and apply parsed values to the accumulator used during
 * certificate/CSR parsing.
 *
 * @module
 */

import { hexToBytes } from '#micro509/internal/asn1/asn1';
import { nullValue } from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import {
	assertAuthorityInfoAccessProfile,
	decodeNoRevAvail,
	encodeAuthorityInfoAccess,
	parseAuthorityInfoAccess,
} from '#micro509/x509/extensions/access';
import {
	assertAlternativeNamesProfile,
	encodeAlternativeNames,
	parseSubjectAltNames,
} from '#micro509/x509/extensions/alternative-names';
import {
	assertNameConstraintsProfile,
	encodeBasicConstraints,
	encodeNameConstraints,
	parseBasicConstraints,
	parseNameConstraints,
} from '#micro509/x509/extensions/constraints';
import { EXTENSION_CRITICALITY } from '#micro509/x509/extensions/criticality';
import {
	assertCrlDistributionPointsProfile,
	encodeCrlDistributionPoints,
	parseCrlDistributionPoints,
} from '#micro509/x509/extensions/distribution-points';
import { assertExtensionCriticality } from '#micro509/x509/extensions/errors';
import {
	decodeSubjectKeyIdentifier,
	encodeAuthorityKeyIdentifier,
	encodeSubjectKeyIdentifier,
	parseAuthorityKeyIdentifier,
} from '#micro509/x509/extensions/key-identifiers';
import {
	encodeExtendedKeyUsage,
	encodeKeyUsage,
	parseExtendedKeyUsage,
	parseKeyUsage,
} from '#micro509/x509/extensions/key-usage';
import type {
	AuthorityInformationAccess,
	AuthorityInformationAccessInput,
	BasicConstraints,
	CertificatePolicies,
	DistributionPoint,
	ExtendedKeyUsage,
	ExtensionCriticality,
	ExtensionDefinition,
	ExtensionRegistryContext,
	InhibitAnyPolicy,
	KeyUsage,
	NameConstraints,
	ParsedBitFlags,
	ParsedDistributionPoint,
	ParsedNameConstraintForm,
	PolicyConstraints,
	PolicyMappings,
	RegisteredExtensionDefinition,
} from '#micro509/x509/extensions/model';
import {
	encodeCertificatePolicies,
	encodeInhibitAnyPolicy,
	encodePolicyConstraints,
	encodePolicyMappings,
	parseCertificatePolicies,
	parseInhibitAnyPolicy,
	parsePolicyConstraints,
	parsePolicyMappings,
} from '#micro509/x509/extensions/policies';
import type { SubjectAltName } from '#micro509/x509/names/model';

/** Registry entry for Basic Constraints (OID 2.5.29.19). Critical by default. */
export const BASIC_CONSTRAINTS_EXTENSION_DEFINITION: RegisteredExtensionDefinition<BasicConstraints> =
	defineExtensionDefinition<BasicConstraints>({
		oid: OIDS.basicConstraints,
		contexts: ['certificate', 'csr'],
		field: 'basicConstraints',
		decode: parseBasicConstraints,
		encode: encodeBasicConstraints,
		assertProfile: (value) => {
			encodeBasicConstraints(value);
		},
		applyParsed: (accumulator, value) => {
			accumulator.basicConstraints = value;
		},
	});

/** Registry entry for Key Usage (OID 2.5.29.15). Critical by default. */
export const KEY_USAGE_EXTENSION_DEFINITION: RegisteredExtensionDefinition<
	ParsedBitFlags<KeyUsage>,
	readonly KeyUsage[]
> = defineExtensionDefinition<ParsedBitFlags<KeyUsage>, readonly KeyUsage[]>({
	oid: OIDS.keyUsage,
	contexts: ['certificate', 'csr'],
	field: 'keyUsage',
	decode: parseKeyUsage,
	encode: encodeKeyUsage,
	assertProfile: (value) => {
		encodeKeyUsage(value.flags);
	},
	applyParsed: (accumulator, value) => {
		accumulator.keyUsage = value;
	},
});

/** Registry entry for Extended Key Usage (OID 2.5.29.37). Non-critical by default. */
export const EXTENDED_KEY_USAGE_EXTENSION_DEFINITION: RegisteredExtensionDefinition<
	readonly ExtendedKeyUsage[]
> = defineExtensionDefinition<readonly ExtendedKeyUsage[]>({
	oid: OIDS.extendedKeyUsage,
	contexts: ['certificate', 'csr'],
	field: 'extendedKeyUsage',
	decode: parseExtendedKeyUsage,
	encode: encodeExtendedKeyUsage,
	assertProfile: (value) => {
		encodeExtendedKeyUsage(value);
	},
	applyParsed: (accumulator, value) => {
		accumulator.extendedKeyUsage = value;
	},
});

/** Registry entry for Subject Alternative Name (OID 2.5.29.17). Non-critical by default. */
export const SUBJECT_ALT_NAME_EXTENSION_DEFINITION: RegisteredExtensionDefinition<
	readonly SubjectAltName[]
> = defineExtensionDefinition<readonly SubjectAltName[]>({
	oid: OIDS.subjectAltName,
	contexts: ['certificate', 'csr'],
	field: 'subjectAltNames',
	decode: parseSubjectAltNames,
	encode: encodeAlternativeNames,
	assertProfile: assertAlternativeNamesProfile,
	applyParsed: (accumulator, value) => {
		accumulator.subjectAltNames = value;
	},
});

/** Registry entry for Issuer Alternative Name (OID 2.5.29.18). Non-critical by default. */
export const ISSUER_ALT_NAME_EXTENSION_DEFINITION: RegisteredExtensionDefinition<
	readonly SubjectAltName[]
> = defineExtensionDefinition<readonly SubjectAltName[]>({
	oid: OIDS.issuerAltName,
	contexts: ['certificate'],
	field: 'issuerAltNames',
	decode: (valueDer) => parseSubjectAltNames(valueDer, 'issuerAltName'),
	encode: encodeAlternativeNames,
	assertProfile: assertAlternativeNamesProfile,
	applyParsed: (accumulator, value) => {
		accumulator.issuerAltNames = value;
	},
});

/** Registry entry for Name Constraints (OID 2.5.29.30). Critical by default. */
export const NAME_CONSTRAINTS_EXTENSION_DEFINITION: RegisteredExtensionDefinition<
	NameConstraints<ParsedNameConstraintForm>,
	NameConstraints
> = defineExtensionDefinition<NameConstraints<ParsedNameConstraintForm>, NameConstraints>({
	oid: OIDS.nameConstraints,
	contexts: ['certificate', 'csr'],
	field: 'nameConstraints',
	decode: parseNameConstraints,
	encode: encodeNameConstraints,
	assertProfile: assertNameConstraintsProfile,
	applyParsed: (accumulator, value) => {
		accumulator.nameConstraints = value;
	},
});

/** Registry entry for Certificate Policies (OID 2.5.29.32). Non-critical by default. */
export const CERTIFICATE_POLICIES_EXTENSION_DEFINITION: RegisteredExtensionDefinition<CertificatePolicies> =
	defineExtensionDefinition<CertificatePolicies>({
		oid: OIDS.certificatePolicies,
		contexts: ['certificate', 'csr'],
		field: 'certificatePolicies',
		decode: parseCertificatePolicies,
		encode: encodeCertificatePolicies,
		assertProfile: (value) => {
			encodeCertificatePolicies(value);
		},
		applyParsed: (accumulator, value) => {
			accumulator.certificatePolicies = value;
		},
	});

/** Registry entry for Policy Mappings (OID 2.5.29.33). Critical by default. */
export const POLICY_MAPPINGS_EXTENSION_DEFINITION: RegisteredExtensionDefinition<PolicyMappings> =
	defineExtensionDefinition<PolicyMappings>({
		oid: OIDS.policyMappings,
		contexts: ['certificate', 'csr'],
		field: 'policyMappings',
		decode: parsePolicyMappings,
		encode: encodePolicyMappings,
		assertProfile: (value) => {
			encodePolicyMappings(value);
		},
		applyParsed: (accumulator, value) => {
			accumulator.policyMappings = value;
		},
	});

/** Registry entry for Policy Constraints (OID 2.5.29.36). Critical by default. */
export const POLICY_CONSTRAINTS_EXTENSION_DEFINITION: RegisteredExtensionDefinition<PolicyConstraints> =
	defineExtensionDefinition<PolicyConstraints>({
		oid: OIDS.policyConstraints,
		contexts: ['certificate', 'csr'],
		field: 'policyConstraints',
		decode: parsePolicyConstraints,
		encode: encodePolicyConstraints,
		assertProfile: (value) => {
			encodePolicyConstraints(value);
		},
		applyParsed: (accumulator, value) => {
			accumulator.policyConstraints = value;
		},
	});

/** Registry entry for Inhibit anyPolicy (OID 2.5.29.54). Critical by default. */
export const INHIBIT_ANY_POLICY_EXTENSION_DEFINITION: RegisteredExtensionDefinition<InhibitAnyPolicy> =
	defineExtensionDefinition<InhibitAnyPolicy>({
		oid: OIDS.inhibitAnyPolicy,
		contexts: ['certificate', 'csr'],
		field: 'inhibitAnyPolicy',
		decode: parseInhibitAnyPolicy,
		encode: encodeInhibitAnyPolicy,
		assertProfile: (value) => {
			encodeInhibitAnyPolicy(value);
		},
		applyParsed: (accumulator, value) => {
			accumulator.inhibitAnyPolicy = value;
		},
	});

/** Registry entry for Authority Information Access (OID 1.3.6.1.5.5.7.1.1). Non-critical. */
export const AUTHORITY_INFO_ACCESS_EXTENSION_DEFINITION: RegisteredExtensionDefinition<
	readonly AuthorityInformationAccess[],
	readonly AuthorityInformationAccessInput[]
> = defineExtensionDefinition<
	readonly AuthorityInformationAccess[],
	readonly AuthorityInformationAccessInput[]
>({
	oid: OIDS.authorityInfoAccess,
	contexts: ['certificate', 'csr'],
	field: 'authorityInfoAccess',
	decode: parseAuthorityInfoAccess,
	encode: encodeAuthorityInfoAccess,
	assertProfile: assertAuthorityInfoAccessProfile,
	applyParsed: (accumulator, value) => {
		accumulator.authorityInfoAccess = value;
	},
});

/** Registry entry for CRL Distribution Points (OID 2.5.29.31). Non-critical by default. */
export const CRL_DISTRIBUTION_POINTS_EXTENSION_DEFINITION: RegisteredExtensionDefinition<
	readonly ParsedDistributionPoint[],
	readonly DistributionPoint[]
> = defineExtensionDefinition<readonly ParsedDistributionPoint[], readonly DistributionPoint[]>({
	oid: OIDS.cRLDistributionPoints,
	contexts: ['certificate', 'csr'],
	field: 'crlDistributionPoints',
	decode: parseCrlDistributionPoints,
	encode: encodeCrlDistributionPoints,
	assertProfile: assertCrlDistributionPointsProfile,
	applyParsed: (accumulator, value) => {
		accumulator.crlDistributionPoints = value;
	},
});

/** Registry entry for No Revocation Available (OID 2.5.29.56, RFC 9608 §2). Non-critical. */
export const NO_REV_AVAIL_EXTENSION_DEFINITION: RegisteredExtensionDefinition<true> =
	defineExtensionDefinition<true>({
		oid: OIDS.noRevAvail,
		contexts: ['certificate', 'csr'],
		field: 'noRevAvail',
		decode: decodeNoRevAvail,
		encode: nullValue,
		assertProfile: () => {
			// Decoding already checks the only possible payload, DER NULL.
		},
		applyParsed: (accumulator, value) => {
			accumulator.noRevAvail = value;
		},
	});

/** Registry entry for Subject Key Identifier (OID 2.5.29.14). Auto-generated; non-critical. */
export const SUBJECT_KEY_IDENTIFIER_EXTENSION_DEFINITION: RegisteredExtensionDefinition<
	string,
	string | Uint8Array
> = defineExtensionDefinition<string, string | Uint8Array>({
	oid: OIDS.subjectKeyIdentifier,
	contexts: ['certificate'],
	field: 'subjectKeyIdentifier',
	autoGenerated: true,
	decode: decodeSubjectKeyIdentifier,
	encode: encodeSubjectKeyIdentifier,
	assertProfile: (value) => {
		hexToBytes(value);
	},
	applyParsed: (accumulator, value) => {
		accumulator.subjectKeyIdentifier = value;
	},
});

/** Registry entry for Authority Key Identifier (OID 2.5.29.35). Auto-generated; non-critical. */
export const AUTHORITY_KEY_IDENTIFIER_EXTENSION_DEFINITION: RegisteredExtensionDefinition<
	string | undefined,
	string | Uint8Array
> = defineExtensionDefinition<string | undefined, string | Uint8Array>({
	oid: OIDS.authorityKeyIdentifier,
	contexts: ['certificate'],
	field: 'authorityKeyIdentifier',
	autoGenerated: true,
	decode: parseAuthorityKeyIdentifier,
	encode: encodeAuthorityKeyIdentifier,
	assertProfile: (value) => {
		if (value !== undefined) {
			hexToBytes(value);
		}
	},
	applyParsed: (accumulator, value) => {
		if (value !== undefined) {
			accumulator.authorityKeyIdentifier = value;
		}
	},
});

/** Union of all built-in extension definition constants. */
export type KnownExtensionDefinition =
	| typeof BASIC_CONSTRAINTS_EXTENSION_DEFINITION
	| typeof KEY_USAGE_EXTENSION_DEFINITION
	| typeof EXTENDED_KEY_USAGE_EXTENSION_DEFINITION
	| typeof SUBJECT_ALT_NAME_EXTENSION_DEFINITION
	| typeof ISSUER_ALT_NAME_EXTENSION_DEFINITION
	| typeof NAME_CONSTRAINTS_EXTENSION_DEFINITION
	| typeof CERTIFICATE_POLICIES_EXTENSION_DEFINITION
	| typeof POLICY_MAPPINGS_EXTENSION_DEFINITION
	| typeof POLICY_CONSTRAINTS_EXTENSION_DEFINITION
	| typeof INHIBIT_ANY_POLICY_EXTENSION_DEFINITION
	| typeof AUTHORITY_INFO_ACCESS_EXTENSION_DEFINITION
	| typeof CRL_DISTRIBUTION_POINTS_EXTENSION_DEFINITION
	| typeof NO_REV_AVAIL_EXTENSION_DEFINITION
	| typeof SUBJECT_KEY_IDENTIFIER_EXTENSION_DEFINITION
	| typeof AUTHORITY_KEY_IDENTIFIER_EXTENSION_DEFINITION;

/** All built-in extension definitions, in registration order. */
export const CERT_CSR_EXTENSION_DEFINITIONS: readonly KnownExtensionDefinition[] = [
	BASIC_CONSTRAINTS_EXTENSION_DEFINITION,
	KEY_USAGE_EXTENSION_DEFINITION,
	EXTENDED_KEY_USAGE_EXTENSION_DEFINITION,
	SUBJECT_ALT_NAME_EXTENSION_DEFINITION,
	ISSUER_ALT_NAME_EXTENSION_DEFINITION,
	NAME_CONSTRAINTS_EXTENSION_DEFINITION,
	CERTIFICATE_POLICIES_EXTENSION_DEFINITION,
	POLICY_MAPPINGS_EXTENSION_DEFINITION,
	POLICY_CONSTRAINTS_EXTENSION_DEFINITION,
	INHIBIT_ANY_POLICY_EXTENSION_DEFINITION,
	AUTHORITY_INFO_ACCESS_EXTENSION_DEFINITION,
	CRL_DISTRIBUTION_POINTS_EXTENSION_DEFINITION,
	NO_REV_AVAIL_EXTENSION_DEFINITION,
	SUBJECT_KEY_IDENTIFIER_EXTENSION_DEFINITION,
	AUTHORITY_KEY_IDENTIFIER_EXTENSION_DEFINITION,
];

/** OID-keyed lookup for known extension definitions. */
const EXTENSION_DEFINITION_MAP = new Map<string, KnownExtensionDefinition>(
	CERT_CSR_EXTENSION_DEFINITIONS.map((definition) => [definition.oid, definition]),
);

/**
 * Return all known extension definitions, optionally filtered by context.
 *
 * @param context If provided, only definitions valid in that context are returned.
 */
export function listExtensionDefinitions(
	context?: ExtensionRegistryContext,
): readonly KnownExtensionDefinition[] {
	if (context === undefined) {
		return CERT_CSR_EXTENSION_DEFINITIONS;
	}
	return CERT_CSR_EXTENSION_DEFINITIONS.filter((definition) =>
		definition.contexts.includes(context),
	);
}

/**
 * Look up a known extension definition by OID.
 *
 * Overloaded for each built-in OID constant to return the exact definition type;
 * the generic `string` form returns the union or `undefined`.
 *
 * @param oid Dotted-decimal extension OID.
 * @returns The matching definition, or `undefined` for unrecognized OIDs.
 */
export function getExtensionDefinition(
	oid: typeof OIDS.basicConstraints,
): typeof BASIC_CONSTRAINTS_EXTENSION_DEFINITION;

/** Exact definition for the Key Usage extension. */
export function getExtensionDefinition(
	oid: typeof OIDS.keyUsage,
): typeof KEY_USAGE_EXTENSION_DEFINITION;

/** Exact definition for the Extended Key Usage extension. */
export function getExtensionDefinition(
	oid: typeof OIDS.extendedKeyUsage,
): typeof EXTENDED_KEY_USAGE_EXTENSION_DEFINITION;

/** Exact definition for the Subject Alternative Name extension. */
export function getExtensionDefinition(
	oid: typeof OIDS.subjectAltName,
): typeof SUBJECT_ALT_NAME_EXTENSION_DEFINITION;

/** Exact definition for the Issuer Alternative Name extension. */
export function getExtensionDefinition(
	oid: typeof OIDS.issuerAltName,
): typeof ISSUER_ALT_NAME_EXTENSION_DEFINITION;

/** Exact definition for the Name Constraints extension. */
export function getExtensionDefinition(
	oid: typeof OIDS.nameConstraints,
): typeof NAME_CONSTRAINTS_EXTENSION_DEFINITION;

/** Exact definition for the Certificate Policies extension. */
export function getExtensionDefinition(
	oid: typeof OIDS.certificatePolicies,
): typeof CERTIFICATE_POLICIES_EXTENSION_DEFINITION;

/** Exact definition for the Policy Mappings extension. */
export function getExtensionDefinition(
	oid: typeof OIDS.policyMappings,
): typeof POLICY_MAPPINGS_EXTENSION_DEFINITION;

/** Exact definition for the Policy Constraints extension. */
export function getExtensionDefinition(
	oid: typeof OIDS.policyConstraints,
): typeof POLICY_CONSTRAINTS_EXTENSION_DEFINITION;

/** Exact definition for the Inhibit Any-Policy extension. */
export function getExtensionDefinition(
	oid: typeof OIDS.inhibitAnyPolicy,
): typeof INHIBIT_ANY_POLICY_EXTENSION_DEFINITION;

/** Exact definition for the Authority Information Access extension. */
export function getExtensionDefinition(
	oid: typeof OIDS.authorityInfoAccess,
): typeof AUTHORITY_INFO_ACCESS_EXTENSION_DEFINITION;

/** Exact definition for the CRL Distribution Points extension. */
export function getExtensionDefinition(
	oid: typeof OIDS.cRLDistributionPoints,
): typeof CRL_DISTRIBUTION_POINTS_EXTENSION_DEFINITION;

/** Exact definition for the No Revocation Available extension. */
export function getExtensionDefinition(
	oid: typeof OIDS.noRevAvail,
): typeof NO_REV_AVAIL_EXTENSION_DEFINITION;

/** Exact definition for the Subject Key Identifier extension. */
export function getExtensionDefinition(
	oid: typeof OIDS.subjectKeyIdentifier,
): typeof SUBJECT_KEY_IDENTIFIER_EXTENSION_DEFINITION;

/** Exact definition for the Authority Key Identifier extension. */
export function getExtensionDefinition(
	oid: typeof OIDS.authorityKeyIdentifier,
): typeof AUTHORITY_KEY_IDENTIFIER_EXTENSION_DEFINITION;

/** Generic lookup: returns the matching definition, or `undefined` for unrecognized OIDs. */
export function getExtensionDefinition(oid: string): KnownExtensionDefinition | undefined;

export function getExtensionDefinition(oid: string): KnownExtensionDefinition | undefined {
	return EXTENSION_DEFINITION_MAP.get(oid);
}

/**
 * Register an {@linkcode ExtensionDefinition} literal, capturing its
 * decode-and-apply and decode-and-validate closures.
 *
 * Both closures are built here, where `TParsed` is concrete, so that
 * `decodeAndApply` and `assertDerProfile` can be called through the
 * union-typed `KnownExtensionDefinition` without hitting TypeScript's
 * correlated-union limitation.
 */
function defineExtensionDefinition<TParsed, TInput = TParsed>(
	definition: Omit<
		ExtensionDefinition<TParsed, TInput>,
		'criticality' | 'defaultCritical' | 'assertProfile'
	> & {
		assertProfile(value: TParsed): void;
	},
): RegisteredExtensionDefinition<TParsed, TInput> {
	const criticality: ExtensionCriticality = EXTENSION_CRITICALITY[definition.field];
	const defaultCritical =
		criticality.kind === 'configurable' ? criticality.default : criticality.kind === 'required';
	function assertProfile(value: TParsed, critical: boolean): void {
		definition.assertProfile(value);
		if (criticality.kind !== 'configurable') {
			assertExtensionCriticality(definition.field, defaultCritical, critical);
		}
	}
	return {
		...definition,
		criticality,
		defaultCritical,
		assertProfile,
		decodeAndApply: (accumulator, valueDer) => {
			definition.applyParsed(accumulator, definition.decode(valueDer));
		},
		assertDerProfile: (valueDer, critical) => {
			assertProfile(definition.decode(valueDer), critical);
		},
	};
}
