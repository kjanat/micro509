/**
 * Assemble certificate extensions and CSR extension requests.
 *
 * @module
 */

import { encodeExtension } from '#micro509/x509/extensions';
import { throwExtensionEncoderError, validateOid } from '#micro509/x509/extensions/errors';
import { buildSubjectKeyIdentifier } from '#micro509/x509/extensions/key-identifiers';
import type {
	CertificateExtensionsInput,
	ExtensionDefinition,
} from '#micro509/x509/extensions/model';
import {
	assertCaBasicConstraintsCritical,
	assertCustomExtensionsValid,
	assertEmptySubjectHasCriticalSubjectAltName,
	assertNoRevAvailProfile,
	assertPathLengthKeyUsage,
	assertSafeCurveKeyUsage,
} from '#micro509/x509/extensions/profiles';
import {
	AUTHORITY_INFO_ACCESS_EXTENSION_DEFINITION,
	AUTHORITY_KEY_IDENTIFIER_EXTENSION_DEFINITION,
	BASIC_CONSTRAINTS_EXTENSION_DEFINITION,
	CERTIFICATE_POLICIES_EXTENSION_DEFINITION,
	CRL_DISTRIBUTION_POINTS_EXTENSION_DEFINITION,
	EXTENDED_KEY_USAGE_EXTENSION_DEFINITION,
	INHIBIT_ANY_POLICY_EXTENSION_DEFINITION,
	KEY_USAGE_EXTENSION_DEFINITION,
	NAME_CONSTRAINTS_EXTENSION_DEFINITION,
	NO_REV_AVAIL_EXTENSION_DEFINITION,
	POLICY_CONSTRAINTS_EXTENSION_DEFINITION,
	POLICY_MAPPINGS_EXTENSION_DEFINITION,
	SUBJECT_ALT_NAME_EXTENSION_DEFINITION,
	SUBJECT_KEY_IDENTIFIER_EXTENSION_DEFINITION,
} from '#micro509/x509/extensions/registry';

/**
 * Build the v3 extensions block for a certificate.
 *
 * Automatically adds SKI, AKI (when a key identifier is given), and
 * basicConstraints (defaults to `{ ca: false }`). Additional extensions
 * come from the caller's {@linkcode CertificateExtensionsInput}.
 *
 * @param subjectPublicKeyInfo DER-encoded SPKI of the subject.
 * @param authorityKeyIdentifier Key identifier for the AKI, or `undefined` to omit it.
 * @param input Optional extension configuration.
 * @param subjectIsEmpty Whether the certificate subject DN is empty. When `true`, a
 *   subjectAltName extension is required and marked critical per RFC 5280 §4.2.1.6.
 * @returns Array of DER-encoded Extension SEQUENCEs.
 */
export function buildCertificateExtensions(
	subjectPublicKeyInfo: Uint8Array,
	authorityKeyIdentifier: Uint8Array | undefined,
	input: CertificateExtensionsInput | undefined,
	subjectIsEmpty = false,
): Uint8Array[] {
	assertCustomExtensionsValid(input, 'certificate');
	if (subjectIsEmpty) {
		assertEmptySubjectHasCriticalSubjectAltName(input);
	}
	assertPathLengthKeyUsage(input);
	assertSafeCurveKeyUsage(subjectPublicKeyInfo, input);
	assertNoRevAvailProfile(input);
	const extensions: Uint8Array[] = [];
	const seen = new Set<string>();
	const basicConstraints = input?.basicConstraints ?? { ca: false };
	pushKnownExtension(extensions, seen, BASIC_CONSTRAINTS_EXTENSION_DEFINITION, basicConstraints);
	pushKnownExtension(
		extensions,
		seen,
		SUBJECT_KEY_IDENTIFIER_EXTENSION_DEFINITION,
		buildSubjectKeyIdentifier(subjectPublicKeyInfo),
	);
	if (authorityKeyIdentifier !== undefined) {
		pushKnownExtension(
			extensions,
			seen,
			AUTHORITY_KEY_IDENTIFIER_EXTENSION_DEFINITION,
			authorityKeyIdentifier,
		);
	}
	appendConfiguredExtensions(extensions, seen, input, {
		includeBasicConstraints: false,
		subjectIsEmpty,
	});
	return extensions;
}

/**
 * Build the extensions for a CSR's extensionRequest attribute.
 *
 * Unlike {@linkcode buildCertificateExtensions}, SKI/AKI are not auto-generated.
 *
 * @param input Optional extension configuration.
 * @returns Array of DER-encoded Extension SEQUENCEs.
 */
export function buildRequestedExtensions(
	input: CertificateExtensionsInput | undefined,
): Uint8Array[] {
	assertCustomExtensionsValid(input, 'csr');
	assertPathLengthKeyUsage(input);
	const extensions: Uint8Array[] = [];
	const seen = new Set<string>();
	appendConfiguredExtensions(extensions, seen, input, { includeBasicConstraints: true });
	return extensions;
}

/** Encode and push each configured extension from the input, enforcing no duplicates. */
function appendConfiguredExtensions(
	encoded: Uint8Array[],
	seen: Set<string>,
	input: CertificateExtensionsInput | undefined,
	options: {
		readonly includeBasicConstraints: boolean;
		/** When true, SAN is marked critical per RFC 5280 §4.2.1.6. */
		readonly subjectIsEmpty?: boolean;
	},
): void {
	if (input === undefined) {
		return;
	}
	appendConstraintExtensions(encoded, seen, input, options.includeBasicConstraints);
	appendIdentityExtensions(encoded, seen, input, options.subjectIsEmpty === true);
	appendPolicyExtensions(encoded, seen, input);
	appendAccessExtensions(encoded, seen, input);
	appendCustomExtensions(encoded, seen, input);
}

function appendConstraintExtensions(
	encoded: Uint8Array[],
	seen: Set<string>,
	input: CertificateExtensionsInput,
	includeBasicConstraints: boolean,
): void {
	assertCaBasicConstraintsCritical(input);
	if (includeBasicConstraints && input.basicConstraints !== undefined) {
		pushKnownExtension(
			encoded,
			seen,
			BASIC_CONSTRAINTS_EXTENSION_DEFINITION,
			input.basicConstraints,
		);
	}
	if (input.keyUsage !== undefined && input.keyUsage.length > 0) {
		pushKnownExtension(
			encoded,
			seen,
			KEY_USAGE_EXTENSION_DEFINITION,
			input.keyUsage,
			input.critical?.keyUsage,
		);
	}
	if (input.nameConstraints !== undefined) {
		pushKnownExtension(encoded, seen, NAME_CONSTRAINTS_EXTENSION_DEFINITION, input.nameConstraints);
	}
}

function appendIdentityExtensions(
	encoded: Uint8Array[],
	seen: Set<string>,
	input: CertificateExtensionsInput,
	subjectIsEmpty: boolean,
): void {
	if (input.subjectAltNames !== undefined && input.subjectAltNames.length > 0) {
		// RFC 5280 §4.2.1.6: SAN MUST be critical when subject DN is empty.
		const sanCritical = subjectIsEmpty ? true : input.critical?.subjectAltNames;
		pushKnownExtension(
			encoded,
			seen,
			SUBJECT_ALT_NAME_EXTENSION_DEFINITION,
			input.subjectAltNames,
			sanCritical,
		);
	}
	if (input.extendedKeyUsage !== undefined && input.extendedKeyUsage.length > 0) {
		pushKnownExtension(
			encoded,
			seen,
			EXTENDED_KEY_USAGE_EXTENSION_DEFINITION,
			input.extendedKeyUsage,
			input.critical?.extendedKeyUsage,
		);
	}
}

/** Appends configured certificate-policy extensions while enforcing unique OIDs. */
function appendPolicyExtensions(
	encoded: Uint8Array[],
	seen: Set<string>,
	input: CertificateExtensionsInput,
): void {
	if (input.certificatePolicies !== undefined && input.certificatePolicies.length > 0) {
		pushKnownExtension(
			encoded,
			seen,
			CERTIFICATE_POLICIES_EXTENSION_DEFINITION,
			input.certificatePolicies,
		);
	}
	if (input.policyMappings !== undefined && input.policyMappings.length > 0) {
		pushKnownExtension(encoded, seen, POLICY_MAPPINGS_EXTENSION_DEFINITION, input.policyMappings);
	}
	if (input.policyConstraints !== undefined) {
		pushKnownExtension(
			encoded,
			seen,
			POLICY_CONSTRAINTS_EXTENSION_DEFINITION,
			input.policyConstraints,
		);
	}
	if (input.inhibitAnyPolicy !== undefined) {
		pushKnownExtension(
			encoded,
			seen,
			INHIBIT_ANY_POLICY_EXTENSION_DEFINITION,
			input.inhibitAnyPolicy,
		);
	}
}

function appendAccessExtensions(
	encoded: Uint8Array[],
	seen: Set<string>,
	input: CertificateExtensionsInput,
): void {
	if (input.authorityInfoAccess !== undefined && input.authorityInfoAccess.length > 0) {
		pushKnownExtension(
			encoded,
			seen,
			AUTHORITY_INFO_ACCESS_EXTENSION_DEFINITION,
			input.authorityInfoAccess,
		);
	}
	if (input.crlDistributionPoints !== undefined && input.crlDistributionPoints.length > 0) {
		pushKnownExtension(
			encoded,
			seen,
			CRL_DISTRIBUTION_POINTS_EXTENSION_DEFINITION,
			input.crlDistributionPoints,
		);
	}
	if (input.noRevAvail === true) {
		pushKnownExtension(encoded, seen, NO_REV_AVAIL_EXTENSION_DEFINITION, true);
	}
}

/** Push each custom extension. Context and payload were checked by `assertCustomExtensionsValid`. */
function appendCustomExtensions(
	encoded: Uint8Array[],
	seen: Set<string>,
	input: CertificateExtensionsInput,
): void {
	for (const extension of input.customExtensions ?? []) {
		pushExtension(
			encoded,
			seen,
			extension.oid,
			new Uint8Array(extension.value),
			extension.critical ?? false,
		);
	}
}

/** Encode a known extension via its registry definition and push it. */
function pushKnownExtension<TParsed, TInput>(
	encoded: Uint8Array[],
	seen: Set<string>,
	definition: ExtensionDefinition<TParsed, TInput>,
	value: TInput,
	critical = definition.defaultCritical,
): void {
	pushExtension(encoded, seen, definition.oid, definition.encode(value), critical);
}

/**
 * Encode and push an extension, rejecting duplicate OIDs.
 *
 * Duplicate identity is the canonical OID, because two spellings that differ only
 * by leading zeros in an arc encode to the same wire bytes. The diagnostic quotes
 * the OID as submitted, which is the string the caller can find in their input.
 */
function pushExtension(
	encoded: Uint8Array[],
	seen: Set<string>,
	oid: string,
	value: Uint8Array,
	critical = false,
): void {
	const identity = validateOid(oid);
	if (seen.has(identity)) {
		throwExtensionEncoderError('duplicate_extension_oid', `Duplicate extension OID: ${oid}`);
	}
	seen.add(identity);
	encoded.push(encodeExtension(oid, value, critical));
}
