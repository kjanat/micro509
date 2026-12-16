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
	assertCertificateKeyUsage,
	assertCustomExtensionsValid,
	assertNoRevAvailProfile,
	assertSafeCurveKeyUsage,
	findCustomExtensionValue,
	resolveCriticalityOverrides,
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
 * a default `{ ca: false }` when neither typed nor raw basic constraints
 * are supplied through {@linkcode CertificateExtensionsInput}.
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
	assertSafeCurveKeyUsage(subjectPublicKeyInfo, input);
	assertNoRevAvailProfile(input);
	assertCertificateKeyUsage(input);
	return encodeExtensions(input, { subjectPublicKeyInfo, authorityKeyIdentifier, subjectIsEmpty });
}

/** Build a CSR extensionRequest without generating key identifiers or default basicConstraints. */
export function buildRequestedExtensions(
	input: CertificateExtensionsInput | undefined,
): Uint8Array[] {
	assertCustomExtensionsValid(input, 'csr');
	return encodeExtensions(input);
}

/** Keep extension ordering and override resolution identical for both builders. */
function encodeExtensions(
	input: CertificateExtensionsInput = {},
	certificate?: {
		readonly subjectPublicKeyInfo: Uint8Array;
		readonly authorityKeyIdentifier: Uint8Array | undefined;
		readonly subjectIsEmpty: boolean;
	},
): Uint8Array[] {
	const overrides = resolveCriticalityOverrides(input, certificate?.subjectIsEmpty === true);
	const encoded: Uint8Array[] = [];
	const seen = new Set<string>();
	function add<TParsed, TInput>(
		definition: ExtensionDefinition<TParsed, TInput>,
		value: NoInfer<TInput> | undefined,
	): void {
		if (value === undefined || (Array.isArray(value) && value.length === 0)) return;
		const critical = overrides[definition.field] ?? definition.defaultCritical;
		pushExtension(encoded, seen, definition.oid, definition.encode(value), critical);
	}

	let basicConstraints = input.basicConstraints;
	if (
		certificate &&
		basicConstraints === undefined &&
		findCustomExtensionValue(input, BASIC_CONSTRAINTS_EXTENSION_DEFINITION.oid) === undefined
	) {
		basicConstraints = { ca: false };
	}
	add(BASIC_CONSTRAINTS_EXTENSION_DEFINITION, basicConstraints);
	if (certificate) {
		add(
			SUBJECT_KEY_IDENTIFIER_EXTENSION_DEFINITION,
			buildSubjectKeyIdentifier(certificate.subjectPublicKeyInfo),
		);
		add(AUTHORITY_KEY_IDENTIFIER_EXTENSION_DEFINITION, certificate.authorityKeyIdentifier);
	}
	add(KEY_USAGE_EXTENSION_DEFINITION, input.keyUsage);
	add(NAME_CONSTRAINTS_EXTENSION_DEFINITION, input.nameConstraints);
	add(SUBJECT_ALT_NAME_EXTENSION_DEFINITION, input.subjectAltNames);
	add(EXTENDED_KEY_USAGE_EXTENSION_DEFINITION, input.extendedKeyUsage);
	add(CERTIFICATE_POLICIES_EXTENSION_DEFINITION, input.certificatePolicies);
	add(POLICY_MAPPINGS_EXTENSION_DEFINITION, input.policyMappings);
	add(POLICY_CONSTRAINTS_EXTENSION_DEFINITION, input.policyConstraints);
	add(INHIBIT_ANY_POLICY_EXTENSION_DEFINITION, input.inhibitAnyPolicy);
	add(AUTHORITY_INFO_ACCESS_EXTENSION_DEFINITION, input.authorityInfoAccess);
	add(CRL_DISTRIBUTION_POINTS_EXTENSION_DEFINITION, input.crlDistributionPoints);
	if (input.noRevAvail === true) add(NO_REV_AVAIL_EXTENSION_DEFINITION, true);
	for (const extension of input.customExtensions ?? []) {
		pushExtension(
			encoded,
			seen,
			extension.oid,
			new Uint8Array(extension.value),
			extension.critical ?? false,
		);
	}
	return encoded;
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
