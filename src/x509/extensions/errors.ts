/**
 * Stable error codes for X.509 extension encoder input validation.
 *
 * The extension builders throw on invalid construction input (an empty
 * collection, a duplicate OID, an out-of-range value). Each failure carries one
 * of these codes on a {@link ResultError}, so callers branch on `error.code` via
 * `isResultError` instead of matching message strings.
 *
 * @module
 */

import { canonicalizeOid } from '#micro509/internal/asn1/asn1';
import { DECODE_REFUSAL_CODES, rethrowDecodeRefusal } from '#micro509/internal/asn1/decode-refusal';
import { throwMicro509Error } from '#micro509/result/result';

/** Machine-readable reason an extension encoder rejected its construction input. */
export type ExtensionEncoderErrorCode =
	| 'alternative_names_empty'
	| 'authority_info_access_empty'
	| 'authority_info_access_ocsp_not_uri'
	| 'certificate_policies_empty'
	| 'crl_distribution_points_empty'
	| 'directory_name_not_sequence'
	| 'display_text_control_character'
	| 'display_text_ia5_string'
	| 'display_text_lone_surrogate'
	| 'display_text_not_nfc'
	| 'display_text_out_of_range'
	| 'distribution_point_crl_issuer_empty'
	| 'distribution_point_crl_issuer_not_directory_name'
	| 'distribution_point_empty'
	| 'distribution_point_full_name_empty'
	| 'distribution_point_relative_name_multiple_crl_issuers'
	| 'domain_trailing_dot'
	| 'duplicate_extension_oid'
	| 'duplicate_policy_oid'
	| 'edwards_key_usage_forbids_agreement_bit'
	| 'edwards_key_usage_forbids_key_cert_sign'
	| 'edwards_key_usage_requires_key_cert_sign'
	| 'edwards_key_usage_requires_signing_bit'
	| 'email_name_constraint_names_mailbox'
	| 'empty_general_name_value'
	| 'empty_subject_requires_subject_alt_name'
	| 'extended_key_usage_empty'
	| 'extension_must_be_critical'
	| 'extension_must_be_non_critical'
	| 'extension_not_supported_in_context'
	| 'invalid_bmp_string'
	| 'invalid_extension_criticality_override'
	| 'invalid_general_name_content'
	| 'invalid_general_name_tag'
	| 'invalid_ia5_string'
	| 'invalid_idn'
	| 'invalid_ip_name_constraint'
	| 'invalid_krb5_principal_name'
	| 'invalid_other_name_value'
	| 'invalid_oid'
	| 'invalid_smtp_utf8_mailbox'
	| 'invalid_srv_name'
	| 'invalid_srv_name_constraint'
	| 'invalid_uri_name_constraint'
	| 'invalid_visible_string'
	| 'key_cert_sign_requires_ca'
	| 'key_usage_empty'
	| 'limit_exceeded'
	| 'malformed_known_extension_value'
	| 'montgomery_key_usage_forbids_both_cipher_bits'
	| 'montgomery_key_usage_forbids_signature_bit'
	| 'montgomery_key_usage_requires_key_agreement'
	| 'name_constraints_empty'
	| 'no_rev_avail_conflict'
	| 'other_name_type_id_has_variant'
	| 'path_length_requires_ca'
	| 'path_length_requires_key_cert_sign'
	| 'policy_constraints_empty'
	| 'policy_mappings_any_policy'
	| 'policy_mappings_empty'
	| 'reserved_policy_qualifier_oid'
	| 'smtp_utf8_mailbox_ascii_local_part'
	| 'unknown_extended_key_usage';

/** Throws a {@link ResultError} for an extension encoder input-validation failure. */
export function throwExtensionEncoderError(
	code: ExtensionEncoderErrorCode,
	message: string,
): never {
	throwMicro509Error(code, message);
}

/**
 * @internal RFC 5280 fixes the criticality of several extensions: nameConstraints
 * (§4.2.1.10), policyConstraints (§4.2.1.11), and inhibitAnyPolicy (§4.2.1.14) are
 * critical; authorityKeyIdentifier (§4.2.1.1), subjectKeyIdentifier (§4.2.1.2),
 * and authorityInfoAccess (§4.2.2.1) are not.
 *
 * @param label Extension name quoted in the diagnostic.
 * @param required The criticality RFC 5280 mandates.
 * @param critical The criticality the caller asked for.
 */
export function assertExtensionCriticality(
	label: string,
	required: boolean,
	critical: boolean,
): void {
	if (critical === required) {
		return;
	}
	throwExtensionEncoderError(
		required ? 'extension_must_be_critical' : 'extension_must_be_non_critical',
		`The ${label} extension must be marked ${required ? 'critical' : 'non-critical'}`,
	);
}

/**
 * Throw if the string is not an encodable dotted-decimal OID, and return its
 * canonical spelling.
 *
 * Syntax alone is not enough. X.660 bounds the first arc to 0, 1, or 2 and the
 * second to under 40 beneath arcs 0 and 1, so `3.1` and `1.40` parse as decimals
 * yet cannot be encoded.
 */
export function validateOid(oid: string): string {
	if (!/^\d+(?:\.\d+)+$/.test(oid)) {
		throwExtensionEncoderError('invalid_oid', `Invalid OID: ${oid}`);
	}
	try {
		return canonicalizeOid(oid);
	} catch (error) {
		rethrowDecodeRefusal(error, DECODE_REFUSAL_CODES);
		throwExtensionEncoderError('invalid_oid', `Invalid OID: ${oid}`);
	}
}
