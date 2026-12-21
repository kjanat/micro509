---
outline: [2, 3]
---

# Error Codes

Every expected failure in micro509 carries a machine-readable code. `Result`-returning
APIs put it on `result.error.code` (or `result.code` on flattened failures); builder
APIs that take developer-supplied config throw a coded error that `isResultError`
detects and `error.code` discriminates.

This page lists **every** public error-code union and its members, grouped by the
entrypoint that owns it. A repo test extracts these unions from the type declarations
and fails when this page and the exported types disagree, in either direction.

::: info Stability
Unions may gain members in minor releases; treat them as non-exhaustive and keep a
`default` branch. Renaming or removing a code only happens in a major release.
:::

## micro509/crypto

### HmacSha256ErrorCode

| Code               | Meaning                                                      |
| ------------------ | ------------------------------------------------------------ |
| `key_unsuitable`   | Empty secret, wrong key type or hash, or missing usage       |
| `provider_failure` | WebCrypto could not perform the operation                    |
| `tag_mismatch`     | The tag is not 32 bytes or does not authenticate the message |

### RandomBytesErrorCode

| Code                 | Meaning                                                      |
| -------------------- | ------------------------------------------------------------ |
| `invalid_length`     | The requested length is not an integer from 1 through 65,536 |
| `random_unavailable` | WebCrypto could not supply secure random bytes               |

## micro509/kdf

### Argon2ErrorCode

Returned by `deriveArgon2` from `micro509/kdf`.

| Code                 | Meaning                                                                               |
| -------------------- | ------------------------------------------------------------------------------------- |
| `invalid_parameters` | Invalid numeric parameters, resource ceilings or input buffers.                       |
| `limit_exceeded`     | The request exceeds the configured per-call resource limits.                          |
| `unsupported`        | The requested variant, version or input range is unavailable in the selected backend. |
| `derivation_failed`  | The backend failed or returned invalid output.                                        |

## micro509/x509

### ParseCertificateErrorCode

| Code             | Meaning                                                                                                                                                 |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `limit_exceeded` | A micro509 limit: an OBJECT IDENTIFIER sub-identifier encoded in more than 64 octets, a tag number of 2^53 or more, or DER nested deeper than 64 levels |
| `malformed`      | Input is not a valid DER or PEM X.509 certificate                                                                                                       |
| `unsupported`    | A TeletexString name value holds an octet outside the X.690 §8.23.5.2 initial state, which micro509 does not decode                                     |

### ParseCertificateSigningRequestErrorCode

| Code             | Meaning                                                                                                                                                 |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `limit_exceeded` | A micro509 limit: an OBJECT IDENTIFIER sub-identifier encoded in more than 64 octets, a tag number of 2^53 or more, or DER nested deeper than 64 levels |
| `malformed`      | Input is not a valid DER or PEM PKCS#10 request                                                                                                         |
| `unsupported`    | A TeletexString name value holds an octet outside the X.690 §8.23.5.2 initial state, which micro509 does not decode                                     |

### MatchCertificatePrivateKeyErrorCode

| Code                    | Meaning                                                                             |
| ----------------------- | ----------------------------------------------------------------------------------- |
| `key_mismatch`          | Right algorithm, different key                                                      |
| `key_type_mismatch`     | Private key algorithm differs from the SPKI's                                       |
| `limit_exceeded`        | Certificate exceeds a micro509 decoding limit, see `ParseCertificateErrorCode`      |
| `malformed_certificate` | Certificate source failed to parse                                                  |
| `unsupported`           | Certificate holds a value micro509 does not decode, see `ParseCertificateErrorCode` |
| `key_not_extractable`   | The private key disallows export for SPKI comparison                                |
| `key_unsuitable`        | The supplied handle is a public or secret key                                       |
| `unsupported_algorithm` | This private key algorithm has no supported public-key derivation                   |
| `provider_failure`      | WebCrypto could not derive or export the public key                                 |

### CreateCertificateErrorCode

| Code                                   | Meaning                                                                             |
| -------------------------------------- | ----------------------------------------------------------------------------------- |
| `issuer_certificate_invalid`           | `issuerCertificate` is not a PEM, DER or parsed certificate                         |
| `issuer_distinguished_name_empty`      | [RFC 5280 §4.1.2.4][rfc5280-section-4.1.2.4] requires a non-empty issuer DN         |
| `serial_number_not_positive`           | Serial must be a positive integer ([RFC 5280 §4.1.2.2][rfc5280-section-4.1.2.2])    |
| `serial_number_too_long`               | Serial DER INTEGER exceeds 20 octets ([RFC 5280 §4.1.2.2][rfc5280-section-4.1.2.2]) |
| `validity_date_invalid`                | `notBefore`, `notAfter` or `days` gives an invalid date                             |
| `validity_not_after_before_not_before` | Validity window ends before it starts                                               |

### NameEncoderErrorCode

| Code                                | Meaning                                                                      |
| ----------------------------------- | ---------------------------------------------------------------------------- |
| `invalid_country_code`              | Country attribute is not exactly two letters                                 |
| `name_attribute_empty`              | Attribute value is empty ([RFC 5280 A.1][rfc5280-appendix-A.1] `SIZE (1..)`) |
| `name_attribute_lone_surrogate`     | Attribute value holds a lone UTF-16 surrogate, which has no UTF-8 encoding   |
| `name_attribute_too_long`           | Attribute value exceeds its [RFC 5280 A.1][rfc5280-appendix-A.1] upper bound |
| `relative_distinguished_name_empty` | RDN carries no attributes                                                    |
| `unsupported_name_field`            | Attribute key is not an encodable name field                                 |

### ExtensionEncoderErrorCode

| Code                                                    | Meaning                                                                                                                                                                    |
| ------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `alternative_names_empty`                               | GeneralNames requires at least one entry                                                                                                                                   |
| `authority_info_access_empty`                           | AIA input has no access descriptions                                                                                                                                       |
| `authority_info_access_ocsp_not_uri`                    | An OCSP access method requires a URI location                                                                                                                              |
| `certificate_policies_empty`                            | certificatePolicies lists no policies                                                                                                                                      |
| `crl_distribution_points_empty`                         | cRLDistributionPoints lists no points                                                                                                                                      |
| `directory_name_not_sequence`                           | directoryName payload is not a DER SEQUENCE                                                                                                                                |
| `display_text_control_character`                        | explicitText contains a C0 or C1 control character ([RFC 6818 §3][rfc6818-section-3])                                                                                      |
| `display_text_ia5_string`                               | explicitText requested as IA5String ([RFC 6818 §3][rfc6818-section-3])                                                                                                     |
| `display_text_lone_surrogate`                           | explicitText or noticeRef organization holds a lone UTF-16 surrogate                                                                                                       |
| `display_text_not_nfc`                                  | UTF8String or BMPString explicitText is not NFC ([RFC 6818 §3][rfc6818-section-3])                                                                                         |
| `display_text_out_of_range`                             | User-notice DisplayText length outside [RFC 5280][rfc5280] bounds                                                                                                          |
| `distribution_point_crl_issuer_empty`                   | `cRLIssuer` present but holds no name                                                                                                                                      |
| `distribution_point_crl_issuer_not_directory_name`      | `cRLIssuer` entries must be directoryNames ([RFC 5280 §4.2.1.13][rfc5280-section-4.2.1.13])                                                                                |
| `distribution_point_empty`                              | Distribution point carries no field at all                                                                                                                                 |
| `distribution_point_full_name_empty`                    | `fullName` present but holds no GeneralName                                                                                                                                |
| `distribution_point_relative_name_multiple_crl_issuers` | `nameRelativeToCRLIssuer` permits at most one `cRLIssuer`                                                                                                                  |
| `domain_trailing_dot`                                   | A dNSName or rfc822Name domain ends in the root dot, outside the [RFC 1034 §3.5][rfc1034-section-3.5] preferred name syntax ([RFC 5280 §4.2.1.6][rfc5280-section-4.2.1.6]) |
| `duplicate_extension_oid`                               | Same extension OID supplied twice                                                                                                                                          |
| `duplicate_policy_oid`                                  | Same policy OID listed twice                                                                                                                                               |
| `edwards_key_usage_forbids_agreement_bit`               | Ed25519/Ed448 keyUsage asserts an agreement or cipher bit                                                                                                                  |
| `edwards_key_usage_forbids_key_cert_sign`               | End-entity Edwards certificate asserts `keyCertSign`                                                                                                                       |
| `edwards_key_usage_requires_key_cert_sign`              | Edwards CA keyUsage missing `keyCertSign`                                                                                                                                  |
| `edwards_key_usage_requires_signing_bit`                | Edwards keyUsage missing a signing bit ([RFC 9295 §3][rfc9295-section-3])                                                                                                  |
| `email_name_constraint_names_mailbox`                   | rfc822Name constraint names a mailbox ([RFC 9549 §2.2][rfc9549-section-2.2])                                                                                               |
| `empty_general_name_value`                              | dNSName/rfc822Name/URI/SRV value is empty                                                                                                                                  |
| `empty_subject_requires_subject_alt_name`               | Empty subject DN without a critical, non-empty SAN                                                                                                                         |
| `extended_key_usage_empty`                              | EKU list is empty                                                                                                                                                          |
| `extension_must_be_critical`                            | [RFC 5280][rfc5280] fixes this extension as critical                                                                                                                       |
| `extension_must_be_non_critical`                        | [RFC 5280][rfc5280] fixes this extension as non-critical                                                                                                                   |
| `extension_not_supported_in_context`                    | Extension not allowed in this certificate/CSR context                                                                                                                      |
| `invalid_bmp_string`                                    | BMPString explicitText outside the X.680 BMPString repertoire                                                                                                              |
| `invalid_general_name_content`                          | x400Address or ediPartyName contents fail their schema or encoding                                                                                                         |
| `invalid_extension_criticality_override`                | Unknown, fixed or custom-only extension field, or a non-boolean flag                                                                                                       |
| `invalid_general_name_tag`                              | GeneralName tag outside the nine [RFC 5280 §4.2.1.6][rfc5280-section-4.2.1.6] alternatives                                                                                 |
| `invalid_ia5_string`                                    | Non-ASCII input for an IA5String value                                                                                                                                     |
| `invalid_idn`                                           | Domain name is not valid IDNA2008 ([RFC 5891 §4][rfc5891-section-4])                                                                                                       |
| `invalid_ip_name_constraint`                            | IP constraint bytes are not address+mask of one family                                                                                                                     |
| `invalid_krb5_principal_name`                           | KRB5PrincipalName realm holds NUL, a component is not KerberosString text, or nameType is not an Int32                                                                     |
| `invalid_other_name_value`                              | otherName value is not one DER element micro509 can validate                                                                                                               |
| `invalid_oid`                                           | String is not an OID within X.660 arc bounds                                                                                                                               |
| `invalid_smtp_utf8_mailbox`                             | SmtpUTF8Mailbox malformed or domain not A-labels ([RFC 9598 §3][rfc9598-section-3])                                                                                        |
| `invalid_srv_name`                                      | SRVName not \_Service.Name with [RFC 6335][rfc6335] service and LDH Name                                                                                                   |
| `invalid_srv_name_constraint`                           | SRVName constraint not \_Service.Name, \_Service or Name ([RFC 4985][rfc4985])                                                                                             |
| `invalid_uri_name_constraint`                           | URI constraint not an FQDN or a leading-period domain ([RFC 5280 §4.2.1.10][rfc5280-section-4.2.1.10])                                                                     |
| `invalid_visible_string`                                | VisibleString explicitText outside printable ASCII                                                                                                                         |
| `key_cert_sign_requires_ca`                             | Certificate key usage asserts `keyCertSign` without `cA: true`                                                                                                             |
| `key_usage_empty`                                       | keyUsage asserts no bits                                                                                                                                                   |
| `limit_exceeded`                                        | An OID arc encodes in more than 64 octets, or GeneralName contents nest deeper than 64 levels, a micro509 limit                                                            |
| `malformed_known_extension_value`                       | `customExtensions` payload with a known OID fails to decode as it                                                                                                          |
| `montgomery_key_usage_forbids_both_cipher_bits`         | X25519/X448 asserts both `encipherOnly` and `decipherOnly`                                                                                                                 |
| `montgomery_key_usage_forbids_signature_bit`            | X25519/X448 asserts a signature bit ([RFC 8410 §12][rfc8410-section-12])                                                                                                   |
| `montgomery_key_usage_requires_key_agreement`           | X25519/X448 keyUsage missing `keyAgreement` ([RFC 9295 §3][rfc9295-section-3])                                                                                             |
| `name_constraints_empty`                                | nameConstraints has neither permitted nor excluded subtrees                                                                                                                |
| `no_rev_avail_conflict`                                 | noRevAvail with cA or a revocation pointer ([RFC 9608 §3][rfc9608-section-3])                                                                                              |
| `other_name_type_id_has_variant`                        | otherName belongs to the `srv`, `smtpUtf8Mailbox`, `upn` or `krb5PrincipalName` variant                                                                                    |
| `path_length_requires_ca`                               | `pathLength` on a non-CA basicConstraints                                                                                                                                  |
| `path_length_requires_key_cert_sign`                    | `pathLength` requires keyUsage asserting `keyCertSign`                                                                                                                     |
| `policy_constraints_empty`                              | policyConstraints carries neither field                                                                                                                                    |
| `policy_mappings_any_policy`                            | anyPolicy may not appear in a policy mapping                                                                                                                               |
| `policy_mappings_empty`                                 | Mappings list is empty                                                                                                                                                     |
| `reserved_policy_qualifier_oid`                         | Custom qualifier uses a reserved qualifier OID                                                                                                                             |
| `smtp_utf8_mailbox_ascii_local_part`                    | ASCII Local-part must use rfc822Name ([RFC 9598 §3][rfc9598-section-3])                                                                                                    |
| `unknown_extended_key_usage`                            | Unknown extended key usage name. Pass custom purposes as explicit OIDs.                                                                                                    |

## micro509/experimental

### ExtractAlternateCertificatesErrorCode

| Code              | Meaning                                                                                           |
| ----------------- | ------------------------------------------------------------------------------------------------- |
| `invalid_options` | Invalid candidate limit, byte budget or issuer-extension OID list                                 |
| `limit_exceeded`  | A decoding limit or the shared extraction budget was exceeded. No partial results are returned.   |
| `malformed`       | The outer certificate or its embedded SCT list has invalid framing or encoding                    |
| `unsupported`     | The outer certificate or alternate contains an encoding micro509 cannot decode or validate as DER |

After outer parsing and eligibility checks, the extractor validates the entire
SCT list framing before processing candidates. Broken framing takes precedence
over candidate errors. The extractor skips individual malformed or policy-forbidden alternates.
A decoding limit or unsupported encoding aborts extraction even when processing
an alternate that the policy would exclude. No partial results are returned. See
[FOWL extraction](../guide/certificates.md#extract-fowl-alternate-certificates).

## micro509/verify

### VerifyErrorCode

The [verification guide](../guide/verification.md#error-codes) groups these
codes by the check that failed.

`authority_key_identifier_mismatch`, `ca_required`, `certificate_expired`,
`certificate_revoked`, `common_name_fallback_suppressed`,
`display_text_oversized`,
`ec_domain_parameters_missing`, `explicit_policy_required`,
`extended_key_usage_invalid`, `initial_policy_set_not_satisfied`,
`intermediate_eku_constraint`, `issuer_not_found`, `key_cert_sign_required`,
`malformed`, `name_constraints_violated`, `no_rev_avail_conflict`, `no_trusted_root`,
`public_key_distrusted`,
`path_length_exceeded`,
`path_building_limit_exceeded`,
`path_policy_rejected`,
`revocation_indeterminate`, `self_signed_leaf_not_allowed`, `signature_invalid`,
`subject_alt_name_mismatch`, `unrecognized_critical_extension`,
`unsupported_initial_name_constraints`, `unsupported_name_constraints`,
`unsupported_signature_algorithm_parameters`, `unsupported`, `limit_exceeded`

### MatchServiceIdentityErrorCode

| Code                                | Meaning                                                                                 |
| ----------------------------------- | --------------------------------------------------------------------------------------- |
| `common_name_fallback_suppressed`   | CN match suppressed by presented identifiers                                            |
| `limit_exceeded`                    | The certificate exceeds a micro509 decoding limit, see `ParseCertificateErrorCode`      |
| `malformed`                         | The certificate or the service identity input does not decode                           |
| `service_identity_mismatch`         | SRV-ID or URI-ID service part does not match                                            |
| `subject_alt_name_mismatch`         | No SAN matches the requested identity                                                   |
| `unsupported`                       | The certificate holds a value micro509 does not decode, see `ParseCertificateErrorCode` |
| `unsupported_service_identity_type` | Identity type has no matcher                                                            |

## micro509/revocation

### ParseCertificateRevocationListErrorCode

| Code             | Meaning                                                                                                                                                 |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `limit_exceeded` | A micro509 limit: an OBJECT IDENTIFIER sub-identifier encoded in more than 64 octets, a tag number of 2^53 or more, or DER nested deeper than 64 levels |
| `malformed`      | Input is not a valid DER or PEM CRL                                                                                                                     |
| `unsupported`    | A TeletexString name value holds an octet outside the X.690 §8.23.5.2 initial state, which micro509 does not decode                                     |

### ParseOcspRequestErrorCode

| Code             | Meaning                                                                                                                                                 |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `limit_exceeded` | A micro509 limit: an OBJECT IDENTIFIER sub-identifier encoded in more than 64 octets, a tag number of 2^53 or more, or DER nested deeper than 64 levels |
| `malformed`      | Input is not a valid DER or PEM OCSP request                                                                                                            |
| `unsupported`    | A TeletexString name value holds an octet outside the X.690 §8.23.5.2 initial state, which micro509 does not decode                                     |

### ParseOcspResponseErrorCode

| Code             | Meaning                                                                                                                                                 |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `limit_exceeded` | A micro509 limit: an OBJECT IDENTIFIER sub-identifier encoded in more than 64 octets, a tag number of 2^53 or more, or DER nested deeper than 64 levels |
| `malformed`      | Input is not a valid DER or PEM OCSP response                                                                                                           |
| `unsupported`    | A TeletexString name value holds an octet outside the X.690 §8.23.5.2 initial state, which micro509 does not decode                                     |

### CheckCertificateRevocationAgainstCrlErrorCode

| Code                       | Meaning                                                                                                      |
| -------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `crl_sign_not_permitted`   | CRL signer's keyUsage lacks `cRLSign`, or a v3 signer has no keyUsage                                        |
| `issuer_mismatch`          | CRL issuer does not match the certificate's issuer                                                           |
| `limit_exceeded`           | A CRL or certificate exceeds a micro509 decoding limit, see `ParseCertificateRevocationListErrorCode`        |
| `malformed`                | A CRL or certificate does not decode                                                                         |
| `non_applicable`           | No supplied CRL applies to the certificate ([RFC 5280 §6.3.3][rfc5280-section-6.3.3])                        |
| `reason_code_unrecognized` | The certificate's entry carries a CRLReason outside RFC 5280 §5.3.1 under `unrecognizedReasonCode: 'reject'` |
| `signature_invalid`        | CRL signature fails against the issuer key                                                                   |
| `stale_crl`                | CRL outside its `thisUpdate`/`nextUpdate` window or older than `maxAgeMs`                                    |
| `unsupported`              | A CRL or certificate holds a value micro509 does not decode, see `ParseCertificateRevocationListErrorCode`   |

A `non_applicable` failure carries a `reason`. `delta_crl_incompatible` covers a
delta CRL that does not pair with the complete CRL, including one whose
`thisUpdate` precedes the complete CRL's `thisUpdate`.

### ValidateOcspResponseErrorCode

| Code                           | Meaning                                                                                                     |
| ------------------------------ | ----------------------------------------------------------------------------------------------------------- |
| `issuer_mismatch`              | CertID does not hash to the supplied issuer                                                                 |
| `limit_exceeded`               | A response, request or certificate exceeds a micro509 decoding limit, see `ParseOcspResponseErrorCode`      |
| `malformed`                    | A response, request or certificate does not decode                                                          |
| `next_update_missing`          | A response omits `nextUpdate` under `profile: 'rfc9919'` ([RFC 9919 §5][rfc9919-section-5])                 |
| `nonce_mismatch`               | Response nonce differs from the request's                                                                   |
| `ocsp_signing_missing`         | Delegated responder lacks the `ocspSigning` EKU                                                             |
| `request_mismatch`             | Response does not answer every requested CertID                                                             |
| `responder_chain_invalid`      | Responder certificate path fails validation                                                                 |
| `responder_id_mismatch`        | ResponderID matches no candidate signer                                                                     |
| `responder_revocation_unknown` | Delegated responder revocation status undetermined                                                          |
| `responder_revoked`            | Delegated responder certificate is revoked                                                                  |
| `response_status_invalid`      | OCSPResponse status is not `successful`                                                                     |
| `signature_invalid`            | Response signature fails                                                                                    |
| `stale_response`               | Response outside its freshness window                                                                       |
| `unsupported`                  | A response, request or certificate holds a value micro509 does not decode, see `ParseOcspResponseErrorCode` |

### CheckCertificateRevocationErrorCode

| Code                              | Meaning                                                                                 |
| --------------------------------- | --------------------------------------------------------------------------------------- |
| `limit_exceeded`                  | The certificate exceeds a micro509 decoding limit, see `ParseCertificateErrorCode`      |
| `malformed`                       | The certificate does not decode                                                         |
| `revocation_evidence_missing`     | No CRL or OCSP evidence was supplied                                                    |
| `revocation_status_indeterminate` | Evidence yielded no verdict under the hard-fail policy                                  |
| `unsupported`                     | The certificate holds a value micro509 does not decode, see `ParseCertificateErrorCode` |

### RevocationIndeterminateReasonCode

| Code                             | Meaning                                                                                          |
| -------------------------------- | ------------------------------------------------------------------------------------------------ |
| `certificate_status_missing`     | Response carries no entry for the certificate                                                    |
| `certificate_status_unknown`     | Responder answered `unknown`                                                                     |
| `crl_sign_not_permitted`         | CRL signer's keyUsage lacks `cRLSign`, or a v3 signer has no keyUsage                            |
| `delta_crl_retry_limit_exceeded` | A delta CRL candidate remained unread after the attempt limit; other evidence cannot settle good |
| `delta_crl_unusable`             | An applicable delta CRL could not settle the status; other evidence cannot settle good           |
| `issuer_mismatch`                | Evidence issuer does not match the certificate's issuer                                          |
| `limit_exceeded`                 | Evidence or a certificate it names exceeds a micro509 decoding limit                             |
| `malformed`                      | Evidence or a certificate it names does not decode                                               |
| `next_update_missing`            | OCSP response omits `nextUpdate` under `ocspProfile: 'rfc9919'`                                  |
| `non_applicable`                 | No supplied CRL applies to the certificate                                                       |
| `nonce_mismatch`                 | Response nonce differs from the request's                                                        |
| `ocsp_signing_missing`           | Delegated responder lacks the `ocspSigning` EKU                                                  |
| `reason_code_unrecognized`       | Revoking evidence carries an unrecognized CRLReason under `unrecognizedReasonCode: 'reject'`     |
| `reason_coverage_incomplete`     | Applicable CRLs cover only some CRLReasons                                                       |
| `request_mismatch`               | Response does not answer the supplied request                                                    |
| `responder_chain_invalid`        | Responder certificate path fails validation                                                      |
| `responder_id_mismatch`          | ResponderID matches no candidate signer                                                          |
| `responder_revocation_unknown`   | Delegated responder revocation status undetermined                                               |
| `responder_revoked`              | Delegated responder certificate is revoked                                                       |
| `response_status_invalid`        | OCSPResponse status is not `successful`                                                          |
| `signature_invalid`              | Evidence signature fails                                                                         |
| `stale_crl`                      | CRL outside its `thisUpdate`/`nextUpdate` window or older than `crlMaxAgeMs`                     |
| `stale_response`                 | Response outside its freshness window                                                            |
| `unsupported`                    | Evidence or a certificate it names holds a value micro509 does not decode                        |

The chain-level `RevocationIndeterminateReason` from `checkChainRevocation` and
`verifyCertificateChain({ revocation })` uses its own names. A CRL that is
outside its window or older than `crlMaxAgeMs` is reported as `crl_expired`,
and an OCSP response without `nextUpdate` under `ocspProfile: 'rfc9919'` as
`ocsp_next_update_missing`. Evidence that revokes the certificate with an
unrecognized CRLReason under `unrecognizedReasonCode: 'reject'` is reported as
`reason_code_unrecognized`, and as `crl_reason_code_unrecognized` or
`ocsp_reason_code_unrecognized` at chain level. Either way, other evidence
cannot settle the status as `good`.

### CrlEncoderErrorCode

| Code                                 | Meaning                                                                                                                  |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------ |
| `crl_number_invalid`                 | `crlNumber` or `baseCrlNumber` is negative, not an integer, or over 20 octets ([RFC 5280 §5.2.3][rfc5280-section-5.2.3]) |
| `distribution_point_full_name_empty` | IDP `fullName` present but holds no GeneralName                                                                          |
| `issuer_certificate_invalid`         | `issuerCertificate` is not a PEM, DER or parsed certificate                                                              |
| `issuer_distinguished_name_empty`    | [RFC 5280 §5.1.2.3][rfc5280-section-5.1.2.3] requires a non-empty issuer DN                                              |
| `invalid_date`                       | A CRL or revoked-entry date is an invalid `Date`                                                                         |
| `next_update_not_after_this_update`  | `nextUpdate` does not encode a later second than `thisUpdate`                                                            |

### OcspEncoderErrorCode

| Code                              | Meaning                                                  |
| --------------------------------- | -------------------------------------------------------- |
| `invalid_date`                    | A response date is an invalid `Date`                     |
| `invalid_revocation_reason_code`  | `revocationReasonCode` is negative or not an integer     |
| `signer_certificate_key_mismatch` | Signer certificate's SPKI does not match the signing key |

## micro509/keys

### KeyOperationErrorCode

Shared by the key APIs. Each operation exposes the applicable subset.

| Code                  | Meaning                                                                  |
| --------------------- | ------------------------------------------------------------------------ |
| `key_mismatch`        | The comparison or challenge established a mismatch                       |
| `key_type_mismatch`   | The algorithms or parameters differ                                      |
| `key_unsuitable`      | The handle has the wrong role, lacks a usage or cannot fit the operation |
| `key_not_extractable` | The operation needs export permission                                    |
| `provider_failure`    | WebCrypto could not complete the operation                               |

### ImportKeyErrorCode

| Code               | Meaning                                                                                  |
| ------------------ | ---------------------------------------------------------------------------------------- |
| `limit_exceeded`   | The input exceeds `maxInputChars` or a DER decoding limit (OID arc, tag number or depth) |
| `malformed`        | Invalid `maxInputChars`, or key material fails to parse or match the request             |
| `backend_rejected` | The provider declined the key import without a clear cause                               |
| `provider_failure` | WebCrypto could not complete an operation during import                                  |

### ImportEncryptedKeyErrorCode

| Code                      | Meaning                                                                                                                                                 |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `invalid_password`        | Decryption failed, or plaintext is not a private key                                                                                                    |
| `kdf_iterations_exceeded` | PBKDF2 iteration count exceeds `maxKdfIterations` (2,000,000 default)                                                                                   |
| `limit_exceeded`          | A micro509 limit: an OBJECT IDENTIFIER sub-identifier encoded in more than 64 octets, a tag number of 2^53 or more, or DER nested deeper than 64 levels |
| `malformed`               | Envelope fails to parse before any decryption, including a PBKDF2 `iterationCount` outside 1 to 4294967295 whatever `maxKdfIterations` allows           |
| `backend_rejected`        | The provider declined the key import without a clear cause                                                                                              |
| `provider_failure`        | WebCrypto could not complete an operation during import                                                                                                 |

### VerifyKeyPairErrorCode

| Code                | Meaning                                                                                                   |
| ------------------- | --------------------------------------------------------------------------------------------------------- |
| `decryption_failed` | OAEP rejected the ciphertext with `OperationError`. A wrong key and a provider failure can look identical |
| `key_mismatch`      | Verification returned false or the recovered plaintext differed                                           |
| `key_type_mismatch` | The algorithms, curves or bound digests differ                                                            |
| `key_unsuitable`    | Wrong role, missing usage, unsupported operation or insufficient RSA capacity                             |
| `provider_failure`  | WebCrypto could not perform the check                                                                     |

### RebindRsaHashErrorCode

| Code                  | Meaning                                                       |
| --------------------- | ------------------------------------------------------------- |
| `key_not_extractable` | The requested change requires exporting a non-extractable key |
| `key_unsuitable`      | Expected RSA-PSS, RSASSA-PKCS1-v1_5 or RSA-OAEP               |
| `provider_failure`    | WebCrypto could not export or reimport the key                |
| `unsupported_hash`    | The requested digest is outside SHA-256, SHA-384 and SHA-512  |

### EncryptRsaOaepErrorCode

| Code               | Meaning                                                |
| ------------------ | ------------------------------------------------------ |
| `invalid_key`      | Key is not an RSA-OAEP public key with `encrypt` usage |
| `message_too_long` | Plaintext exceeds the OAEP capacity of the key         |
| `provider_failure` | WebCrypto failed after key and message length checks   |

### DecryptRsaOaepErrorCode

| Code                | Meaning                                                        |
| ------------------- | -------------------------------------------------------------- |
| `decryption_failed` | WebCrypto reported an opaque OAEP rejection (`OperationError`) |
| `invalid_key`       | Key is not an RSA-OAEP private key with `decrypt` usage        |
| `provider_failure`  | WebCrypto reported a distinct operational failure              |

## micro509/ssh

### SshErrorCode

| Code                | Meaning                                                                                                                                         |
| ------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `invalid_options`   | An import policy option has an invalid type or value                                                                                            |
| `key_mismatch`      | Key types disagree, or the private key does not match the embedded public key                                                                   |
| `limit_exceeded`    | A micro509 limit: input above 16 KiB (public line) or 32 KiB (private file), a field above its length bound, or an RSA modulus above 16384 bits |
| `malformed`         | Structurally invalid line, file, `mpint`, padding, check integers or trailing data                                                              |
| `unsupported`       | Encrypted file, several keys, other key type or curve, RSA below `minRsaModulusBits`, compressed point without `acceptCompressedEcPoints`       |
| `backend_rejected`  | The provider declined the key import without a clear cause                                                                                      |
| `provider_failure`  | WebCrypto could not complete an operation during import                                                                                         |
| `key_type_mismatch` | The imported handles have incompatible algorithms or parameters                                                                                 |
| `key_unsuitable`    | The imported key cannot perform the challenge                                                                                                   |

### SshExportErrorCode

| Code                    | Meaning                                                                                |
| ----------------------- | -------------------------------------------------------------------------------------- |
| `invalid_comment`       | Comment exceeds 8192 UTF-8 bytes, contains CR, LF or NUL, or has an unpaired surrogate |
| `invalid_key`           | Key has the wrong type for the operation                                               |
| `not_extractable`       | Key is not extractable                                                                 |
| `unsupported_algorithm` | Key is not RSA, ECDSA P-256/384/521 or Ed25519                                         |
| `provider_failure`      | WebCrypto failed during key export, fingerprinting or random number generation         |

## micro509/pem

### PemErrorCode

| Code        | Meaning                                                          |
| ----------- | ---------------------------------------------------------------- |
| `malformed` | Encapsulation or base64 violates [RFC 7468][rfc7468] strict mode |

## micro509/der

### DecodeDerErrorCode

| Code             | Meaning                                                                                                                                                 |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `limit_exceeded` | A micro509 limit: an OBJECT IDENTIFIER sub-identifier encoded in more than 64 octets, a tag number of 2^53 or more, or DER nested deeper than 64 levels |
| `malformed`      | Bytes are not the expected DER structure                                                                                                                |
| `unsupported`    | A TeletexString holds an octet outside the X.690 §8.23.5.2 initial state, which micro509 does not decode                                                |

## micro509/pkcs

### ParsePfxErrorCode

| Code                        | Meaning                                                                                                                                                                                                           |
| --------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `invalid_password`          | MAC or decryption rejects the supplied password                                                                                                                                                                   |
| `kdf_iterations_exceeded`   | The PBES2 bags' combined PBKDF2 iteration counts exceed `maxKdfIterations` (2,000,000 default), or the MAC's count exceeds its own `maxKdfIterations` (100,000 default for the PKCS#12 KDF, 2,000,000 for PBMAC1) |
| `limit_exceeded`            | A micro509 limit: an OBJECT IDENTIFIER sub-identifier encoded in more than 64 octets, a tag number of 2^53 or more, or DER or BER nested deeper than 64 levels                                                    |
| `malformed`                 | PFX structure fails to parse, including a PBKDF2 `iterationCount` outside 1 to 4294967295 in a PBES2 bag or a PBMAC1 MAC                                                                                          |
| `password_not_bmp_string`   | The [RFC 7292][rfc7292] MAC password (`macPassword`, or `password` as fallback) contains a UTF-16 surrogate, U+FFFE or U+FFFF                                                                                     |
| `password_not_utf8`         | The PBMAC1 password contains an unpaired UTF-16 surrogate                                                                                                                                                         |
| `password_required`         | Encrypted content present but no password given                                                                                                                                                                   |
| `unsupported`               | A certBag certificate's TeletexString name value holds an octet outside the X.690 §8.23.5.2 initial state, which micro509 does not decode                                                                         |
| `unsupported_mac_algorithm` | The MAC is neither the SHA-256 [RFC 7292][rfc7292] MAC nor a supported PBMAC1 variant                                                                                                                             |
| `weak_mac_key_length`       | PBMAC1 PBKDF2 `keyLength` is below 20 octets                                                                                                                                                                      |
| `provider_failure`          | WebCrypto failed during PBES2 key derivation or decryption                                                                                                                                                        |

### CreatePfxErrorCode

| Code                  | Meaning                             |
| --------------------- | ----------------------------------- |
| `invalid_certificate` | A certificate source fails to parse |

### PfxEncoderErrorCode

`createPfx` throws this as a `ResultError`.

| Code                    | Meaning                                                                                             |
| ----------------------- | --------------------------------------------------------------------------------------------------- |
| `invalid_friendly_name` | A bag `friendlyName` is not a BMPString of 1 to 255 characters ([RFC 2985 §5.5.1][rfc2985-page-17]) |

### CreatePkcs12MacDataErrorCode

`createPkcs12MacData`, and `createPfx` through its `mac` option, throw these as a
`ResultError`.

| Code                      | Meaning                                                                                                               |
| ------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `invalid_iterations`      | `iterations` is not a positive safe integer ([RFC 7292][rfc7292] MAC) or not an integer from 1 to 4294967295 (PBMAC1) |
| `password_not_bmp_string` | [RFC 7292][rfc7292] MAC password contains a UTF-16 surrogate, U+FFFE or U+FFFF                                        |
| `password_not_utf8`       | PBMAC1 password contains an unpaired UTF-16 surrogate                                                                 |

### ParsePkcs12MacDataErrorCode

| Code                        | Meaning                                                                                                                                                                                                                           |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `kdf_iterations_exceeded`   | With a password, the iteration count exceeds `maxKdfIterations` (100,000 default for the PKCS#12 KDF, 2,000,000 for PBMAC1), or an [RFC 7292][rfc7292] MAC count exceeds `Number.MAX_SAFE_INTEGER`                                |
| `limit_exceeded`            | A micro509 limit: an OBJECT IDENTIFIER sub-identifier encoded in more than 64 octets, a tag number of 2^53 or more, or DER nested deeper than 64 levels                                                                           |
| `malformed`                 | MacData structure fails to parse, an iteration count is below 1, a PBMAC1 count exceeds 4294967295 whatever `maxKdfIterations` allows, or, without a password, an [RFC 7292][rfc7292] MAC count exceeds `Number.MAX_SAFE_INTEGER` |
| `password_not_bmp_string`   | [RFC 7292][rfc7292] MAC password contains a UTF-16 surrogate, U+FFFE or U+FFFF                                                                                                                                                    |
| `password_not_utf8`         | PBMAC1 password contains an unpaired UTF-16 surrogate                                                                                                                                                                             |
| `unsupported_mac_algorithm` | The MAC is neither the SHA-256 [RFC 7292][rfc7292] MAC nor a supported PBMAC1 variant                                                                                                                                             |
| `weak_mac_key_length`       | PBMAC1 PBKDF2 `keyLength` is below 20 octets                                                                                                                                                                                      |

Without a password no key is derived. `maxKdfIterations` is not applied, and
`verification` is `'unchecked'` for any [RFC 7292][rfc7292] MAC count from 1 to
`Number.MAX_SAFE_INTEGER` and any PBMAC1 count from 1 to 4294967295.

### ParsePkcs7ErrorCode

| Code              | Meaning                                                                                                                                                 |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `limit_exceeded`  | A micro509 limit: an OBJECT IDENTIFIER sub-identifier encoded in more than 64 octets, a tag number of 2^53 or more, or DER nested deeper than 64 levels |
| `malformed`       | ContentInfo or SignedData fails to parse                                                                                                                |
| `not_signed_data` | ContentInfo carries a content type other than data                                                                                                      |
| `unsupported`     | A signer issuer TeletexString value holds an octet outside the X.690 §8.23.5.2 initial state, which micro509 does not decode                            |

### CreatePkcs7CertBagErrorCode

| Code                  | Meaning                                                                               |
| --------------------- | ------------------------------------------------------------------------------------- |
| `invalid_certificate` | A certificate source fails to parse                                                   |
| `limit_exceeded`      | A certificate exceeds a micro509 decoding limit, see `ParseCertificateErrorCode`      |
| `unsupported`         | A certificate holds a value micro509 does not decode, see `ParseCertificateErrorCode` |

### CreatePkcs7SignedDataErrorCode

| Code                              | Meaning                                                                                                    |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `invalid_certificate`             | An `additionalCertificates` entry fails to parse                                                           |
| `invalid_signer_certificate`      | A signer's certificate source fails to parse                                                               |
| `limit_exceeded`                  | A signer or additional certificate exceeds a micro509 decoding limit, see `ParseCertificateErrorCode`      |
| `no_signers`                      | `signers` is empty                                                                                         |
| `signer_certificate_key_mismatch` | Signer certificate's SPKI does not match the signing key                                                   |
| `unsupported_signer_key`          | Signing key algorithm has no CMS digest mapping                                                            |
| `unsupported`                     | A signer or additional certificate holds a value micro509 does not decode, see `ParseCertificateErrorCode` |

### VerifyPkcs7SignedDataErrorCode

| Code                          | Meaning                                                                   |
| ----------------------------- | ------------------------------------------------------------------------- |
| `invalid_options`             | The signed-attribute policy or expected content-type OID is invalid       |
| `content_type_mismatch`       | The encapsulated content type differs from application policy             |
| `signed_attributes_required`  | A signer lacks required signed attributes                                 |
| `signed_attributes_forbidden` | A signer has attributes but application policy requires bare signatures   |
| `detached_content_required`   | SignedData has no `eContent` and no `content` option supplied             |
| `limit_exceeded`              | A micro509 limit while parsing, see `ParsePkcs7ErrorCode`                 |
| `malformed`                   | Structure, attributes, or algorithms fail to process                      |
| `message_digest_mismatch`     | Content digest differs from the `messageDigest` attribute                 |
| `no_signers`                  | `signerInfos` is empty                                                    |
| `not_signed_data`             | ContentInfo carries a content type other than SignedData                  |
| `signature_invalid`           | A signer's signature does not verify                                      |
| `signer_not_found`            | No embedded certificate matches a SignerInfo                              |
| `unsupported`                 | A signer issuer value micro509 does not decode, see `ParsePkcs7ErrorCode` |

## micro509/jose

### JwsParseErrorCode

A compact serialization is refused before any signature is checked.

| Code                            | Meaning                                                                                    |
| ------------------------------- | ------------------------------------------------------------------------------------------ |
| `duplicate_member`              | A JSON object repeats a member name                                                        |
| `invalid_encoding`              | A segment is not canonical unpadded base64url                                              |
| `invalid_header`                | The header is not a JSON object with a string `alg`, or a header member has the wrong type |
| `invalid_json`                  | A segment is not valid JSON                                                                |
| `invalid_payload`               | The payload is not a JSON object                                                           |
| `invalid_utf8`                  | A segment is not valid UTF-8                                                               |
| `limit_exceeded`                | A configured size, depth or node bound was exceeded                                        |
| `malformed_token`               | The token is not three dot-separated segments                                              |
| `token_too_large`               | The token exceeds `maxTokenLength`                                                         |
| `unsupported_critical_header`   | The header lists `crit` extensions                                                         |
| `unsupported_nested_jwt`        | The `cty` is `JWT`                                                                         |
| `unsupported_unencoded_payload` | The header requests an unencoded payload (`b64: false`)                                    |

### KeyResolutionErrorCode

A signing key cannot be resolved for a token. For ML-DSA, check
[runtime support and the Workers compatibility flag](./runtimes.md#ml-dsa-in-jose).
A provider can support signature verification while lacking AKP key import.

| Code                    | Meaning                                                                            |
| ----------------------- | ---------------------------------------------------------------------------------- |
| `aborted`               | The caller cancelled key resolution                                                |
| `ambiguous_key`         | More than one key matches the token                                                |
| `jwks_malformed`        | The JWK Set is not a valid document, or its response or key count exceeds a limit  |
| `jwks_unavailable`      | The JWK Set endpoint could not be read, or is in cooldown                          |
| `key_not_found`         | No key in the set matches the token `kid`                                          |
| `key_resolution_failed` | Key resolution failed, including an operational failure importing the selected JWK |
| `key_unsuitable`        | The matching key cannot verify the algorithm                                       |
| `unsupported_algorithm` | A WebCrypto operation is unavailable or the resolver rejects the algorithm         |

### JwsPolicyErrorCode

A well-formed token is refused by the verification policy or its signature.

| Code                     | Meaning                                                                |
| ------------------------ | ---------------------------------------------------------------------- |
| `algorithm_not_allowed`  | The token `alg` is not in the caller's algorithm list                  |
| `invalid_options`        | The verification options are unusable, such as an empty algorithm list |
| `invalid_signature`      | The signature is invalid or has the wrong length for the key           |
| `token_type_mismatch`    | The token `typ` does not satisfy the token type policy                 |
| `header_policy_rejected` | A required or forbidden protected member violates the caller’s policy  |
| `unsigned_token`         | The token `alg` is `none`                                              |

### JwtClaimsErrorCode

A signature-verified token fails the claims policy.

| Code                | Meaning                                                            |
| ------------------- | ------------------------------------------------------------------ |
| `audience_mismatch` | No `aud` value is among the accepted audiences, or `aud` is absent |
| `expired`           | The clock is at or after `exp`, less the clock tolerance           |
| `invalid_claim`     | A registered claim has the wrong type, such as a string `exp`      |
| `issued_in_future`  | `iat` is after the clock and `futureIssuedAt` is `reject`          |
| `issuer_mismatch`   | `iss` is not among the accepted issuers, or is absent              |
| `subject_mismatch`  | `sub` is absent or does not match the caller’s accepted values     |
| `invalid_lifetime`  | `exp` is not after `iat` under the caller’s lifetime policy        |
| `missing_claim`     | A required claim is absent                                         |
| `not_yet_valid`     | The clock is before `nbf`, less the clock tolerance                |
| `token_too_old`     | The age since `iat` exceeds `maxAgeSeconds`                        |

### JwtIssuerErrorCode

A verifier from `createJwtIssuerVerifier` returns the same failures as
`verifyJwt` plus `unknown_issuer` when the token has no configured issuer.
That failure occurs before key resolution.

`aborted`, `algorithm_not_allowed`, `ambiguous_key`,
`audience_mismatch`, `duplicate_member`, `expired`,
`header_policy_rejected`, `invalid_claim`, `invalid_encoding`,
`invalid_header`, `invalid_json`, `invalid_lifetime`,
`invalid_options`, `invalid_payload`, `invalid_signature`,
`invalid_utf8`, `issued_in_future`, `issuer_mismatch`,
`jwks_malformed`, `jwks_unavailable`, `key_not_found`,
`key_resolution_failed`, `key_unsuitable`, `limit_exceeded`,
`malformed_token`, `missing_claim`, `not_yet_valid`,
`subject_mismatch`, `token_too_large`, `token_too_old`,
`token_type_mismatch`, `unknown_issuer`, `unsigned_token`,
`unsupported_algorithm`, `unsupported_critical_header`, `unsupported_nested_jwt`,
`unsupported_unencoded_payload`

### VerifyJwsErrorCode

Failure codes of `verifyCompactJws`: `JwsParseErrorCode`, `KeyResolutionErrorCode` and `JwsPolicyErrorCode`.

| Code                            | Meaning                                                                                    |
| ------------------------------- | ------------------------------------------------------------------------------------------ |
| `aborted`                       | The caller cancelled key resolution                                                        |
| `algorithm_not_allowed`         | The token `alg` is not in the caller's algorithm list                                      |
| `ambiguous_key`                 | More than one key matches the token                                                        |
| `duplicate_member`              | A JSON object repeats a member name                                                        |
| `invalid_encoding`              | A segment is not canonical unpadded base64url                                              |
| `invalid_header`                | The header is not a JSON object with a string `alg`, or a header member has the wrong type |
| `invalid_json`                  | A segment is not valid JSON                                                                |
| `invalid_options`               | The verification options are unusable, such as an empty algorithm list                     |
| `invalid_payload`               | The payload is not a JSON object                                                           |
| `invalid_signature`             | The signature is invalid or has the wrong length for the key                               |
| `invalid_utf8`                  | A segment is not valid UTF-8                                                               |
| `jwks_malformed`                | The JWK Set is not a valid document, or its response or key count exceeds a limit          |
| `jwks_unavailable`              | The JWK Set endpoint could not be read, or is in cooldown                                  |
| `key_not_found`                 | No key in the set matches the token `kid`                                                  |
| `key_resolution_failed`         | Key resolution failed, including an operational failure importing the selected JWK         |
| `key_unsuitable`                | The matching key cannot verify the algorithm                                               |
| `unsupported_algorithm`         | A WebCrypto operation is unavailable or the resolver rejects the algorithm                 |
| `limit_exceeded`                | A configured size, depth or node bound was exceeded                                        |
| `malformed_token`               | The token is not three dot-separated segments                                              |
| `token_too_large`               | The token exceeds `maxTokenLength`                                                         |
| `token_type_mismatch`           | The token `typ` does not satisfy the token type policy                                     |
| `header_policy_rejected`        | A required or forbidden protected member violates the caller’s policy                      |
| `unsigned_token`                | The token `alg` is `none`                                                                  |
| `unsupported_critical_header`   | The header lists `crit` extensions                                                         |
| `unsupported_nested_jwt`        | The `cty` is `JWT`                                                                         |
| `unsupported_unencoded_payload` | The header requests an unencoded payload (`b64: false`)                                    |

### VerifyJwtErrorCode

Failure codes of `verifyJwt`: `VerifyJwsErrorCode` and `JwtClaimsErrorCode`.

| Code                            | Meaning                                                                                    |
| ------------------------------- | ------------------------------------------------------------------------------------------ |
| `aborted`                       | The caller cancelled key resolution                                                        |
| `algorithm_not_allowed`         | The token `alg` is not in the caller's algorithm list                                      |
| `ambiguous_key`                 | More than one key matches the token                                                        |
| `audience_mismatch`             | No `aud` value is among the accepted audiences, or `aud` is absent                         |
| `duplicate_member`              | A JSON object repeats a member name                                                        |
| `expired`                       | The clock is at or after `exp`, less the clock tolerance                                   |
| `invalid_claim`                 | A registered claim has the wrong type, such as a string `exp`                              |
| `invalid_encoding`              | A segment is not canonical unpadded base64url                                              |
| `invalid_header`                | The header is not a JSON object with a string `alg`, or a header member has the wrong type |
| `invalid_json`                  | A segment is not valid JSON                                                                |
| `invalid_options`               | The verification options are unusable, such as an empty algorithm list                     |
| `invalid_payload`               | The payload is not a JSON object                                                           |
| `invalid_signature`             | The signature is invalid or has the wrong length for the key                               |
| `invalid_utf8`                  | A segment is not valid UTF-8                                                               |
| `issued_in_future`              | `iat` is after the clock and `futureIssuedAt` is `reject`                                  |
| `issuer_mismatch`               | `iss` is not among the accepted issuers, or is absent                                      |
| `subject_mismatch`              | `sub` is absent or does not match the caller’s accepted values                             |
| `invalid_lifetime`              | `exp` is not after `iat` under the caller’s lifetime policy                                |
| `jwks_malformed`                | The JWK Set is not a valid document, or its response or key count exceeds a limit          |
| `jwks_unavailable`              | The JWK Set endpoint could not be read, or is in cooldown                                  |
| `key_not_found`                 | No key in the set matches the token `kid`                                                  |
| `key_resolution_failed`         | Key resolution failed, including an operational failure importing the selected JWK         |
| `key_unsuitable`                | The matching key cannot verify the algorithm                                               |
| `unsupported_algorithm`         | A WebCrypto operation is unavailable or the resolver rejects the algorithm                 |
| `limit_exceeded`                | A configured size, depth or node bound was exceeded                                        |
| `malformed_token`               | The token is not three dot-separated segments                                              |
| `missing_claim`                 | A required claim is absent                                                                 |
| `not_yet_valid`                 | The clock is before `nbf`, less the clock tolerance                                        |
| `token_too_large`               | The token exceeds `maxTokenLength`                                                         |
| `token_too_old`                 | The age since `iat` exceeds `maxAgeSeconds`                                                |
| `token_type_mismatch`           | The token `typ` does not satisfy the token type policy                                     |
| `header_policy_rejected`        | A required or forbidden protected member violates the caller’s policy                      |
| `unsigned_token`                | The token `alg` is `none`                                                                  |
| `unsupported_critical_header`   | The header lists `crit` extensions                                                         |
| `unsupported_nested_jwt`        | The `cty` is `JWT`                                                                         |
| `unsupported_unencoded_payload` | The header requests an unencoded payload (`b64: false`)                                    |

### JweErrorCode

Compact JWE failures; no native backend details, plaintext or encrypted key is exposed.

| Code                          | Meaning                                                                   |
| ----------------------------- | ------------------------------------------------------------------------- |
| `invalid_options`             | invalid options.                                                          |
| `token_too_large`             | token too large.                                                          |
| `malformed_token`             | malformed token.                                                          |
| `invalid_encoding`            | invalid encoding.                                                         |
| `invalid_utf8`                | invalid utf8.                                                             |
| `invalid_json`                | invalid json.                                                             |
| `duplicate_member`            | duplicate member.                                                         |
| `limit_exceeded`              | limit exceeded.                                                           |
| `invalid_header`              | invalid header.                                                           |
| `algorithm_not_allowed`       | algorithm not allowed.                                                    |
| `encryption_not_allowed`      | The JWE content-encryption algorithm is outside the caller policy..       |
| `key_unsuitable`              | key unsuitable.                                                           |
| `unsupported_critical_header` | unsupported critical header.                                              |
| `unsupported_compression`     | The JWE header requests compression..                                     |
| `encryption_failed`           | The platform encryption operation failed..                                |
| `decryption_failed`           | RSA unwrap, CEK or GCM authentication failure; deliberately one refusal.. |

### JoseErrorCode

Every JOSE failure code, including `unknown_issuer` from a routed verifier.

| Code                            | Meaning                                                                                    |
| ------------------------------- | ------------------------------------------------------------------------------------------ |
| `aborted`                       | The caller cancelled key resolution                                                        |
| `algorithm_not_allowed`         | The token `alg` is not in the caller's algorithm list                                      |
| `ambiguous_key`                 | More than one key matches the token                                                        |
| `audience_mismatch`             | No `aud` value is among the accepted audiences, or `aud` is absent                         |
| `duplicate_member`              | A JSON object repeats a member name                                                        |
| `expired`                       | The clock is at or after `exp`, less the clock tolerance                                   |
| `invalid_claim`                 | A registered claim has the wrong type, such as a string `exp`                              |
| `invalid_encoding`              | A segment is not canonical unpadded base64url                                              |
| `invalid_header`                | The header is not a JSON object with a string `alg`, or a header member has the wrong type |
| `invalid_json`                  | A segment is not valid JSON                                                                |
| `invalid_options`               | The verification options are unusable, such as an empty algorithm list                     |
| `invalid_payload`               | The payload is not a JSON object                                                           |
| `invalid_signature`             | The signature is invalid or has the wrong length for the key                               |
| `invalid_utf8`                  | A segment is not valid UTF-8                                                               |
| `issued_in_future`              | `iat` is after the clock and `futureIssuedAt` is `reject`                                  |
| `issuer_mismatch`               | `iss` is not among the accepted issuers, or is absent                                      |
| `subject_mismatch`              | `sub` is absent or does not match the caller’s accepted values                             |
| `invalid_lifetime`              | `exp` is not after `iat` under the caller’s lifetime policy                                |
| `jwks_malformed`                | The JWK Set is not a valid document, or its response or key count exceeds a limit          |
| `jwks_unavailable`              | The JWK Set endpoint could not be read, or is in cooldown                                  |
| `key_not_found`                 | No key in the set matches the token `kid`                                                  |
| `key_resolution_failed`         | Key resolution failed, including an operational failure importing the selected JWK         |
| `key_unsuitable`                | The matching key cannot verify the algorithm                                               |
| `unsupported_algorithm`         | A WebCrypto operation is unavailable or the resolver rejects the algorithm                 |
| `limit_exceeded`                | A configured size, depth or node bound was exceeded                                        |
| `malformed_token`               | The token is not three dot-separated segments                                              |
| `missing_claim`                 | A required claim is absent                                                                 |
| `not_yet_valid`                 | The clock is before `nbf`, less the clock tolerance                                        |
| `token_too_large`               | The token exceeds `maxTokenLength`                                                         |
| `token_too_old`                 | The age since `iat` exceeds `maxAgeSeconds`                                                |
| `token_type_mismatch`           | The token `typ` does not satisfy the token type policy                                     |
| `header_policy_rejected`        | A required or forbidden protected member violates the caller’s policy                      |
| `unknown_issuer`                | No configured policy matches the routed JWT issuer                                         |
| `unsigned_token`                | The token `alg` is `none`                                                                  |
| `unsupported_critical_header`   | The header lists `crit` extensions                                                         |
| `unsupported_nested_jwt`        | The `cty` is `JWT`                                                                         |
| `unsupported_unencoded_payload` | The header requests an unencoded payload (`b64: false`)                                    |
| `decryption_failed`             | RSA unwrap, CEK or GCM authentication failure; deliberately one refusal.                   |
| `encryption_failed`             | The platform encryption operation failed.                                                  |
| `encryption_not_allowed`        | The JWE content-encryption algorithm is outside the caller policy.                         |
| `unsupported_compression`       | The JWE header requests compression.                                                       |

### ParseJwksErrorCode

Failure codes of `parseJwks`.

| Code              | Meaning                                                                           |
| ----------------- | --------------------------------------------------------------------------------- |
| `jwks_malformed`  | The JWK Set is not a valid document, or its response or key count exceeds a limit |
| `invalid_options` | A limit is not a positive safe integer within its ceiling                         |
| `limit_exceeded`  | A configured size, depth or node bound was exceeded                               |

### SignJoseErrorCode

Thrown by `signCompactJws` and `signJwt` as a `ResultError`.

| Code                    | Meaning                                                                                    |
| ----------------------- | ------------------------------------------------------------------------------------------ |
| `incompatible_key`      | The private key or its usage is incompatible with the selected algorithm                   |
| `invalid_claims`        | The claims are not JSON-serializable                                                       |
| `invalid_header`        | The header is not a JSON object with a string `alg`, or a header member has the wrong type |
| `signing_failed`        | WebCrypto failed to produce an ML-DSA signature                                            |
| `unsupported_algorithm` | The library or runtime does not support the signing algorithm                              |

### RemoteJwksConfigErrorCode

Thrown by `createRemoteJwksKeyResolver` as a `ResultError`.

| Code                         | Meaning                                             |
| ---------------------------- | --------------------------------------------------- |
| `invalid_remote_jwks_config` | The URL, a limit or the redirect policy is unusable |

[rfc1034-section-3.5]: https://www.rfc-editor.org/rfc/rfc1034.html#section-3.5
[rfc2985-page-17]: https://www.rfc-editor.org/rfc/rfc2985.html#page-17
[rfc4985]: https://www.rfc-editor.org/rfc/rfc4985.html
[rfc5280]: https://www.rfc-editor.org/rfc/rfc5280.html
[rfc5280-appendix-A.1]: https://www.rfc-editor.org/rfc/rfc5280.html#appendix-A.1
[rfc5280-section-4.1.2.2]: https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.2
[rfc5280-section-4.1.2.4]: https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.4
[rfc5280-section-4.2.1.6]: https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.6
[rfc5280-section-4.2.1.10]: https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.10
[rfc5280-section-4.2.1.13]: https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.13
[rfc5280-section-5.1.2.3]: https://www.rfc-editor.org/rfc/rfc5280.html#section-5.1.2.3
[rfc5280-section-5.2.3]: https://www.rfc-editor.org/rfc/rfc5280.html#section-5.2.3
[rfc5280-section-6.3.3]: https://www.rfc-editor.org/rfc/rfc5280.html#section-6.3.3
[rfc5891-section-4]: https://www.rfc-editor.org/rfc/rfc5891.html#section-4
[rfc6335]: https://www.rfc-editor.org/rfc/rfc6335.html
[rfc6818-section-3]: https://www.rfc-editor.org/rfc/rfc6818.html#section-3
[rfc7292]: https://www.rfc-editor.org/rfc/rfc7292.html
[rfc7468]: https://www.rfc-editor.org/rfc/rfc7468.html
[rfc8410-section-12]: https://www.rfc-editor.org/rfc/rfc8410.html#section-12
[rfc9295-section-3]: https://www.rfc-editor.org/rfc/rfc9295.html#section-3
[rfc9549-section-2.2]: https://www.rfc-editor.org/rfc/rfc9549.html#section-2.2
[rfc9598-section-3]: https://www.rfc-editor.org/rfc/rfc9598.html#section-3
[rfc9608-section-3]: https://www.rfc-editor.org/rfc/rfc9608.html#section-3
[rfc9919-section-5]: https://www.rfc-editor.org/rfc/rfc9919.html#section-5
