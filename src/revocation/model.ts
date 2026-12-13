/**
 * Inputs, policy, status and diagnostics for the two revocation workflows.
 *
 * @module
 */

import type { SignatureVerifiers } from '#micro509/internal/crypto/sig-verify';
import type { DecodeFailureCode, Result } from '#micro509/result/result';
import type {
	CrlApplicabilityFailureReason,
	CrlSource,
	ParsedRevocationReason,
	SupersededDeltaCrlPolicy,
	UnrecognizedReasonCodePolicy,
} from '#micro509/revocation/crl/model';
import type {
	OcspCertificateSource,
	OcspRequestSource,
	OcspResponderRevocationPolicy,
	ParsedOcspResponse,
	ValidateOcspResponseInput,
} from '#micro509/revocation/ocsp/model';
import type { TrustAnchor } from '#micro509/verify/anchors';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';

/**
 * The extension that exempts a certificate from revocation checking (RFC 9608
 * §4): `'no_rev_avail'` for noRevAvail (RFC 9608 §2) or `'ocsp_nocheck'` for
 * id-pkix-ocsp-nocheck.
 */
export type RevocationSkipReason = 'no_rev_avail' | 'ocsp_nocheck';

/**
 * OCSP response in any supported format.
 *
 * Accepts PEM string or DER bytes. Used for
 * {@linkcode CheckChainRevocationInput.ocspResponses}.
 */
export type OcspResponseSource = string | Uint8Array;

/** A locally trusted OCSP responder bound to the CA scope it may serve. */
export interface TrustedOcspResponder {
	/** Certificate of the CA for whose certificates the responder is trusted. */
	readonly issuerCertificate: RevocationCertificateSource;
	/** Responder certificate trusted within that issuer's scope. */
	readonly responderCertificate: RevocationCertificateSource;
}

/**
 * Revocation checking policy for {@linkcode checkChainRevocation}.
 *
 * Controls how indeterminate results (missing evidence, expired CRLs) affect
 * the final {@linkcode CheckChainRevocationValue.decision | decision}.
 */
export interface RevocationPolicy {
	/**
	 * How to handle indeterminate status.
	 *
	 * - `'hard-fail'`: indeterminate certificates cause denial (default)
	 * - `'soft-fail'`: indeterminate certificates are allowed — an explicit
	 *   availability/compatibility choice
	 *
	 * Revocation checking itself is opt-in: no check runs unless evidence is
	 * supplied. Once it is, indeterminate status denies by default.
	 */
	readonly mode?: 'soft-fail' | 'hard-fail';
	/**
	 * Evidence preference when multiple sources are available.
	 *
	 * Both evidence kinds are always evaluated, and a validated `revoked`
	 * verdict from either source wins regardless of preference (fail-closed).
	 * Preference only decides which source's `good` verdict is reported when
	 * both yield one.
	 *
	 * - `'best-available'`: the source with the fresher evidence — the later
	 *   `thisUpdate` on the validated OCSP entry or CRL — is reported; ties
	 *   favor OCSP (default)
	 * - `'ocsp'`: prefer OCSP over CRL
	 * - `'crl'`: prefer CRL over OCSP
	 */
	readonly prefer?: 'ocsp' | 'crl' | 'best-available';
	/**
	 * Revocation policy for delegated OCSP responder certificates
	 * (RFC 6960 §4.2.2.2.1). Supplied CRLs double as responder revocation
	 * evidence. Defaults to `'nocheck-or-evidence'`.
	 */
	readonly ocspResponderRevocation?: OcspResponderRevocationPolicy;
	/**
	 * Maximum age of a CRL's `thisUpdate` at the evaluation time, in
	 * milliseconds. An older CRL, or one without `nextUpdate` when this is
	 * unset, settles only a revocation other than certificateHold of an
	 * unexpired certificate (RFC 5280 §5.3.1). Applies to CRLs for chain
	 * certificates, CRL signers and delegated OCSP responders. Unbounded by
	 * default. RFC 5280 §3.3 leaves the required recency of revocation data to
	 * local policy.
	 */
	readonly crlMaxAgeMs?: number;
	/**
	 * Clock-skew tolerance in milliseconds for CRL and OCSP `thisUpdate`/
	 * `nextUpdate` checks. It also widens `crlMaxAgeMs` by the same amount.
	 * Defaults to `0`. Throws `RangeError` when negative or not finite.
	 */
	readonly clockSkewMs?: number;
	/**
	 * OCSP client profile for every OCSP response. See
	 * {@linkcode ValidateOcspResponseInput.profile}. `'rfc9919'` turns a
	 * response without `nextUpdate` into `ocsp_next_update_missing`. Defaults
	 * to `'rfc6960'`.
	 */
	readonly ocspProfile?: ValidateOcspResponseInput['profile'];
	/**
	 * Treatment of CRL entries and OCSP responses whose CRLReason is
	 * unrecognized, including the CRLs for CRL signers and delegated OCSP
	 * responders. See {@linkcode UnrecognizedReasonCodePolicy}. `'reject'`
	 * makes that evidence yield `crl_reason_code_unrecognized` or
	 * `ocsp_reason_code_unrecognized`, which outranks a `good` verdict from
	 * other evidence. Defaults to `'revoked'`.
	 */
	readonly unrecognizedReasonCode?: UnrecognizedReasonCodePolicy;
	/**
	 * Whether a CRL that a delegated CRL signer signed may establish that
	 * signer's own status. RFC 5280 §6.3.3 (f) and X.509 (2019) §9.1.5 leave
	 * it open.
	 *
	 * - `'delegated'`: only when the signer's cRLDistributionPoints names the
	 *   signer as cRLIssuer, the delegation PKITS 4.14.30 validates (default)
	 * - `'any'`: any such CRL that covers the signer, such as one under its
	 *   issuer's name signed with the signer's separate CRL key
	 *
	 * A revocation of the signer in such a CRL counts under either value.
	 */
	readonly crlSignerSelfEvidence?: 'delegated' | 'any';
	/**
	 * Treatment of delta CRLs that the attempt limits leave unread although
	 * one already read supersedes them, for the chain, its CRL signers and its
	 * delegated OCSP responders. See {@linkcode SupersededDeltaCrlPolicy}.
	 * Defaults to `'indeterminate'`.
	 */
	readonly unreadSupersededDeltaCrls?: SupersededDeltaCrlPolicy;
}

/** Input for {@linkcode checkChainRevocation}. */
export interface CheckChainRevocationInput {
	/** Validated certificate chain (leaf first, root last). */
	readonly chain: readonly ParsedCertificate[];
	/** CRLs to evaluate. */
	readonly crls?: readonly CrlSource[];
	/** OCSP responses to evaluate. */
	readonly ocspResponses?: readonly OcspResponseSource[];
	/** Extra certs for indirect CRL issuers / delegated OCSP responders. */
	readonly extraCertificates?: readonly RevocationCertificateSource[];
	/**
	 * Explicitly trusted OCSP responder certificates (RFC 6960 §4.2.2.2
	 * criterion 1), each bound to the issuing CA for which it is authorized.
	 * A response signed by a matching responder is accepted without delegated-
	 * responder issuance, EKU, and revocation checks only in that issuer scope.
	 */
	readonly trustedOcspResponders?: readonly TrustedOcspResponder[];
	/** Evaluation time. Defaults to `new Date()`. */
	readonly at?: Date;
	/** Revocation policy. */
	readonly policy?: RevocationPolicy;
	/**
	 * Caller verifiers for signature algorithms micro509 does not verify through
	 * WebCrypto, keyed by dotted-decimal signature algorithm OID, for CRL and OCSP
	 * signatures and the signer paths checked here. A CRL or OCSP signer inside
	 * `chain` verifies with the key parameters it inherits along `chain`
	 * (RFC 5280 §6.1.4 (e)). A key that micro509 verifies natively, a key that is
	 * no OID, or a value that is no function throws `RangeError`.
	 */
	readonly signatureVerifiers?: SignatureVerifiers;
	/**
	 * SHA-256 hashes of complete DER SubjectPublicKeyInfo values to distrust in
	 * the certification paths of CRL signers and delegated OCSP responders
	 * outside `chain`. Supply 64 hexadecimal characters per hash
	 * (case-insensitive, no separators). Defaults to an empty list. Malformed
	 * entries throw RangeError. A signer whose path carries one yields no
	 * evidence.
	 */
	readonly distrustedSpkiSha256?: readonly string[];
	/**
	 * The bare trust anchor that issued the last certificate of `chain`, when
	 * the path ends below one (RFC 5280 §6.1.1 (d)). The last certificate is
	 * then certificate 1 of the path and is checked too (RFC 5280 §6.1.3
	 * (a)(3)), with the anchor as its issuer: its key signs CRLs and OCSP
	 * responses and certifies delegated signers (X.509 (2019) §7.5). Omitted,
	 * the last certificate of `chain` is the trust anchor and is not checked. A
	 * chain that ends with the anchor's own certificate, or whose last
	 * certificate the anchor did not issue, throws `RangeError`.
	 */
	readonly trustAnchor?: TrustAnchor;
}

/**
 * Granular reasons why revocation status could not be determined.
 *
 * Returned in {@linkcode CertificateRevocationStatus}'s `indeterminateReasons`
 * when `status` is `'indeterminate'`. Grouped by category:
 *
 * - **Evidence not found**: `no_applicable_crl`, `no_applicable_ocsp`
 * - **Scope mismatch**: `distribution_point_mismatch`, `issuer_name_mismatch`,
 *   `reason_scope_mismatch`, `indirect_crl_scope_mismatch`, `reason_coverage_incomplete`
 * - **Signer trust**: `crl_signer_not_found`, `crl_signer_not_authorized`,
 *   `crl_signer_revoked`, `crl_signer_indeterminate`, and OCSP equivalents
 * - **Freshness**: `crl_expired`, `ocsp_response_expired`,
 *   `ocsp_next_update_missing`
 * - **Delta CRL**: `delta_crl_unusable` when an authenticated, current delta
 *   CRL cannot settle the status, `delta_crl_retry_limit_exceeded` when the
 *   attempt limits leave a delta CRL candidate unread that counts under
 *   `unreadSupersededDeltaCrls`. Either one outranks a
 *   `good` verdict from other evidence.
 * - **Reason code**: `crl_reason_code_unrecognized` and
 *   `ocsp_reason_code_unrecognized` when evidence revokes the certificate with
 *   an unrecognized CRLReason under `unrecognizedReasonCode: 'reject'`. Either
 *   one outranks a `good` verdict from other evidence.
 */
export const REVOCATION_INDETERMINATE_REASONS = [
	// Evidence not found
	'no_applicable_crl',
	'no_applicable_ocsp',
	// Scope issues
	'distribution_point_mismatch',
	'issuer_name_mismatch',
	'reason_scope_mismatch',
	'indirect_crl_scope_mismatch',
	'reason_coverage_incomplete',
	// Signer trust issues
	'crl_signer_not_found',
	'crl_signer_not_authorized',
	'crl_signer_revoked',
	'crl_signer_indeterminate',
	'ocsp_responder_not_found',
	'ocsp_responder_not_authorized',
	'ocsp_responder_revoked',
	'ocsp_responder_indeterminate',
	// Freshness
	'crl_expired',
	'ocsp_response_expired',
	'ocsp_next_update_missing',
	// OCSP specific
	'ocsp_status_unknown',
	// Delta CRL
	'delta_crl_unusable',
	'delta_crl_retry_limit_exceeded',
	// Reason code
	'crl_reason_code_unrecognized',
	'ocsp_reason_code_unrecognized',
] as const;

/** See the doc comment above {@linkcode REVOCATION_INDETERMINATE_REASONS}. */
export type RevocationIndeterminateReason = (typeof REVOCATION_INDETERMINATE_REASONS)[number];

/**
 * Identifies the source of revocation evidence.
 *
 * Included in {@linkcode CertificateRevocationStatus}'s `source` when status is
 * `'good'` or `'revoked'` to indicate which CRL or OCSP response provided the answer.
 */
export interface RevocationSource {
	/** Whether evidence came from a CRL or OCSP response. */
	readonly kind: 'crl' | 'ocsp';
	/** Certificate that signed the evidence (CRL issuer or OCSP responder). */
	readonly signerCertificate?: ParsedCertificate;
	/** Identifier for debugging (e.g., CRL issuer DN or OCSP responder URL). */
	readonly evidenceIdentifier?: string;
	/**
	 * `thisUpdate` of the evidence backing the verdict — the OCSP single
	 * response entry or the freshest contributing CRL (an applied delta CRL
	 * supersedes its base). This is the timestamp `'best-available'` compares.
	 */
	readonly thisUpdate?: Date;
}

/**
 * Revocation evaluation result for a single certificate.
 *
 * One entry per certificate in {@linkcode CheckChainRevocationValue.certificates}.
 * The trust anchor is excluded (never checked for revocation).
 */
export type CertificateRevocationStatus =
	| {
			/** The certificate that was evaluated. */
			readonly certificate: ParsedCertificate;
			/** Evidence confirms the certificate is not revoked. */
			readonly status: 'good';
			/** Evidence that produced the verdict. */
			readonly source: RevocationSource;
			/** Never present on a `good` verdict. */
			readonly indeterminateReasons?: undefined;
			/** Never present on a `good` verdict. */
			readonly revocationInfo?: undefined;
	  }
	| {
			/** The certificate that was evaluated. */
			readonly certificate: ParsedCertificate;
			/** Evidence confirms the certificate is revoked. */
			readonly status: 'revoked';
			/** Evidence that produced the verdict. */
			readonly source: RevocationSource;
			/** Revocation details from the CRL entry or OCSP response. */
			readonly revocationInfo: {
				/** When the certificate was revoked. */
				readonly revocationDate: Date;
				/** RFC 5280 CRLReason code, if provided by the CRL/OCSP response. */
				readonly reason?: ParsedRevocationReason;
			};
			/** Never present on a `revoked` verdict. */
			readonly indeterminateReasons?: undefined;
	  }
	| {
			/** The certificate that was evaluated. */
			readonly certificate: ParsedCertificate;
			/** Revocation status could not be determined. */
			readonly status: 'indeterminate';
			/** Why status could not be determined. */
			readonly indeterminateReasons: readonly RevocationIndeterminateReason[];
			/** Never present on an `indeterminate` verdict. */
			readonly source?: undefined;
			/** Never present on an `indeterminate` verdict. */
			readonly revocationInfo?: undefined;
	  }
	| {
			/** The certificate that was evaluated. */
			readonly certificate: ParsedCertificate;
			/** Revocation checking does not apply to the certificate (RFC 9608 §4). */
			readonly status: 'skipped';
			/**
			 * The extension that exempts the certificate: `'no_rev_avail'` for
			 * noRevAvail (RFC 9608 §2) or `'ocsp_nocheck'` for id-pkix-ocsp-nocheck.
			 */
			readonly skipReason: RevocationSkipReason;
			/** Never present on a `skipped` verdict. */
			readonly source?: undefined;
			/** Never present on a `skipped` verdict. */
			readonly indeterminateReasons?: undefined;
			/** Never present on a `skipped` verdict. */
			readonly revocationInfo?: undefined;
	  };

/**
 * Errors encountered while processing revocation evidence.
 *
 * Distinct from {@linkcode RevocationIndeterminateReason}: execution errors are
 * code failures (malformed CRL, unsupported extension) rather than evaluation
 * outcomes (CRL doesn't cover this certificate).
 *
 * Collected in {@linkcode CheckChainRevocationValue.executionErrors}.
 */
export type RevocationExecutionError = RevocationParseError | RevocationProcessingError;

/** Revocation evidence that did not parse. */
export interface RevocationParseError {
	/** Error category. */
	readonly kind: 'parse_error';
	/** `malformed`, or the refusal for evidence micro509 does not decode. */
	readonly code: DecodeFailureCode;
	/** Human-readable error description. */
	readonly message: string;
	/** Which evidence caused the error (e.g., CRL issuer DN). */
	readonly evidenceIdentifier?: string;
}

/** Revocation evidence that parsed but could not be processed. */
export interface RevocationProcessingError {
	/** Error category. */
	readonly kind: 'unsupported_extension' | 'internal_error';
	/** Human-readable error description. */
	readonly message: string;
	/** Which evidence caused the error (e.g., CRL issuer DN). */
	readonly evidenceIdentifier?: string;
}

/**
 * Detailed revocation check results.
 *
 * Returned as {@linkcode CheckChainRevocationResult.value} from
 * {@linkcode checkChainRevocation}. Contains both the policy decision and
 * detailed per-certificate findings for debugging.
 */
export interface CheckChainRevocationValue {
	/**
	 * Final policy decision based on {@linkcode RevocationPolicy}.
	 *
	 * - `'allow'`: chain passes revocation check
	 * - `'deny'`: chain fails (revoked certificate or hard-fail on indeterminate)
	 */
	readonly decision: 'allow' | 'deny';
	/** Quick-access summary of problematic certificates. */
	readonly summary: {
		/** Certificates confirmed as revoked. */
		readonly revokedCertificates: readonly ParsedCertificate[];
		/** Certificates whose status could not be determined. */
		readonly indeterminateCertificates: readonly ParsedCertificate[];
	};
	/** Per-certificate evaluation results. See {@linkcode CertificateRevocationStatus}. */
	readonly certificates: readonly CertificateRevocationStatus[];
	/** Evidence that could not be processed. See {@linkcode RevocationExecutionError}. */
	readonly executionErrors?: readonly RevocationExecutionError[];
}

/** Result type for {@linkcode checkChainRevocation}. */
export type CheckChainRevocationResult = {
	readonly ok: true;
	readonly value: CheckChainRevocationValue;
};

/** Unified revocation outcome across CRL and OCSP evidence. */
export type RevocationStatus = 'good' | 'revoked' | 'indeterminate' | 'skipped';

/** Which revocation mechanism produced the evidence. */
export type RevocationEvidenceKind = 'crl' | 'ocsp';

/** PEM string, DER bytes, or already-parsed certificate. */
export type RevocationCertificateSource = string | Uint8Array | ParsedCertificate;

/** CRL-based revocation evidence for {@linkcode CheckCertificateRevocationInput.evidence}. */
export interface RevocationCrlEvidenceInput {
	/** Discriminator for the CRL evidence variant. */
	readonly kind: 'crl';
	/** Complete (base) CRL. */
	readonly crl: CrlSource;
	/** Optional delta CRL for more recent revocation information. */
	readonly deltaCrl?: CrlSource;
}

/** OCSP-based revocation evidence for {@linkcode CheckCertificateRevocationInput.evidence}. */
export interface RevocationOcspEvidenceInput {
	/** Discriminator for the OCSP evidence variant. */
	readonly kind: 'ocsp';
	/** OCSP response to validate. */
	readonly response: string | Uint8Array | ParsedOcspResponse;
	/** Original OCSP request — enables nonce and coverage checks. */
	readonly request?: OcspRequestSource;
	/** Explicit responder certificate — overrides embedded certificate discovery. */
	readonly responderCertificate?: OcspCertificateSource;
}

/** Discriminated union of CRL and OCSP evidence inputs. */
export type RevocationEvidenceInput = RevocationCrlEvidenceInput | RevocationOcspEvidenceInput;

/** Input for {@linkcode checkCertificateRevocation}. */
export interface CheckCertificateRevocationInput {
	/** Certificate whose revocation status to determine. */
	readonly certificate: RevocationCertificateSource;
	/** Issuer of `certificate`. */
	readonly issuerCertificate: RevocationCertificateSource;
	/** CRL and/or OCSP evidence to evaluate. Returns `indeterminate` if empty. */
	readonly evidence?: readonly RevocationEvidenceInput[];
	/** Evaluation time. Defaults to `new Date()`. */
	readonly at?: Date;
	/**
	 * Clock-skew tolerance in milliseconds. It also widens `crlMaxAgeMs`.
	 * Throws `RangeError` when negative or not finite.
	 */
	readonly clockSkewMs?: number;
	/** Maximum age of each CRL's `thisUpdate` in milliseconds. Unbounded by default. See {@linkcode ValidateCertificateRevocationListInput.maxAgeMs}. */
	readonly crlMaxAgeMs?: number;
	/**
	 * OCSP client profile for every OCSP evidence entry. See
	 * {@linkcode ValidateOcspResponseInput.profile}. Defaults to `'rfc6960'`.
	 */
	readonly ocspProfile?: ValidateOcspResponseInput['profile'];
	/**
	 * Revocation policy for delegated OCSP responders. The CRLs in `evidence`,
	 * delta CRLs included, serve as their revocation evidence. See
	 * {@linkcode OcspResponderRevocationPolicy}. Defaults to
	 * `'nocheck-or-evidence'`.
	 */
	readonly ocspResponderRevocation?: OcspResponderRevocationPolicy;
	/**
	 * Treatment of CRL or OCSP evidence whose CRLReason is unrecognized. See
	 * {@linkcode UnrecognizedReasonCodePolicy}. `'reject'` turns that evidence
	 * into `reason_code_unrecognized`, which also keeps other evidence from
	 * settling the status as `good`. Defaults to `'revoked'`.
	 */
	readonly unrecognizedReasonCode?: UnrecognizedReasonCodePolicy;
	/**
	 * Treatment of delta CRLs in `evidence` that the attempt limits leave unread
	 * although one already read supersedes them, for the certificate and its
	 * delegated OCSP responders. See {@linkcode SupersededDeltaCrlPolicy}.
	 * Defaults to `'indeterminate'`.
	 */
	readonly unreadSupersededDeltaCrls?: SupersededDeltaCrlPolicy;
	/**
	 * Caller verifiers for signature algorithms micro509 does not verify through
	 * WebCrypto, keyed by dotted-decimal signature algorithm OID, for the CRL and
	 * OCSP evidence. A key that micro509 verifies natively, a key that is no OID,
	 * or a value that is no function throws `RangeError`.
	 */
	readonly signatureVerifiers?: SignatureVerifiers;
}

/** Error codes that {@linkcode checkCertificateRevocation} may surface inside an `indeterminate` result. */
export type CheckCertificateRevocationErrorCode =
	| 'revocation_evidence_missing'
	| 'revocation_status_indeterminate'
	| DecodeFailureCode;

/** Every {@linkcode RevocationIndeterminateReasonCode}, as a runtime array. */
export const REVOCATION_INDETERMINATE_REASON_CODES = [
	'certificate_status_missing',
	'certificate_status_unknown',
	'crl_sign_not_permitted',
	'delta_crl_retry_limit_exceeded',
	'delta_crl_unusable',
	'issuer_mismatch',
	'malformed',
	'next_update_missing',
	'non_applicable',
	'nonce_mismatch',
	'ocsp_signing_missing',
	'reason_code_unrecognized',
	'reason_coverage_incomplete',
	'request_mismatch',
	'responder_id_mismatch',
	'responder_chain_invalid',
	'responder_revoked',
	'responder_revocation_unknown',
	'response_status_invalid',
	'signature_invalid',
	'stale_crl',
	'stale_response',
	'unsupported',
	'limit_exceeded',
] as const;

/** Why a particular piece of evidence could not produce a definitive `good`/`revoked` answer. */
export type RevocationIndeterminateReasonCode =
	(typeof REVOCATION_INDETERMINATE_REASON_CODES)[number];

/** One piece of evidence that failed to produce a definitive revocation answer. */
export interface RevocationIndeterminateEvidence {
	/** Whether this evidence was CRL or OCSP. */
	readonly kind: RevocationEvidenceKind;
	/** Machine-readable reason code. */
	readonly code: RevocationIndeterminateReasonCode;
	/** Human-readable explanation. */
	readonly message: string;
	/** CRL-specific applicability failure reason, when `kind` is `'crl'`. */
	readonly reason?: CrlApplicabilityFailureReason;
}

/** Diagnostic details attached to an `indeterminate` revocation result. */
export interface CheckCertificateRevocationFailureDetails {
	/** Which evidence kinds were attempted (`'crl'`, `'ocsp'`, or both). */
	readonly checkedSources: readonly RevocationEvidenceKind[];
	/** Per-evidence explanations of why no definitive answer was reached. */
	readonly indeterminateEvidence: readonly RevocationIndeterminateEvidence[];
}

/** Revocation status could not be determined from the provided evidence. */
export interface RevocationCheckIndeterminateValue {
	/** Status is indeterminate. */
	readonly status: Extract<RevocationStatus, 'indeterminate'>;
	/** Why revocation status is indeterminate. */
	readonly code: CheckCertificateRevocationErrorCode;
	/** Human-readable diagnostic message. */
	readonly message: string;
	/** What evidence was attempted and why each failed. */
	readonly details: CheckCertificateRevocationFailureDetails;
}

/** Certificate is not revoked according to the checked evidence. */
export interface RevocationCheckGoodValue {
	/** Certificate is not revoked. */
	readonly status: Extract<RevocationStatus, 'good'>;
	/** Which evidence kind confirmed the good status. */
	readonly kind: RevocationEvidenceKind;
	/** Human-readable diagnostic message. */
	readonly message: string;
}

/** Certificate is revoked according to the checked evidence. */
export interface RevocationCheckRevokedValue {
	/** Certificate is revoked. */
	readonly status: Extract<RevocationStatus, 'revoked'>;
	/** Which evidence kind reported the revocation. */
	readonly kind: RevocationEvidenceKind;
	/** Human-readable diagnostic message. */
	readonly message: string;
	/** When the certificate was revoked (from CRL entry or OCSP response). */
	readonly revokedAt?: Date;
	/** CRL reason (from CRL evidence). */
	readonly revocationReason?: ParsedRevocationReason;
	/** CRL reason code (from OCSP evidence). */
	readonly revocationReasonCode?: bigint;
}

/**
 * The certificate carries noRevAvail, so no evidence was consulted (RFC 9608
 * §4). A CRL never lists such a certificate (RFC 9608 §2), so its absence from
 * one shows nothing.
 */
export interface RevocationCheckSkippedValue {
	/** Status is skipped. */
	readonly status: Extract<RevocationStatus, 'skipped'>;
	/** The extension that exempts the certificate. */
	readonly skipReason: Extract<RevocationSkipReason, 'no_rev_avail'>;
	/** Human-readable diagnostic message. */
	readonly message: string;
}

/** Discriminated union of `good`, `revoked`, `indeterminate`, and `skipped` revocation outcomes. */
export type CheckCertificateRevocationValue =
	| RevocationCheckGoodValue
	| RevocationCheckRevokedValue
	| RevocationCheckIndeterminateValue
	| RevocationCheckSkippedValue;

/**
 * Result of {@linkcode checkCertificateRevocation}. Always succeeds (`ok: true`) —
 * the `value.status` discriminator carries the actual outcome.
 */
export type CheckCertificateRevocationResult = Result<CheckCertificateRevocationValue, never>;
