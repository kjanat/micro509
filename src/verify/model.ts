/**
 * Contracts for certification path construction, validation and diagnostics.
 *
 * @module
 */

import type { SignatureVerifiers } from '#micro509/internal/crypto/sig-verify';
import type { IndexedErrorResult, IndexedMicro509Error } from '#micro509/result/result';
import type { TrustAnchor } from '#micro509/verify/anchors';
import type { InitialNameConstraintsInput } from '#micro509/verify/path/constraint-model';
import type {
	PolicyValidationInput,
	PolicyValidationOutcome,
} from '#micro509/verify/path/policy-model';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import type { SubjectAltName } from '#micro509/x509/names/model';

/** PEM string or DER bytes for a certificate. PEM may contain multiple blocks. */
export type CertificateSource = string | Uint8Array;

/** High-level purpose applied during path validation to enforce leaf constraints. */
export type VerifyPurpose = 'serverAuth' | 'clientAuth' | 'ca';

// Error & failure types

/**
 * Discriminant for every failure a verify operation can produce.
 *
 * - `no_trusted_root` — chain could not be anchored to any root or {@linkcode TrustAnchor}.
 * - `issuer_not_found` — an intermediate's issuer was not in the candidate set, or its issuer DN does not match the candidate issuer's subject DN.
 * - `signature_invalid` — a certificate's signature failed cryptographic verification.
 * - `certificate_expired` — a certificate's notBefore/notAfter window excludes the validation time.
 * - `ca_required` — an issuer lacks `basicConstraints.ca = true`.
 * - `key_cert_sign_required` — an issuer has keyUsage but omits `keyCertSign`.
 * - `path_length_exceeded` — the number of CA certificates below an issuer exceeds its pathLength.
 * - `path_policy_rejected` — the caller rejected the available anchored paths.
 * - `path_building_limit_exceeded` — candidate-path construction exceeded its bounded work limits.
 * - `authority_key_identifier_mismatch` — a certificate's AKI does not match the issuer's SKI.
 * - `extended_key_usage_invalid` — the leaf certificate lacks the required EKU for the requested purpose.
 * - `subject_alt_name_mismatch` — no SAN entry matches the requested service identity.
 * - `common_name_fallback_suppressed` — CN fallback was attempted but suppressed (SAN present or disabled).
 * - `self_signed_leaf_not_allowed` — the leaf is self-signed and `allowSelfSignedLeaf` was not set.
 * - `unrecognized_critical_extension` — a certificate contains a critical extension the verifier cannot process.
 * - `no_rev_avail_conflict` — a certificate carries noRevAvail alongside a CA basicConstraints, cRLDistributionPoints, freshestCRL, or an id-ad-ocsp authorityInfoAccess entry (RFC 9608 §3).
 * - `display_text_oversized` — under `rejectOversizedDisplayText`, a certificate's user notice `explicitText` or `noticeRef` organization exceeds the 200 characters of RFC 5280 §4.2.1.4.
 * - `intermediate_eku_constraint` — an intermediate CA's EKU set does not include the required purpose.
 * - `explicit_policy_required` — `requireExplicitPolicy` was set but no acceptable policy was found.
 * - `initial_policy_set_not_satisfied` — the chain's policies do not intersect `initialPolicySet`.
 * - `unsupported_initial_name_constraints` — caller-supplied initial name constraints use unsupported or malformed forms.
 * - `unsupported_name_constraints` — a certificate's nameConstraints use an unsupported form.
 * - `name_constraints_violated` — a subject name violates a permitted/excluded subtree.
 * - `unsupported_signature_algorithm_parameters` — the signature algorithm uses unrecognized parameters.
 * - `ec_domain_parameters_missing` — an elliptic curve public key carries no namedCurve domain parameters.
 * - `public_key_distrusted` — a certificate or bare trust anchor uses an explicitly distrusted SHA-256 SPKI.
 * - `certificate_revoked` — revocation evidence confirms a chain certificate is revoked.
 * - `revocation_indeterminate` — revocation status could not be determined under a hard-fail policy.
 * - `malformed` — a certificate source does not decode as a certificate, or the leaf source holds other than exactly one.
 * - `unsupported` — a certificate source holds a construct micro509 does not decode (see `ParseCertificateErrorCode`).
 * - `limit_exceeded` — name checks exceeded their comparison budget or a certificate source exceeded a decoding limit (see `ParseCertificateErrorCode`).
 */
export const VERIFY_ERROR_CODES = [
	'no_trusted_root',
	'issuer_not_found',
	'signature_invalid',
	'certificate_expired',
	'ca_required',
	'key_cert_sign_required',
	'path_length_exceeded',
	'path_policy_rejected',
	'path_building_limit_exceeded',
	'authority_key_identifier_mismatch',
	'extended_key_usage_invalid',
	'subject_alt_name_mismatch',
	'common_name_fallback_suppressed',
	'self_signed_leaf_not_allowed',
	'unrecognized_critical_extension',
	'no_rev_avail_conflict',
	'display_text_oversized',
	'intermediate_eku_constraint',
	'explicit_policy_required',
	'initial_policy_set_not_satisfied',
	'unsupported_initial_name_constraints',
	'unsupported_name_constraints',
	'name_constraints_violated',
	'unsupported_signature_algorithm_parameters',
	'ec_domain_parameters_missing',
	'public_key_distrusted',
	'certificate_revoked',
	'revocation_indeterminate',
	'malformed',
	'unsupported',
	'limit_exceeded',
] as const;

/** See the doc comment above {@linkcode VERIFY_ERROR_CODES} for the meaning of each code. */
export type VerifyErrorCode = (typeof VERIFY_ERROR_CODES)[number];

/** Diagnostic context attached to every {@linkcode VerifyChainFailure}. All fields are optional; presence depends on the error code. */
export interface VerifyFailureDetails {
	/** CN of the certificate that triggered the failure. */
	readonly subjectCommonName?: string;
	/** CN of the issuer of the offending certificate. */
	readonly issuerCommonName?: string;
	/** The value the verifier expected (e.g. a validity window bound or SKI). */
	readonly expected?: string;
	/** The value actually found. */
	readonly actual?: string;
	/** First name the verifier could not process in a critical SAN. `actual` holds the extension OID. */
	readonly unprocessedSubjectAltNameType?: SubjectAltName['type'];
	/** CNs of every certificate in the chain, leaf-first. Present on `no_trusted_root`. */
	readonly chainCommonNames?: readonly string[];
	/** SAN identifier types the leaf actually presents. Set on identity-match failures. */
	readonly presentedIdentifierTypes?: readonly ('dns' | 'uri' | 'srv')[];
	/** Why the CN-fallback path was not taken. Set on `common_name_fallback_suppressed`. */
	readonly commonNameFallbackReason?:
		| 'disabled'
		| 'suppressed_by_presented_identifier'
		| 'common_name_missing'
		| 'common_name_mismatch';
	/** The user notice DisplayText that exceeds 200 characters. Set on `display_text_oversized`. */
	readonly userNoticeField?: 'explicitText' | 'noticeRefOrganization';
	/** The `intermediates` or `roots` entry that failed to load, which has no chain index. */
	readonly source?: VerifyFailureSource;
}

/** An entry of {@linkcode BuildCandidatePathInput.intermediates} or {@linkcode BuildCandidatePathInput.roots}. */
export interface VerifyFailureSource {
	/** The input array holding the entry. */
	readonly kind: 'intermediates' | 'roots';
	/** Zero-based position of the entry in that array. */
	readonly position: number;
}

/** A chain verification failure with its error code, human message, chain index, and diagnostic details. */
export interface VerifyChainFailure
	extends IndexedMicro509Error<VerifyErrorCode, VerifyFailureDetails> {
	/** Always `false` for failures. */
	readonly ok: false;
}

// Build candidate path

/**
 * Application filter for an anchored candidate, before full path validation.
 * Return true to proceed or false to try another route. The second argument is
 * a copy of the evaluation time. Treat the candidate as read-only. A thrown
 * exception or rejected promise aborts the operation and propagates to the caller.
 */
export type CandidatePathPolicy = (path: CandidatePath, at: Date) => boolean | Promise<boolean>;

/** Input for {@linkcode buildCandidatePath}. */
export interface BuildCandidatePathInput {
	/** Optional application filter. A rejection keeps issuer and anchor search open. */
	readonly pathPolicy?: CandidatePathPolicy;
	/**
	 * SHA-256 hashes of complete DER SubjectPublicKeyInfo values to distrust.
	 * Supply 64 hexadecimal characters per hash (case-insensitive, no separators).
	 * Defaults to an empty list. Malformed entries throw RangeError.
	 * Applies to every path certificate and bare trust anchor, before revocation.
	 * A match returns `public_key_distrusted`, with the hash in `details.actual`.
	 */
	readonly distrustedSpkiSha256?: readonly string[];
	/** End-entity certificate to verify. */
	readonly leaf: CertificateSource;
	/** Intermediate CA certificates available for path building. Order does not matter. */
	readonly intermediates?: readonly CertificateSource[];
	/** Trusted root CA certificates. At least one root or trust anchor must be supplied. */
	readonly roots: readonly CertificateSource[];
	/** Bare trust anchors to try when no root certificate matches. */
	readonly trustAnchors?: readonly TrustAnchor[];
	/** Validation time. Defaults to `new Date()`. */
	readonly at?: Date;
	/**
	 * Maximum issuer candidates and trust anchors the path search may try before
	 * it stops with `path_building_limit_exceeded`. Defaults to `100_000`.
	 */
	readonly maxPathBuildingChecks?: number;
	/**
	 * Caller verifiers for signature algorithms micro509 does not verify through
	 * WebCrypto, keyed by dotted-decimal signature algorithm OID. Path building
	 * calls one only where the signature algorithm would otherwise fail with
	 * `unsupported_signature_algorithm_parameters`. Defaults to none. A key that
	 * micro509 verifies natively, a key that is no OID, or a value that is no
	 * function throws `RangeError`.
	 */
	readonly signatureVerifiers?: SignatureVerifiers;
}

/** A signature-verified certification path from leaf to root, before constraint validation. */
export type CandidatePath = CandidatePathCertificates & CandidatePathAnchor;

/** The certificates of a {@linkcode CandidatePath}. */
export interface CandidatePathCertificates {
	/** Parsed end-entity certificate. */
	readonly leaf: ParsedCertificate;
	/** Certificates in leaf-to-root order. A bare trust anchor is separate. */
	readonly chain: readonly ParsedCertificate[];
	/** Last certificate in the path. With a bare anchor this is not the anchor. */
	readonly root: ParsedCertificate;
}

/**
 * How a {@linkcode CandidatePath} ends: `anchorCertificateInChain: true` when
 * {@linkcode CandidatePathCertificates.root} is a trusted root certificate
 * included in the chain; `false` with the selected bare `trustAnchor` when that
 * anchor verified the terminal certificate, which stays a path certificate.
 */
export type CandidatePathAnchor =
	| { readonly anchorCertificateInChain: true; readonly trustAnchor?: never }
	| { readonly anchorCertificateInChain: false; readonly trustAnchor: TrustAnchor };

/** Result of {@linkcode buildCandidatePath}. On success, contains the {@linkcode CandidatePath}. */
export type BuildCandidatePathResult =
	| {
			readonly ok: true;
			readonly value: CandidatePath;
	  }
	| IndexedErrorResult<VerifyErrorCode, VerifyFailureDetails, VerifyChainFailure>;

// Validate candidate path

/** Input for {@linkcode validateCandidatePath}. */
export interface ValidateCandidatePathInput
	extends PolicyValidationInput,
		InitialNameConstraintsInput {
	/** Optional application filter for this one path. Bare anchors require trustAnchor. */
	readonly pathPolicy?: CandidatePathPolicy;
	/**
	 * SHA-256 hashes of complete DER SubjectPublicKeyInfo values to distrust.
	 * Supply 64 hexadecimal characters per hash (case-insensitive, no separators).
	 * Defaults to an empty list. Malformed entries throw RangeError.
	 * Applies to every path certificate and bare trust anchor, before revocation.
	 * A match returns `public_key_distrusted`, with the hash in `details.actual`.
	 */
	readonly distrustedSpkiSha256?: readonly string[];
	/** Nested policy validation overrides (takes precedence over flat fields). */
	readonly policy?: PolicyValidationInput;
	/** Nested name constraint overrides (takes precedence over flat fields). */
	readonly nameConstraints?: InitialNameConstraintsInput;
	/** Pre-built certificate chain in leaf-to-root order. */
	readonly chain: readonly ParsedCertificate[];
	/**
	 * Whether the terminal certificate in `chain` is the trust anchor (and so is
	 * excluded from policy processing). Defaults to `true`, matching a chain that
	 * ends at a root certificate. Set `false` when a bare trust anchor verified
	 * the terminal certificate, which then must be processed as a path certificate.
	 */
	readonly anchorCertificateInChain?: boolean;
	/** Validation time. Defaults to `new Date()`. */
	readonly at?: Date;
	/** Leaf purpose constraint to enforce. */
	readonly purpose?: VerifyPurpose;
	/** When `true`, allows a self-signed leaf that is also the root. Defaults to `false`. */
	readonly allowSelfSignedLeaf?: boolean;
	/**
	 * When `true`, rejects a certificate whose user notice `explicitText` or
	 * `noticeRef` organization exceeds 200 characters with
	 * `display_text_oversized`. Defaults to `false`, and the parsed certificate
	 * reports such a value as `oversizedExplicitText` or `oversizedOrganization`.
	 */
	readonly rejectOversizedDisplayText?: boolean;
	/** Bare anchor returned by buildCandidatePath. Required for distrust checks or pathPolicy when anchorCertificateInChain is false. */
	readonly trustAnchor?: TrustAnchor;
	/**
	 * Caller verifiers for signature algorithms micro509 does not verify through
	 * WebCrypto, keyed by dotted-decimal signature algorithm OID. Pass the same
	 * verifiers given to {@linkcode buildCandidatePath}. Defaults to none. A key
	 * that micro509 verifies natively, a key that is no OID, or a value that is
	 * no function throws `RangeError`.
	 */
	readonly signatureVerifiers?: SignatureVerifiers;
}

/** Success payload from {@linkcode validateCandidatePath}. */
export interface ValidateCandidatePathSuccess {
	/** Final RFC 9618-constrained policy outputs for this validated path. */
	readonly policyValidation: PolicyValidationOutcome;
}

/** Result of {@linkcode validateCandidatePath}. */
export type ValidateCandidatePathResult =
	| {
			readonly ok: true;
			readonly value: ValidateCandidatePathSuccess;
	  }
	| IndexedErrorResult<VerifyErrorCode, VerifyFailureDetails, VerifyChainFailure>;

/**
 * Path options shared by chain verification and delegated signer checks.
 * Construction supplies the chain and its termination to validation.
 */
export type VerifyPathInput = BuildCandidatePathInput &
	Omit<ValidateCandidatePathInput, 'chain' | 'anchorCertificateInChain' | 'trustAnchor'>;

/** Fully verified certificate chain returned on success from {@linkcode verifyCertificateChain}. */
export type VerifiedCertificateChain = CandidatePath & VerifiedPolicyOutcome;

/** The policy outputs of a {@linkcode VerifiedCertificateChain}. */
export interface VerifiedPolicyOutcome {
	/** Final RFC 5280 §6 / RFC 9618 constrained policy outputs for this validated path. */
	readonly policyValidation: PolicyValidationOutcome;
}

/** Result of {@linkcode verifyCertificateChain}. On success, contains the {@linkcode VerifiedCertificateChain}. */
export type VerifyChainResult =
	| {
			readonly ok: true;
			readonly value: VerifiedCertificateChain;
	  }
	| IndexedErrorResult<VerifyErrorCode, VerifyFailureDetails, VerifyChainFailure>;
