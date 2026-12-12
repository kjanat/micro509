/**
 * OCSP wire values, request and response options, issuer keys and validation results.
 *
 * @module
 */

import type { SignatureVerifier, SignatureVerifiers } from '#micro509/internal/crypto/sig-verify';
import type { DecodeFailureCode, ErrorResult, Micro509Error } from '#micro509/result/result';
import type {
	CrlSource,
	DeltaCrlBudget,
	SupersededDeltaCrlPolicy,
	UnrecognizedReasonCodePolicy,
} from '#micro509/revocation/crl/model';
import type { TrustAnchor } from '#micro509/verify/anchors';
import type { WorkingPublicKey } from '#micro509/verify/path/working-key';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import type { ParsedName } from '#micro509/x509/names/model';

/** Hash algorithm used to compute OCSP CertID fields. RFC 9919 §3.1.1 requires SHA-256 for conforming clients; RFC 6960 defines no default. */
export type OcspHashAlgorithm = 'SHA-1' | 'SHA-256';

/** PEM string, DER bytes, or already-parsed certificate. */
export type OcspCertificateSource = string | Uint8Array | ParsedCertificate;

/** PEM string, DER bytes, or already-parsed OCSP request. */
export type OcspRequestSource = string | Uint8Array | ParsedOcspRequest;

/**
 * One certificate whose status to query in an OCSP request.
 * Used as an element of {@linkcode CreateOcspRequestInput.requests}.
 */
export interface CreateOcspRequestItemInput {
	/** Certificate whose revocation status is being queried. */
	readonly certificate: OcspCertificateSource;
	/** Issuer of `certificate` — needed to compute the CertID hash. */
	readonly issuerCertificate: OcspCertificateSource;
}

/**
 * Input for {@linkcode createOcspRequest}.
 */
export interface CreateOcspRequestInput {
	/** One or more certificates to query (batched into a single OCSP request). */
	readonly requests: readonly CreateOcspRequestItemInput[];
	/** Hash algorithm for CertID computation. Defaults to `'SHA-256'`. */
	readonly hashAlgorithm?: OcspHashAlgorithm;
	/** Random nonce for replay protection. Omit to skip the nonce extension. */
	readonly nonce?: Uint8Array;
}

/**
 * Encoded OCSP request in multiple serialisation formats, returned by {@linkcode createOcspRequest}.
 */
export interface OcspRequestMaterial {
	/** Raw DER bytes. */
	readonly der: Uint8Array;
	/** PEM-encoded request (`-----BEGIN OCSP REQUEST-----`). */
	readonly pem: string;
	/** Base64-encoded DER (no PEM armour). */
	readonly base64: string;
}

/**
 * Decoded OCSP CertID — identifies a certificate by hashed issuer name,
 * hashed issuer key, and serial number.
 */
export interface ParsedOcspCertId {
	/** OID of the hash algorithm used for the name and key hashes. */
	readonly hashAlgorithmOid: string;
	/** Human-readable hash algorithm name (e.g. `"SHA-256"`). */
	readonly hashAlgorithmName: string;
	/** Hex-encoded hash of the issuer's distinguished name DER. */
	readonly issuerNameHashHex: string;
	/** Hex-encoded hash of the issuer's SubjectPublicKey BIT STRING content. */
	readonly issuerKeyHashHex: string;
	/** Hex-encoded serial number of the certificate. */
	readonly serialNumberHex: string;
}

/**
 * Decoded OCSP request, returned by {@linkcode parseOcspRequestDer} / {@linkcode parseOcspRequestPem}.
 */
export interface ParsedOcspRequest {
	/** Original DER bytes when this object came from {@linkcode parseOcspRequestDer} or PEM parsing. */
	readonly der?: Uint8Array;
	/** CertIDs of the certificates being queried. */
	readonly requests: readonly ParsedOcspCertId[];
	/** Hex-encoded nonce extension value, if present. */
	readonly nonce?: string;
}

/** RFC 6960 certificate status reported by the responder for a single CertID. */
export type OcspCertStatus = 'good' | 'revoked' | 'unknown';

/** RFC 6960 overall response status — anything other than `'successful'` means the response body is absent or unusable. */
export type OcspResponseStatus =
	| 'successful'
	| 'malformedRequest'
	| 'internalError'
	| 'tryLater'
	| 'sigRequired'
	| 'unauthorized';

/**
 * Status of one certificate inside an OCSP BasicResponse.
 */
export type ParsedOcspSingleResponse = {
	/** Which certificate this status applies to. */
	readonly certId: ParsedOcspCertId;
	/** Start of the validity window for this status assertion. */
	readonly thisUpdate: Date;
	/**
	 * Time at or before which newer status information will be available.
	 * Absent when the responder indicates that newer revocation information is
	 * available all the time (RFC 6960 §4.2.2.1).
	 */
	readonly nextUpdate?: Date;
} & ParsedOcspCertStatus;

/**
 * RFC 6960 §4.2.1 `CertStatus ::= CHOICE { good [0] NULL, revoked [1] RevokedInfo,
 * unknown [2] UnknownInfo }`.
 *
 * Only `revoked` carries data, so `RevokedInfo`'s fields exist only on that
 * alternative. `revocationReasonCode` stays optional because `revocationReason`
 * is OPTIONAL within `RevokedInfo`.
 */
export type ParsedOcspCertStatus =
	| {
			/** Responder asserts the certificate is not revoked. */
			readonly certStatus: 'good';
	  }
	| {
			/** Responder asserts the certificate is revoked. */
			readonly certStatus: 'revoked';
			/** `RevokedInfo.revocationTime`. */
			readonly revokedAt: Date;
			/** `RevokedInfo.revocationReason` CRLReason value, when present. */
			readonly revocationReasonCode?: bigint;
	  }
	| {
			/** Responder has no record of the certificate. */
			readonly certStatus: 'unknown';
	  };

/**
 * How the OCSP responder identifies itself — either by distinguished name or
 * by SHA-1 hash of its public key.
 */
export type ParsedOcspResponderId =
	| {
			/** Responder identified by its certificate subject name. */
			readonly type: 'byName';
			/** Parsed distinguished name of the responder. */
			readonly name: ParsedName;
	  }
	| {
			/** Responder identified by public-key hash. */
			readonly type: 'byKeyHash';
			/** Hex-encoded SHA-1 hash of the responder's SubjectPublicKey content. */
			readonly keyHashHex: string;
	  };

/**
 * Decoded OCSP response, returned by {@linkcode parseOcspResponseDer} / {@linkcode parseOcspResponsePem}.
 *
 * When `responseStatus` is not `'successful'`, most fields are absent.
 */
export interface ParsedOcspResponse {
	/** Original DER bytes when this object came from {@linkcode parseOcspResponseDer} or PEM parsing. */
	readonly der?: Uint8Array;
	/** Overall response status. Only `'successful'` carries a BasicOCSPResponse body. */
	readonly responseStatus: OcspResponseStatus;
	/** OID of the response type (normally `id-pkix-ocsp-basic`). */
	readonly responseTypeOid?: string;
	/** DER-encoded ResponseData — the signed payload for signature verification. */
	readonly responseDataDer?: Uint8Array;
	/** How the responder identifies itself. */
	readonly responderId?: ParsedOcspResponderId;
	/** OID of the algorithm used to sign this response. */
	readonly signatureAlgorithmOid?: string;
	/** DER-encoded `parameters` field of the signature AlgorithmIdentifier. */
	readonly signatureAlgorithmParametersDer?: Uint8Array;
	/** Human-readable signature algorithm name. */
	readonly signatureAlgorithmName?: string;
	/** Signature bytes: the `signature` BIT STRING content after its unused-bit count. */
	readonly signatureValue?: Uint8Array;
	/** Unused bits in the final octet of {@linkcode signatureValue}, 0 through 7. */
	readonly signatureValueUnusedBits?: number;
	/** Timestamp when the responder produced this response. */
	readonly producedAt?: Date;
	/** Per-certificate status entries. */
	readonly responses?: readonly ParsedOcspSingleResponse[];
	/** Hex-encoded nonce, if the response echoed one. */
	readonly nonce?: string;
	/** Certificates embedded in the response (typically the responder's chain). */
	readonly certificates?: readonly ParsedCertificate[];
}

/**
 * One certificate's status entry for {@linkcode CreateOcspResponseInput.responses}.
 * Extends {@linkcode CreateOcspRequestItemInput} with status and timing fields.
 */
export type CreateOcspSingleResponseInput = CreateOcspRequestItemInput & {
	/** Start of the validity window for this status assertion. Defaults to `new Date()`. */
	readonly thisUpdate?: Date;
	/**
	 * Time at or before which newer status information will be available.
	 * When omitted, the response indicates that newer information is available
	 * all the time (RFC 6960 §4.2.2.1), and RFC 9919 clients reject it.
	 */
	readonly nextUpdate?: Date;
} & CreateOcspCertStatusInput;

/**
 * Status to assert for one certificate, mirroring RFC 6960 §4.2.1 `CertStatus`.
 *
 * `RevokedInfo`'s fields are reachable only under `'revoked'`.
 */
export type CreateOcspCertStatusInput =
	| {
			/** Assert the certificate is not revoked. */
			readonly certStatus: 'good';
			/** Unavailable unless `certStatus` is `'revoked'`. */
			readonly revokedAt?: never;
			/** Unavailable unless `certStatus` is `'revoked'`. */
			readonly revocationReasonCode?: never;
	  }
	| {
			/** Assert the certificate is revoked. */
			readonly certStatus: 'revoked';
			/** `RevokedInfo.revocationTime`. Defaults to `thisUpdate`. */
			readonly revokedAt?: Date;
			/** `RevokedInfo.revocationReason` CRLReason integer code. */
			readonly revocationReasonCode?: number;
	  }
	| {
			/** Assert no record of the certificate exists. */
			readonly certStatus: 'unknown';
			/** Unavailable unless `certStatus` is `'revoked'`. */
			readonly revokedAt?: never;
			/** Unavailable unless `certStatus` is `'revoked'`. */
			readonly revocationReasonCode?: never;
	  };

/** Machine-readable reason an OCSP encoder rejected its construction input. */
export type OcspEncoderErrorCode =
	| 'invalid_date'
	| 'invalid_revocation_reason_code'
	| 'signer_certificate_key_mismatch';

/**
 * Input for {@linkcode createOcspResponse}.
 */
export interface CreateOcspResponseInput {
	/** Private key used to sign the response. Algorithm is inferred from the key. */
	readonly signerPrivateKey: CryptoKey;
	/** Certificate of the OCSP responder — used to build the responder ID (by key hash). */
	readonly signerCertificate: OcspCertificateSource;
	/** Per-certificate status entries to include in the BasicOCSPResponse. */
	readonly responses: readonly CreateOcspSingleResponseInput[];
	/** Timestamp for the `producedAt` field. Defaults to `new Date()`. */
	readonly producedAt?: Date;
	/** Nonce to echo back for replay protection. */
	readonly nonce?: Uint8Array;
	/** Hash algorithm for CertID computation. Defaults to `'SHA-256'`. */
	readonly hashAlgorithm?: OcspHashAlgorithm;
	/** Extra certificates to embed in the response (e.g. the responder's issuer chain). */
	readonly includedCertificates?: readonly OcspCertificateSource[];
}

/**
 * Encoded OCSP response in multiple serialisation formats, returned by {@linkcode createOcspResponse}.
 */
export interface OcspResponseMaterial {
	/** Raw DER bytes. */
	readonly der: Uint8Array;
	/** PEM-encoded response (`-----BEGIN OCSP RESPONSE-----`). */
	readonly pem: string;
	/** Base64-encoded DER (no PEM armour). */
	readonly base64: string;
}

/**
 * Failure detail when OCSP response signature verification fails. `unsupported`
 * and `limit_exceeded` report a response or signer certificate micro509 cannot
 * decode (see {@linkcode ParseOcspResponseErrorCode}).
 */
export interface VerifyOcspResponseSignatureFailure
	extends Micro509Error<'signature_invalid' | DecodeFailureCode> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/**
 * Result of {@linkcode verifyOcspResponseSignature}.
 *
 * On success, `value` is the parsed response whose signature has been verified.
 */
export type VerifyOcspResponseSignatureResult =
	| {
			readonly ok: true;
			/** Parsed response with a verified signature. */
			readonly value: ParsedOcspResponse;
	  }
	| ErrorResult<
			'signature_invalid' | DecodeFailureCode,
			Record<never, never>,
			VerifyOcspResponseSignatureFailure
	  >;

/**
 * Revocation policy for delegated OCSP responder certificates. RFC 6960
 * §4.2.2.2.1 leaves the check of a responder without `id-pkix-ocsp-nocheck` to
 * local policy. CRL evidence comes from
 * {@linkcode ValidateOcspResponseInput.responderRevocationCrls}.
 *
 * - `'nocheck-or-evidence'` (default): a responder carrying
 *   `id-pkix-ocsp-nocheck` or noRevAvail is exempt (RFC 9608 §4). Otherwise
 *   CRL evidence must show it is not revoked, as RFC 9608 §4 runs the RFC 5280
 *   §6.1.3 (a)(3) check.
 * - `'honor-nocheck'`: as `'nocheck-or-evidence'`, but missing or unusable
 *   evidence is tolerated. A revoked verdict rejects, and so do an entry
 *   whose reason code `responderRevocationUnrecognizedReasonCode: 'reject'`
 *   refuses and an applicable delta CRL that cannot settle the status. A
 *   responder with a critical cRLDistributionPoints extension still needs
 *   evidence (X.509 (2019) §9.6.2.1).
 * - `'require-evidence'`: `id-pkix-ocsp-nocheck` is ignored and CRL evidence
 *   must show the responder is not revoked (RFC 5280 §6.1 lets an application
 *   further limit the valid paths). A responder carrying noRevAvail is
 *   rejected, as RFC 9608 §2 keeps it off every CRL.
 * - `'skip'`: no responder revocation checking.
 */
export type OcspResponderRevocationPolicy =
	| 'nocheck-or-evidence'
	| 'honor-nocheck'
	| 'require-evidence'
	| 'skip';

/**
 * Input for {@linkcode validateOcspResponse}.
 */
export interface ValidateOcspResponseInput {
	/** The OCSP response to validate. */
	readonly response: string | Uint8Array | ParsedOcspResponse;
	/** Certificate of the CA that issued the target certificate. */
	readonly issuerCertificate: OcspCertificateSource;
	/** Original request — enables nonce and request-coverage checks. */
	readonly request?: OcspRequestSource;
	/** Explicit responder certificate — overrides embedded certificate discovery. */
	readonly responderCertificate?: OcspCertificateSource;
	/**
	 * When `true`, allows delegated responder chain validation beyond direct
	 * issuance. `responderRevocationPolicy` then also applies to each CA
	 * certificate between the issuer and the responder.
	 */
	readonly allowChainedResponderCertificate?: boolean;
	/**
	 * Explicitly trusted responder certificates for this issuer's scope
	 * (RFC 6960 §4.2.2.2 criterion 1 — local responder configuration).
	 *
	 * A response signer matching one of these certificates is accepted without
	 * the delegated-responder issuance, chain, EKU, and revocation checks.
	 * Signature verification and responder-ID binding are still enforced.
	 * Also consulted during responder discovery when the response embeds no
	 * matching certificate.
	 */
	readonly trustedOcspResponders?: readonly OcspCertificateSource[];
	/** Revocation policy for delegated responder certificates. Defaults to `'nocheck-or-evidence'`. */
	readonly responderRevocationPolicy?: OcspResponderRevocationPolicy;
	/**
	 * CRLs used as revocation evidence for delegated responder certificates. A
	 * delta CRL in the list updates the complete CRL it applies to (RFC 5280
	 * §5.2.4).
	 */
	readonly responderRevocationCrls?: readonly CrlSource[];
	/**
	 * Maximum age of each `responderRevocationCrls` entry's `thisUpdate` at
	 * `at`, in milliseconds. An older CRL, or one without `nextUpdate` when
	 * this is unset, settles only a revocation other than certificateHold of
	 * the responder (RFC 5280 §5.3.1). Unbounded by default. Throws
	 * `RangeError` when negative or not finite.
	 */
	readonly responderRevocationCrlMaxAgeMs?: number;
	/**
	 * Treatment of a `responderRevocationCrls` entry that revokes the responder
	 * with an unrecognized CRLReason. See {@linkcode UnrecognizedReasonCodePolicy}.
	 * `'reject'` blocks validation with `responder_revocation_unknown`, even when
	 * another CRL provides good coverage. Defaults to `'revoked'`.
	 */
	readonly responderRevocationUnrecognizedReasonCode?: UnrecognizedReasonCodePolicy;
	/**
	 * Treatment of `responderRevocationCrls` delta CRLs that the attempt limits
	 * leave unread although one already read supersedes them. See
	 * {@linkcode SupersededDeltaCrlPolicy}. Defaults to `'indeterminate'`, which
	 * leaves the responder `responder_revocation_unknown`.
	 */
	readonly responderRevocationUnreadSupersededDeltaCrls?: SupersededDeltaCrlPolicy;
	/** Evaluation time for freshness checks and delegated responder chain validation. Defaults to `new Date()`. */
	readonly at?: Date;
	/**
	 * Clock-skew tolerance in milliseconds for `thisUpdate`/`nextUpdate`/`producedAt`,
	 * including those of `responderRevocationCrls`. It also widens
	 * `responderRevocationCrlMaxAgeMs`. Throws `RangeError` when negative or
	 * not finite.
	 */
	readonly clockSkewMs?: number;
	/**
	 * OCSP client profile to enforce. Defaults to `'rfc6960'`, which accepts a
	 * response without `nextUpdate` (RFC 6960 §4.2.2.1). `'rfc9919'` applies the
	 * RFC 9919 §5 client rule and fails with `next_update_missing` when any
	 * single response omits `nextUpdate`.
	 */
	readonly profile?: 'rfc6960' | 'rfc9919';
	/**
	 * Caller verifiers for signature algorithms micro509 does not verify through
	 * WebCrypto, keyed by dotted-decimal signature algorithm OID. One runs only
	 * where a signature would otherwise use unsupported algorithm parameters. A
	 * key that micro509 verifies natively, a key that is no OID, or a value that
	 * is no function throws `RangeError`.
	 */
	readonly signatureVerifiers?: SignatureVerifiers;
}

/** {@linkcode ValidateOcspResponseInput} once its issuer is resolved separately. */
export type OcspValidationOptions = Omit<ValidateOcspResponseInput, 'issuerCertificate'>;

/** Options for {@linkcode verifyOcspResponseSignature}. */
export interface VerifyOcspResponseSignatureOptions {
	/**
	 * Caller verifiers for signature algorithms micro509 does not verify through
	 * WebCrypto, keyed by dotted-decimal signature algorithm OID. One runs only
	 * where a signature would otherwise use unsupported algorithm parameters. A
	 * key that micro509 verifies natively, a key that is no OID, or a value that
	 * is no function throws `RangeError`.
	 */
	readonly signatureVerifiers?: SignatureVerifiers;
}

/**
 * Caller verifiers for one OCSP validation, with the working key that the
 * issuer's certification path gives it (RFC 5280 §6.1.4 (e)).
 */
export interface OcspCallerVerification {
	/** Resolved caller verifiers. */
	readonly verifiers: ReadonlyMap<string, SignatureVerifier>;
	/** The issuer's working key; defaults to its own key parameters. */
	readonly issuerWorkingKey?: WorkingPublicKey;
	/** SHA-256 SPKI hashes that a delegated responder's certification path must not carry. */
	readonly distrustedSpkiSha256?: readonly string[];
	/**
	 * Delta CRL checks left for the revocation check this validation serves.
	 * Defaults to {@linkcode DELTA_CRL_ATTEMPTS_PER_CALL} for this validation.
	 */
	readonly deltaBudget?: DeltaCrlBudget;
}

/** {@linkcode OcspCallerVerification} with the issuer's working key resolved. */
export type ResolvedOcspCallerVerification = OcspCallerVerification & {
	readonly issuerWorkingKey: WorkingPublicKey;
	readonly deltaBudget: DeltaCrlBudget;
};

/** Failure codes produced by {@linkcode validateOcspResponse}. */
export type ValidateOcspResponseErrorCode =
	| 'next_update_missing'
	| 'response_status_invalid'
	| 'signature_invalid'
	| 'responder_id_mismatch'
	| 'nonce_mismatch'
	| 'request_mismatch'
	| 'issuer_mismatch'
	| 'responder_chain_invalid'
	| 'ocsp_signing_missing'
	| 'responder_revoked'
	| 'responder_revocation_unknown'
	| 'stale_response'
	| DecodeFailureCode;

/**
 * Failure detail for {@linkcode validateOcspResponse}.
 *
 * Possible codes: `next_update_missing`, `response_status_invalid`, `signature_invalid`,
 * `responder_id_mismatch`, `nonce_mismatch`, `request_mismatch`,
 * `issuer_mismatch`, `responder_chain_invalid`, `ocsp_signing_missing`,
 * `responder_revoked`, `responder_revocation_unknown`, `stale_response`.
 */
export interface ValidateOcspResponseFailure extends Micro509Error<ValidateOcspResponseErrorCode> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/**
 * Result of {@linkcode validateOcspResponse}.
 *
 * On success, the response has passed status, signature, responder binding,
 * authorization (including responder revocation policy), freshness, nonce,
 * and request-coverage checks.
 */
export type ValidateOcspResponseResult =
	| {
			readonly ok: true;
			/** Fully validated OCSP response. */
			readonly value: ParsedOcspResponse;
	  }
	| ErrorResult<ValidateOcspResponseErrorCode, Record<never, never>, ValidateOcspResponseFailure>;

export type ValidateOcspResponseFailureBranch = Extract<
	ValidateOcspResponseResult,
	{ readonly ok: false }
>;

/**
 * The issuer of the certificate under check: a CA certificate, or a bare trust
 * anchor, which X.509 (2019) §7.5 lets sign OCSP responses and certify
 * delegated responders with its own key.
 */
export type OcspIssuer =
	| { readonly kind: 'certificate'; readonly certificate: OcspCertificateSource }
	| {
			readonly kind: 'trust_anchor';
			readonly trustAnchor: TrustAnchor;
			/**
			 * The issuer field of the certificate under check, which RFC 6960 §4.1.1
			 * hashes into the CertID in place of an issuer certificate's subject.
			 */
			readonly certificateIssuer: ParsedName;
	  };

/** A name and public key, as an issuer certificate or a trust anchor carries them. */
export type OcspIssuerKey = Pick<
	TrustAnchor,
	| 'subject'
	| 'subjectKeyIdentifier'
	| 'subjectPublicKeyInfoDer'
	| 'publicKeyAlgorithmOid'
	| 'publicKeyParametersOid'
>;

/** An {@linkcode OcspIssuer} with its certificate parsed; also the shape of a response signer. */
export type ResolvedOcspKey =
	| { readonly kind: 'certificate'; readonly certificate: ParsedCertificate }
	| Extract<OcspIssuer, { readonly kind: 'trust_anchor' }>;

/** Machine-readable failure reason for the OCSP request parsers. */
export type ParseOcspRequestErrorCode = DecodeFailureCode;

/** Structured failure payload for OCSP request parsing. */
export interface ParseOcspRequestFailure extends Micro509Error<ParseOcspRequestErrorCode> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/** Success-or-failure result from {@linkcode parseOcspRequestDer} / {@linkcode parseOcspRequestPem}. */
export type ParseOcspRequestResult =
	| { readonly ok: true; readonly value: ParsedOcspRequest }
	| ErrorResult<ParseOcspRequestErrorCode, Record<never, never>, ParseOcspRequestFailure>;

/** Machine-readable failure reason for the OCSP response parsers, with the codes of {@linkcode ParseOcspRequestErrorCode}. */
export type ParseOcspResponseErrorCode = ParseOcspRequestErrorCode;

/** Structured failure payload for OCSP response parsing. */
export interface ParseOcspResponseFailure extends Micro509Error<ParseOcspResponseErrorCode> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/** Success-or-failure result from {@linkcode parseOcspResponseDer} / {@linkcode parseOcspResponsePem}. */
export type ParseOcspResponseResult =
	| { readonly ok: true; readonly value: ParsedOcspResponse }
	| ErrorResult<ParseOcspResponseErrorCode, Record<never, never>, ParseOcspResponseFailure>;
