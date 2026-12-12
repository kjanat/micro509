/**
 * Full OCSP lifecycle: build requests, create/parse/verify/validate responses.
 *
 * Supports SHA-1 and SHA-256 cert-ID hashing, nonce replay protection,
 * delegated responder certificate validation (direct and chain-based),
 * and embedded responder certificate discovery.
 *
 * @module
 */

import {
	childrenOf,
	decodeNonNegativeIntegerBigInt,
	decodeNonNegativeIntegerNumber,
	decodeObjectIdentifier,
	decodeString,
	extractBitStringValue,
	hexToBytes,
	parseTime,
	requireElement,
	signatureBits,
	toArrayBuffer,
	toHex,
} from '#micro509/internal/asn1/asn1';
import {
	DECODE_REFUSAL_CODES,
	decodeFailureResult,
	decodeRefusalOf,
} from '#micro509/internal/asn1/decode-refusal';
import type { DerElement } from '#micro509/internal/asn1/der';
import {
	bitString,
	concatBytes,
	DEFAULT_MAX_DER_DEPTH,
	enumeratedFromNumber,
	explicitContext,
	generalizedTime,
	integer,
	nullValue,
	objectIdentifier,
	octetString,
	readElement,
	readRootElement,
	readSequenceChildren,
	sequence,
	tlv,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import {
	describeHashAlgorithm,
	describeSignatureAlgorithm,
} from '#micro509/internal/crypto/algorithm-names';
import { DIGESTS, digestByOid } from '#micro509/internal/crypto/digests';
import type {
	CallerVerification,
	SignatureVerifier,
	SignatureVerifiers,
} from '#micro509/internal/crypto/sig-verify';
import {
	callerVerification,
	getVerifySignatureConfigResult,
	resolveSignatureVerifiers,
	verifySignedDataDetailed,
} from '#micro509/internal/crypto/sig-verify';
import {
	encodeAlgorithmIdentifier,
	getSignatureAlgorithm,
	signBytes,
} from '#micro509/internal/crypto/signing';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import { base64Encode } from '#micro509/internal/shared/base64';
import { compareDistinguishedNames } from '#micro509/internal/shared/dn';
import type { WorkingPublicKey } from '#micro509/internal/verify/verify-path';
import {
	anchorWorkingKey,
	carriesTrustAnchorKey,
	certificateWorkingKey,
	pathWorkingKey,
	withWorkingParameters,
	workingParametersAt,
} from '#micro509/internal/verify/verify-path';
import { pemDecodeOrThrow, pemEncode } from '#micro509/pem/pem';
import type { DecodeFailureCode, ErrorResult, Micro509Error } from '#micro509/result/result';
import {
	failureResult,
	rethrowIfInvariant,
	successResult,
	throwMicro509Error,
} from '#micro509/result/result';
import type {
	CrlCheckOptions,
	CrlSource,
	DeltaCrlBudget,
	ParsedCertificateRevocationList,
	SupersededDeltaCrlPolicy,
	UnrecognizedReasonCodePolicy,
} from '#micro509/revocation/crl';
import {
	assertClockSkew,
	assertCrlMaxAge,
	checkCertificateRevocationAgainstCrlsBy,
	coversAllDistributionPointReasons,
	DELTA_CRL_ATTEMPTS_PER_CALL,
	distinctSignedCrls,
	normalizeCrl,
} from '#micro509/revocation/crl';
import type { CandidatePath, TrustAnchor } from '#micro509/verify/verify';
import { trustAnchorFromCertificate, verifyCertificateChain } from '#micro509/verify/verify';
import type {
	NameFieldKey,
	ParsedCertificate,
	ParsedName,
	ParsedNameAttribute,
	ParsedRelativeDistinguishedName,
} from '#micro509/x509/parse';
import { parseCertificateDerOrThrow, parseCertificateFromSource } from '#micro509/x509/parse';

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

/** Throws a {@link ResultError} for an OCSP encoder input-validation failure. */
function throwOcspEncoderError(code: OcspEncoderErrorCode, message: string): never {
	throwMicro509Error(code, message);
}

function assertOcspDate(date: Date | undefined, field: string): void {
	if (date !== undefined && Number.isNaN(date.getTime())) {
		throwOcspEncoderError('invalid_date', `${field} must be a valid date`);
	}
}

function assertOcspRevocationReasonCode(code: number | undefined): void {
	if (code !== undefined && !(Number.isSafeInteger(code) && code >= 0)) {
		throwOcspEncoderError(
			'invalid_revocation_reason_code',
			'revocationReasonCode must be a non-negative integer',
		);
	}
}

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
type OcspValidationOptions = Omit<ValidateOcspResponseInput, 'issuerCertificate'>;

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
 *
 * @internal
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
type ResolvedOcspCallerVerification = OcspCallerVerification & {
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

type ValidateOcspResponseFailureBranch = Extract<
	ValidateOcspResponseResult,
	{ readonly ok: false }
>;

/**
 * The issuer of the certificate under check: a CA certificate, or a bare trust
 * anchor, which X.509 (2019) §7.5 lets sign OCSP responses and certify
 * delegated responders with its own key.
 *
 * @internal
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
type OcspIssuerKey = Pick<
	TrustAnchor,
	| 'subject'
	| 'subjectKeyIdentifier'
	| 'subjectPublicKeyInfoDer'
	| 'publicKeyAlgorithmOid'
	| 'publicKeyParametersOid'
>;

/** An {@linkcode OcspIssuer} with its certificate parsed; also the shape of a response signer. */
type ResolvedOcspKey =
	| { readonly kind: 'certificate'; readonly certificate: ParsedCertificate }
	| Extract<OcspIssuer, { readonly kind: 'trust_anchor' }>;

function ocspKeyOf(resolved: ResolvedOcspKey): OcspIssuerKey {
	return resolved.kind === 'certificate' ? resolved.certificate : resolved.trustAnchor;
}

/** The name and key a CertID for `issuer` hashes (RFC 6960 §4.1.1). */
function certIdIssuerKey(issuer: ResolvedOcspKey): OcspIssuerKey {
	return issuer.kind === 'certificate'
		? issuer.certificate
		: { ...issuer.trustAnchor, subject: issuer.certificateIssuer };
}

function ocspCertificateOf(resolved: ResolvedOcspKey): ParsedCertificate | undefined {
	return resolved.kind === 'certificate' ? resolved.certificate : undefined;
}

interface NormalizedOcspValidationInput {
	readonly ok: true;
	readonly parsedResponse: ParsedOcspResponse;
	readonly issuer: ResolvedOcspKey;
	readonly trustedResponders: readonly ParsedCertificate[];
	readonly signer: ResolvedOcspKey;
}

/**
 * Builds a DER-encoded OCSP request containing one or more CertID entries
 * and an optional nonce extension.
 *
 * @example
 * ```ts
 * import { createOcspRequest } from 'micro509';
 *
 * const req = await createOcspRequest({
 *   requests: [{ certificate: leafPem, issuerCertificate: caPem }],
 *   hashAlgorithm: 'SHA-256',
 *   nonce: crypto.getRandomValues(new Uint8Array(16)),
 * });
 * // POST req.der to the OCSP responder URI
 * ```
 */
export async function createOcspRequest(
	input: CreateOcspRequestInput,
): Promise<OcspRequestMaterial> {
	const hashAlgorithm = input.hashAlgorithm ?? 'SHA-256';
	const requestEntries: Uint8Array[] = [];
	for (const request of input.requests) {
		const certificate = normalizeCertificate(request.certificate);
		const issuer = normalizeCertificate(request.issuerCertificate);
		requestEntries.push(sequence([await encodeOcspCertId(certificate, issuer, hashAlgorithm)]));
	}
	const tbsRequestFields: Uint8Array[] = [sequence(requestEntries)];
	if (input.nonce !== undefined) {
		tbsRequestFields.push(
			explicitContext(
				2,
				sequence([
					sequence([objectIdentifier(OIDS.ocspNonce), octetString(octetString(input.nonce))]),
				]),
			),
		);
	}
	const der = sequence([sequence(tbsRequestFields)]);
	return {
		der,
		pem: pemEncode('OCSP REQUEST', der),
		base64: base64Encode(der),
	};
}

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

/** Throwing core for {@linkcode parseOcspRequestDer}. */
export function parseOcspRequestDerOrThrow(der: Uint8Array): ParsedOcspRequest {
	const top = readSequenceChildren(der, { maxDepth: DEFAULT_MAX_DER_DEPTH });
	if (top.length < 1 || top.length > 2) {
		throw new Error('Malformed OCSP request');
	}
	const tbsRequest = requireElement(top[0], 'tbsRequest');
	const optionalSignature = top[1];
	if (optionalSignature !== undefined && optionalSignature.tag !== 0xa0) {
		throw new Error('Malformed OCSP request');
	}
	if (optionalSignature !== undefined) {
		validateOcspOptionalSignature(der, optionalSignature);
	}
	const tbsChildren = childrenOf(der, tbsRequest);
	let cursor = skipOcspRequestVersion(der, tbsChildren, 0);
	cursor = skipOcspRequestorName(der, tbsChildren, cursor);
	const requestList = requireElement(tbsChildren[cursor], 'requestList');
	if (requestList.tag !== 0x30) {
		throw new Error('requestList must use SEQUENCE');
	}
	if (childrenOf(der, requestList).length === 0) {
		throw new Error('requestList must not be empty');
	}
	const requests = childrenOf(der, requestList).map((request) => {
		const requestChildren = childrenOf(der, request);
		if (requestChildren.length < 1 || requestChildren.length > 2) {
			throw new Error('Malformed OCSP request entry');
		}
		if (requestChildren[1] !== undefined && requestChildren[1].tag !== 0xa0) {
			throw new Error('Malformed OCSP request entry');
		}
		const certId = requireElement(requestChildren[0], 'reqCert');
		return parseOcspCertId(der.slice(certId.start - certId.headerLength, certId.end));
	});
	cursor += 1;
	const extensions = tbsChildren[cursor];
	if (extensions !== undefined && extensions.tag !== 0xa2) {
		throw new Error('Malformed OCSP request');
	}
	if (tbsChildren.length !== cursor + (extensions === undefined ? 0 : 1)) {
		throw new Error('Malformed OCSP request');
	}
	const nonce =
		extensions === undefined ? undefined : parseOcspNonceFromExtensions(der, extensions);
	return {
		der: new Uint8Array(der),
		requests,
		...(nonce === undefined ? {} : { nonce }),
	};
}

function skipOcspRequestVersion(
	der: Uint8Array,
	tbsChildren: readonly DerElement[],
	cursor: number,
): number {
	if (tbsChildren[cursor]?.tag !== 0xa0) return cursor;
	const versionWrapper = requireElement(tbsChildren[cursor], 'version');
	const versionFields = childrenOf(der, versionWrapper);
	const versionElement = requireElement(versionFields[0], 'version');
	if (versionFields.length !== 1 || versionElement.tag !== 0x02) {
		throw new Error('version must use INTEGER');
	}
	if (decodeNonNegativeIntegerNumber(versionElement.value, 'OCSP request version') !== 0) {
		throw new Error('Unsupported OCSP request version');
	}
	return cursor + 1;
}

function skipOcspRequestorName(
	der: Uint8Array,
	tbsChildren: readonly DerElement[],
	cursor: number,
): number {
	const requestorName = tbsChildren[cursor];
	if (requestorName?.tag !== 0xa1) return cursor;
	validateOcspRequestorName(der, requestorName);
	return cursor + 1;
}

/** Decodes a PEM-encoded OCSP request (`-----BEGIN OCSP REQUEST-----`). */
export function parseOcspRequestPemOrThrow(pem: string): ParsedOcspRequest {
	return parseOcspRequestDerOrThrow(pemDecodeOrThrow('OCSP REQUEST', pem));
}

/**
 * Decodes a DER-encoded OCSP request into a structured {@linkcode ParsedOcspRequest}.
 *
 * Returns a typed failure (`code: 'malformed'`) on malformed input. For the
 * throwing form use {@linkcode parseOcspRequestDerOrThrow}.
 */
export function parseOcspRequestDer(der: Uint8Array): ParseOcspRequestResult {
	try {
		return successResult(parseOcspRequestDerOrThrow(der));
	} catch (error) {
		rethrowIfInvariant(error);
		return decodeFailureResult(error, DECODE_REFUSAL_CODES, 'Malformed OCSP request');
	}
}

/**
 * Decodes a PEM-encoded OCSP request (`-----BEGIN OCSP REQUEST-----`).
 *
 * Returns a typed failure (`code: 'malformed'`) on malformed input. For the
 * throwing form use {@linkcode parseOcspRequestPemOrThrow}.
 */
export function parseOcspRequestPem(pem: string): ParseOcspRequestResult {
	try {
		return successResult(parseOcspRequestPemOrThrow(pem));
	} catch (error) {
		rethrowIfInvariant(error);
		return decodeFailureResult(error, DECODE_REFUSAL_CODES, 'Malformed OCSP request');
	}
}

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

/** Throwing core for {@linkcode parseOcspResponseDer}. */
export function parseOcspResponseDerOrThrow(der: Uint8Array): ParsedOcspResponse {
	const top = readSequenceChildren(der, { maxDepth: DEFAULT_MAX_DER_DEPTH });
	if (top.length < 1 || top.length > 2) {
		throw new Error('Malformed OCSP response');
	}
	const statusElement = requireElement(top[0], 'responseStatus');
	if (statusElement.tag !== 0x0a) {
		throw new Error('responseStatus must use ENUMERATED');
	}
	const responseStatus = ocspResponseStatusFromCode(
		decodeNonNegativeIntegerNumber(statusElement.value, 'OCSP responseStatus'),
	);
	const responseBytes = top[1];
	if (responseBytes === undefined) {
		return { der: new Uint8Array(der), responseStatus };
	}
	if (responseBytes.tag !== 0xa0) {
		throw new Error('Malformed OCSP response');
	}
	const responseBytesWrapper = childrenOf(der, responseBytes);
	const bytesSequence = requireElement(responseBytesWrapper[0], 'responseBytes');
	if (responseBytesWrapper.length !== 1 || bytesSequence.tag !== 0x30) {
		throw new Error('Malformed OCSP response');
	}
	const responseBytesChildren = childrenOf(der, bytesSequence);
	if (responseBytesChildren.length !== 2) {
		throw new Error('responseBytes must contain responseType and response');
	}
	const responseType = requireElement(responseBytesChildren[0], 'responseType');
	const response = requireElement(responseBytesChildren[1], 'response');
	if (response.tag !== 0x04) {
		throw new Error('response must use OCTET STRING');
	}
	const responseTypeOid = decodeObjectIdentifier(responseType.value);
	if (responseTypeOid !== OIDS.ocspBasicResponse) {
		return { der: new Uint8Array(der), responseStatus, responseTypeOid };
	}
	const basicResponse = response.value;
	const basicChildren = readSequenceChildren(basicResponse);
	if (basicChildren.length < 3 || basicChildren.length > 4) {
		throw new Error('Malformed BasicOCSPResponse');
	}
	const responseData = requireElement(basicChildren[0], 'responseData');
	const signatureAlgorithm = requireElement(basicChildren[1], 'signatureAlgorithm');
	const signatureValue = requireElement(basicChildren[2], 'signatureValue');
	const certificatesElement = basicChildren[3];
	if (certificatesElement !== undefined && certificatesElement.tag !== 0xa0) {
		throw new Error('Malformed BasicOCSPResponse');
	}
	const signatureAlgorithmChildren = childrenOf(basicResponse, signatureAlgorithm);
	const signatureAlgorithmOid = decodeObjectIdentifier(
		requireElement(signatureAlgorithmChildren[0], 'signatureAlgorithm OID').value,
	);
	const signatureAlgorithmParameters = signatureAlgorithmChildren[1];
	const signatureAlgorithmParametersDer =
		signatureAlgorithmParameters === undefined
			? undefined
			: basicResponse.slice(
					signatureAlgorithmParameters.start - signatureAlgorithmParameters.headerLength,
					signatureAlgorithmParameters.end,
				);
	const responseDataDer = basicResponse.slice(
		responseData.start - responseData.headerLength,
		responseData.end,
	);
	const signedResponseData = parseSignedOcspResponseData(responseDataDer);
	return {
		der: new Uint8Array(der),
		responseStatus,
		responseTypeOid,
		responseDataDer,
		responderId: signedResponseData.responderId,
		signatureAlgorithmOid,
		...(signatureAlgorithmParametersDer === undefined ? {} : { signatureAlgorithmParametersDer }),
		signatureAlgorithmName: describeSignatureAlgorithm(
			signatureAlgorithmOid,
			signatureAlgorithmParametersDer,
		),
		...signatureBits(signatureValue),
		producedAt: signedResponseData.producedAt,
		responses: signedResponseData.responses,
		...(signedResponseData.nonce === undefined ? {} : { nonce: signedResponseData.nonce }),
		...(certificatesElement?.tag === 0xa0
			? {
					certificates: parseEmbeddedCertificates(basicResponse, certificatesElement),
				}
			: {}),
	};
}

/**
 * Decodes a PEM-encoded OCSP response (`-----BEGIN OCSP RESPONSE-----`).
 *
 * @example
 * ```ts
 * import { parseOcspResponsePemOrThrow } from 'micro509';
 *
 * const resp = parseOcspResponsePemOrThrow(pemString);
 * if (resp.responseStatus === 'successful') {
 *   for (const entry of resp.responses ?? []) {
 *     console.log(entry.certId.serialNumberHex, entry.certStatus);
 *   }
 * }
 * ```
 */
export function parseOcspResponsePemOrThrow(pem: string): ParsedOcspResponse {
	return parseOcspResponseDerOrThrow(pemDecodeOrThrow('OCSP RESPONSE', pem));
}

/**
 * Decodes a DER-encoded OCSP response into a structured {@linkcode ParsedOcspResponse}.
 *
 * Returns a typed failure (`code: 'malformed'`) on malformed input. For the
 * throwing form use {@linkcode parseOcspResponseDerOrThrow}.
 */
export function parseOcspResponseDer(der: Uint8Array): ParseOcspResponseResult {
	try {
		return successResult(parseOcspResponseDerOrThrow(der));
	} catch (error) {
		rethrowIfInvariant(error);
		return decodeFailureResult(error, DECODE_REFUSAL_CODES, 'Malformed OCSP response');
	}
}

/**
 * Decodes a PEM-encoded OCSP response (`-----BEGIN OCSP RESPONSE-----`).
 *
 * Returns a typed failure (`code: 'malformed'`) on malformed input. For the
 * throwing form use {@linkcode parseOcspResponsePemOrThrow}.
 */
export function parseOcspResponsePem(pem: string): ParseOcspResponseResult {
	try {
		return successResult(parseOcspResponsePemOrThrow(pem));
	} catch (error) {
		rethrowIfInvariant(error);
		return decodeFailureResult(error, DECODE_REFUSAL_CODES, 'Malformed OCSP response');
	}
}

/**
 * Signs and encodes an OCSP BasicResponse with a `successful` status.
 *
 * The responder is identified by key hash (SHA-1 of the signer's SubjectPublicKey).
 * Use `includedCertificates` to embed the responder's chain for relying parties.
 *
 * @example
 * ```ts
 * import { createOcspResponse } from 'micro509';
 *
 * const resp = await createOcspResponse({
 *   signerPrivateKey: responderPrivateKey,
 *   signerCertificate: responderCertPem,
 *   responses: [
 *     {
 *       certificate: leafPem,
 *       issuerCertificate: caPem,
 *       certStatus: 'good',
 *       thisUpdate: new Date('2025-01-01'),
 *       nextUpdate: new Date('2025-01-08'),
 *     },
 *   ],
 *   nonce: requestNonce,
 * });
 * // resp.der, resp.pem, resp.base64
 * ```
 */
export async function createOcspResponse(
	input: CreateOcspResponseInput,
): Promise<OcspResponseMaterial> {
	const signerCertificate = normalizeCertificate(input.signerCertificate);
	const signatureAlgorithm = getSignatureAlgorithm(input.signerPrivateKey);
	// RFC 8410 §12: "the same public key cannot be used for both ECDH and EdDSA",
	// so a responder must not name a certificate whose subject public key cannot
	// verify the algorithm the signer key produces.
	if (
		!getVerifySignatureConfigResult(
			signatureAlgorithm.algorithmOid,
			signatureAlgorithm.parameters,
			signerCertificate.publicKeyAlgorithmOid,
			signerCertificate.publicKeyParametersOid,
			'signer',
		).ok
	) {
		throwOcspEncoderError(
			'signer_certificate_key_mismatch',
			'signerCertificate must carry a public key that verifies the signer key algorithm',
		);
	}
	const producedAt = input.producedAt ?? new Date();
	assertOcspDate(producedAt, 'producedAt');
	const hashAlgorithm = input.hashAlgorithm ?? 'SHA-256';
	const responses: Uint8Array[] = [];
	for (const response of input.responses) {
		assertOcspDate(response.thisUpdate, 'thisUpdate');
		assertOcspDate(response.nextUpdate, 'nextUpdate');
		assertOcspDate(response.revokedAt, 'revokedAt');
		assertOcspRevocationReasonCode(response.revocationReasonCode);
		const certificate = normalizeCertificate(response.certificate);
		const issuer = normalizeCertificate(response.issuerCertificate);
		responses.push(await encodeSingleResponse(certificate, issuer, response, hashAlgorithm));
	}
	const responderKeyHash = await digestBytes(
		'SHA-1',
		extractSubjectPublicKeyBytes(signerCertificate.subjectPublicKeyInfoDer),
	);
	const responseDataFields: Uint8Array[] = [
		explicitContext(2, octetString(responderKeyHash)),
		generalizedTime(producedAt),
		sequence(responses),
	];
	if (input.nonce !== undefined) {
		responseDataFields.push(
			explicitContext(
				1,
				sequence([
					sequence([objectIdentifier(OIDS.ocspNonce), octetString(octetString(input.nonce))]),
				]),
			),
		);
	}
	const responseData = sequence(responseDataFields);
	const signature = await signBytes(input.signerPrivateKey, signatureAlgorithm, responseData);
	const includedCertificates =
		input.includedCertificates === undefined
			? []
			: await Promise.all(input.includedCertificates.map(normalizeCertificate));
	const basicResponseFields: Uint8Array[] = [
		responseData,
		encodeAlgorithmIdentifier(signatureAlgorithm),
		bitString(signature),
	];
	if (includedCertificates.length > 0) {
		// certs [0] EXPLICIT SEQUENCE OF Certificate (RFC 6960 §4.2.1).
		basicResponseFields.push(
			explicitContext(0, sequence(includedCertificates.map((certificate) => certificate.der))),
		);
	}
	const basicResponse = sequence(basicResponseFields);
	const der = sequence([
		tlv(0x0a, Uint8Array.of(0x00)),
		explicitContext(
			0,
			sequence([objectIdentifier(OIDS.ocspBasicResponse), octetString(basicResponse)]),
		),
	]);
	return {
		der,
		pem: pemEncode('OCSP RESPONSE', der),
		base64: base64Encode(der),
	};
}

/**
 * Verifies the OCSP response signature against the given signer certificate.
 *
 * Does **not** check responder binding, freshness, or nonce — use
 * {@linkcode validateOcspResponse} for full validation.
 */
export async function verifyOcspResponseSignature(
	response: string | Uint8Array | ParsedOcspResponse,
	signerCertificate: OcspCertificateSource,
	options: VerifyOcspResponseSignatureOptions = {},
): Promise<VerifyOcspResponseSignatureResult> {
	return await verifyOcspResponseSignatureWith(
		response,
		signerCertificate,
		callerVerification(options.signatureVerifiers),
	);
}

async function verifyOcspResponseSignatureWith(
	response: string | Uint8Array | ParsedOcspResponse,
	signerCertificate: OcspCertificateSource,
	verification: CallerVerification,
): Promise<VerifyOcspResponseSignatureResult> {
	let parsed: ParsedOcspResponse;
	try {
		parsed = normalizeOcspResponse(response);
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? verifyOcspResponseFailureResult('malformed', 'OCSP response signed content is malformed')
			: verifyOcspResponseFailureResult(refusal.code, refusal.message);
	}
	if (
		parsed.responseDataDer === undefined ||
		parsed.signatureAlgorithmOid === undefined ||
		parsed.signatureValue === undefined
	) {
		return verifyOcspResponseFailureResult('signature_invalid', 'OCSP response is not signed');
	}
	let signer: ParsedCertificate;
	try {
		signer = normalizeCertificate(signerCertificate);
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? verifyOcspResponseFailureResult('malformed', 'OCSP signer certificate input is malformed')
			: verifyOcspResponseFailureResult(refusal.code, refusal.message);
	}
	return await verifyOcspResponseSignatureByKey(parsed, signer, verification);
}

/** Verifies the signature of a parsed OCSP response with `signer`'s public key. */
async function verifyOcspResponseSignatureByKey(
	parsed: ParsedOcspResponse,
	signer: OcspIssuerKey,
	verification: CallerVerification,
): Promise<VerifyOcspResponseSignatureResult> {
	if (
		parsed.responseDataDer === undefined ||
		parsed.signatureAlgorithmOid === undefined ||
		parsed.signatureValue === undefined
	) {
		return verifyOcspResponseFailureResult('signature_invalid', 'OCSP response is not signed');
	}
	let verifiedResult: Awaited<ReturnType<typeof verifySignedDataDetailed>>;
	try {
		verifiedResult = await verifySignedDataDetailed(
			parsed.signatureAlgorithmOid,
			parsed.signatureAlgorithmParametersDer,
			signer.publicKeyAlgorithmOid,
			signer.publicKeyParametersOid,
			signer.subjectPublicKeyInfoDer,
			parsed.signatureValue,
			parsed.signatureValueUnusedBits ?? 0,
			parsed.responseDataDer,
			verification,
		);
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? verifyOcspResponseFailureResult(
					'signature_invalid',
					'OCSP response signature verification failed',
				)
			: verifyOcspResponseFailureResult(refusal.code, refusal.message);
	}
	if (!verifiedResult.ok) {
		if (verifiedResult.code === 'verification_error') {
			return verifyOcspResponseFailureResult(
				'signature_invalid',
				'OCSP response signature verification failed',
			);
		}
		return verifyOcspResponseFailureResult(
			'signature_invalid',
			'OCSP response signature uses unsupported algorithm parameters',
		);
	}
	return verifiedResult.valid
		? { ok: true, value: parsed }
		: verifyOcspResponseFailureResult(
				'signature_invalid',
				'OCSP response signature does not verify',
			);
}

/**
 * Full OCSP response validation: response status check, signature verification,
 * responder ID binding (byName or byKeyHash), delegated-responder chain and
 * ocspSigning EKU checks, `producedAt`/`thisUpdate`/`nextUpdate` freshness,
 * nonce match, and request-coverage completeness.
 *
 * @example
 * ```ts
 * import { validateOcspResponse } from 'micro509';
 *
 * const result = await validateOcspResponse({
 *   response: ocspResponseDer,
 *   issuerCertificate: caPem,
 *   request: ocspRequestDer,
 * });
 * if (result.ok) {
 *   const entry = result.value.responses?.[0];
 *   console.log(entry?.certStatus); // 'good' | 'revoked' | 'unknown'
 * }
 * ```
 */
export async function validateOcspResponse(
	input: ValidateOcspResponseInput,
): Promise<ValidateOcspResponseResult> {
	return await validateOcspResponseWith(input, {
		verifiers: resolveSignatureVerifiers(input.signatureVerifiers),
	});
}

/**
 * {@linkcode validateOcspResponse} with resolved caller verifiers and the
 * issuer's working key.
 *
 * @internal
 */
export async function validateOcspResponseWith(
	input: ValidateOcspResponseInput,
	context: OcspCallerVerification,
): Promise<ValidateOcspResponseResult> {
	return await validateOcspResponseBy(
		input,
		{ kind: 'certificate', certificate: input.issuerCertificate },
		context,
	);
}

/**
 * {@linkcode validateOcspResponse} for a certificate that `issuer` issued,
 * which may be a bare trust anchor.
 *
 * @internal
 */
export async function validateOcspResponseBy(
	callerInput: OcspValidationOptions,
	issuerInput: OcspIssuer,
	context: OcspCallerVerification,
): Promise<ValidateOcspResponseResult> {
	const input = { ...callerInput, at: callerInput.at ?? new Date() };
	assertCrlMaxAge(input.responderRevocationCrlMaxAgeMs);
	assertClockSkew(input.clockSkewMs);
	let parsedResponse: ParsedOcspResponse;
	try {
		parsedResponse = normalizeOcspResponse(input.response);
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? validateOcspResponseFailureResult('malformed', 'OCSP response signed content is malformed')
			: validateOcspResponseFailureResult(refusal.code, refusal.message);
	}
	if (parsedResponse.responseStatus !== 'successful') {
		return validateOcspResponseFailureResult(
			'response_status_invalid',
			`OCSP response status is ${parsedResponse.responseStatus}`,
		);
	}
	const normalized = await normalizeOcspValidationInput(input, issuerInput, parsedResponse);
	if (!normalized.ok) {
		return normalized;
	}
	const { issuer, trustedResponders, signer } = normalized;
	const issuerWorkingKey =
		context.issuerWorkingKey ??
		(issuer.kind === 'certificate'
			? certificateWorkingKey(issuer.certificate)
			: anchorWorkingKey(issuer.trustAnchor));
	const resolvedContext = {
		...context,
		issuerWorkingKey,
		deltaBudget: context.deltaBudget ?? { remaining: DELTA_CRL_ATTEMPTS_PER_CALL },
	};
	const responder = await classifyOcspResponder(
		input,
		parsedResponse,
		issuer,
		signer,
		trustedResponders,
		resolvedContext,
	);
	const signature = await verifyOcspResponseSignatureByKey(parsedResponse, ocspKeyOf(signer), {
		verifiers: context.verifiers,
		workingParameters: { parametersDer: responderWorkingParameters(responder, issuerWorkingKey) },
	});
	if (!signature.ok) {
		return validateOcspResponseFailureResult(signature.code, signature.message);
	}
	const responderAuthorization = await validateOcspResponderAuthorization(
		input,
		parsedResponse,
		responder,
		resolvedContext,
	);
	if (responderAuthorization !== undefined) return responderAuthorization;
	const at = input.at ?? new Date();
	const skew = input.clockSkewMs ?? 0;
	const freshness = await validateOcspResponseFreshness(parsedResponse, certIdIssuerKey(issuer), {
		at,
		skew,
		profile: input.profile ?? 'rfc6960',
	});
	if (freshness !== undefined) return freshness;
	if (hasDuplicateOcspResponseCertificateSerial(parsedResponse.responses ?? [])) {
		return validateOcspResponseFailureResult(
			'signature_invalid',
			'OCSP response contains multiple status entries for the same certificate',
		);
	}
	if (input.request !== undefined) {
		const requestMatch = validateOcspRequestCoverage(input.request, parsedResponse);
		if (requestMatch !== undefined) return requestMatch;
	}
	return { ok: true, value: parsedResponse };
}

/** Re-parses OCSP validation certificates and resolves the response signer. */
async function normalizeOcspValidationInput(
	input: OcspValidationOptions,
	issuerInput: OcspIssuer,
	parsedResponse: ParsedOcspResponse,
): Promise<NormalizedOcspValidationInput | ValidateOcspResponseFailureBranch> {
	let issuer: ResolvedOcspKey;
	try {
		issuer =
			issuerInput.kind === 'certificate'
				? { kind: 'certificate', certificate: normalizeCertificate(issuerInput.certificate) }
				: issuerInput;
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? validateOcspResponseFailureResult('malformed', 'issuer certificate input is malformed')
			: validateOcspResponseFailureResult(refusal.code, refusal.message);
	}
	try {
		const trustedResponders = (input.trustedOcspResponders ?? []).map(normalizeCertificate);
		const resolvedResponder = await resolveOcspResponderCertificate(
			input,
			issuerInput,
			parsedResponse,
			trustedResponders,
		);
		return {
			ok: true,
			parsedResponse,
			issuer,
			trustedResponders,
			signer:
				resolvedResponder === undefined
					? issuer
					: { kind: 'certificate', certificate: normalizeCertificate(resolvedResponder) },
		};
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? validateOcspResponseFailureResult(
					'malformed',
					'OCSP responder certificate input is malformed',
				)
			: validateOcspResponseFailureResult(refusal.code, refusal.message);
	}
}

/**
 * Selects the responder certificate from explicit, embedded, trusted, or issuer
 * inputs. `undefined` means the bare trust anchor issuer signed the response
 * with its own key.
 */
async function resolveOcspResponderCertificate(
	input: OcspValidationOptions,
	issuer: OcspIssuer,
	parsedResponse: ParsedOcspResponse,
	trustedResponders: readonly ParsedCertificate[],
): Promise<OcspCertificateSource | undefined> {
	const matched =
		input.responderCertificate ??
		(await findMatchingOcspResponderCertificate(
			parsedResponse.certificates,
			parsedResponse.responderId,
		)) ??
		(await findMatchingOcspResponderCertificate(trustedResponders, parsedResponse.responderId));
	if (matched !== undefined) return matched;
	if (issuer.kind === 'certificate') {
		return parsedResponse.certificates?.[0] ?? issuer.certificate;
	}
	const responderId = parsedResponse.responderId;
	return responderId === undefined ||
		(await matchesOcspResponderId(responderId, issuer.trustAnchor))
		? undefined
		: parsedResponse.certificates?.[0];
}

/**
 * Who signed an OCSP response: the issuer itself, a locally trusted responder,
 * or a delegated responder with the outcome of validating its path.
 */
type OcspResponder =
	| { readonly kind: 'issuer'; readonly signer: ResolvedOcspKey }
	| { readonly kind: 'trusted'; readonly certificate: ParsedCertificate }
	| {
			readonly kind: 'delegated';
			readonly certificate: ParsedCertificate;
			readonly path: DelegatedResponderPath;
	  };

/** A certificate of a delegated responder's path with the issuer whose CRLs cover it. */
interface ResponderPathLink {
	readonly certificate: ParsedCertificate;
	readonly issuer: ResolvedOcspKey;
	readonly issuerWorkingKey: WorkingPublicKey;
}

/**
 * A delegated responder's validated path: the parameters it gives the
 * responder's key, the responder's immediate issuer with its working key,
 * whose CRLs cover the responder, and each CA certificate between that issuer
 * and the OCSP issuer. Otherwise why the path does not validate.
 */
type DelegatedResponderPath =
	| {
			readonly ok: true;
			readonly parametersDer: Uint8Array | undefined;
			readonly issuer: ResolvedOcspKey;
			readonly issuerWorkingKey: WorkingPublicKey;
			readonly caCertificates: readonly ResponderPathLink[];
	  }
	| ValidateOcspResponseFailureBranch;

async function classifyOcspResponder(
	input: OcspValidationOptions,
	parsedResponse: ParsedOcspResponse,
	issuer: ResolvedOcspKey,
	signer: ResolvedOcspKey,
	trustedResponders: readonly ParsedCertificate[],
	context: ResolvedOcspCallerVerification,
): Promise<OcspResponder> {
	if (signer.kind === 'trust_anchor' || isOcspIssuer(signer.certificate, issuer)) {
		return { kind: 'issuer', signer };
	}
	const certificate = signer.certificate;
	if (trustedResponders.some((trusted) => isSameOcspCertificate(certificate, trusted))) {
		return { kind: 'trusted', certificate };
	}
	return {
		kind: 'delegated',
		certificate,
		path: await validateDelegatedResponderPath(input, parsedResponse, issuer, certificate, context),
	};
}

/**
 * The key parameters a responder's signature verifies with: the issuer's
 * working key, a trusted responder's own or inherited parameters, or those its
 * delegated path gives it.
 */
function responderWorkingParameters(
	responder: OcspResponder,
	issuerWorkingKey: WorkingPublicKey,
): Uint8Array | undefined {
	if (responder.kind === 'issuer') return issuerWorkingKey.parametersDer;
	if (responder.kind === 'delegated' && responder.path.ok) return responder.path.parametersDer;
	return workingParametersAt([responder.certificate], 0, 0, issuerWorkingKey);
}

async function validateOcspResponderAuthorization(
	input: OcspValidationOptions,
	parsedResponse: ParsedOcspResponse,
	responder: OcspResponder,
	context: ResolvedOcspCallerVerification,
): Promise<ValidateOcspResponseFailureBranch | undefined> {
	const responderBinding = await validateOcspResponderIdBinding(
		parsedResponse.responderId,
		responder.kind === 'issuer' ? ocspKeyOf(responder.signer) : responder.certificate,
	);
	if (!responderBinding.ok) {
		return responderBinding;
	}
	if (responder.kind !== 'delegated') {
		return undefined;
	}
	if (!responder.path.ok) {
		return responder.path;
	}
	const responderFailure = await validateDelegatedOcspResponder(
		input,
		responder.path.issuer,
		responder.certificate,
		{ ...context, issuerWorkingKey: responder.path.issuerWorkingKey },
	);
	if (responderFailure !== undefined) return responderFailure;
	for (const link of responder.path.caCertificates) {
		const revocation = await checkDelegatedResponderRevocation(
			link.certificate,
			link.issuer,
			input,
			{
				...context,
				issuerWorkingKey: link.issuerWorkingKey,
			},
		);
		if (!revocation.ok) return revocation;
	}
	return undefined;
}

/**
 * Whether `signer` is the issuer itself: the issuer certificate, or a
 * certificate carrying the bare trust anchor's name and key.
 */
function isOcspIssuer(signer: ParsedCertificate, issuer: ResolvedOcspKey): boolean {
	if (issuer.kind === 'certificate') {
		return isSameOcspCertificate(signer, issuer.certificate);
	}
	return carriesTrustAnchorKey(signer, issuer.trustAnchor);
}

/**
 * Validates a delegated responder's certification path below `issuer`, which
 * starts from the issuer's working key (RFC 5280 §6.1.4 (e)), and returns the
 * parameters that path gives the responder's key.
 */
async function validateDelegatedResponderPath(
	input: OcspValidationOptions,
	parsedResponse: ParsedOcspResponse,
	issuer: ResolvedOcspKey,
	signer: ParsedCertificate,
	context: ResolvedOcspCallerVerification,
): Promise<DelegatedResponderPath> {
	const issuerWorkingKey = context.issuerWorkingKey;
	const allowChainedResponderCertificate = input.allowChainedResponderCertificate === true;
	if (
		!allowChainedResponderCertificate &&
		!isDirectlyIssuedByOcspIssuer(signer, ocspKeyOf(issuer))
	) {
		return validateOcspResponseFailureResult(
			'responder_chain_invalid',
			'Delegated OCSP responder must be directly issued by issuer certificate',
		);
	}
	const chain = await verifyCertificateChain({
		leaf: signer.der,
		intermediates: allowChainedResponderCertificate
			? buildOcspResponderIntermediates(
					parsedResponse.certificates,
					signer,
					ocspCertificateOf(issuer),
				)
			: [],
		...delegatedPathStart(issuer, issuerWorkingKey),
		...(input.at !== undefined ? { at: input.at } : {}),
		...(input.signatureVerifiers !== undefined && {
			signatureVerifiers: input.signatureVerifiers,
		}),
		...(context.distrustedSpkiSha256 !== undefined && {
			distrustedSpkiSha256: context.distrustedSpkiSha256,
		}),
	});
	if (!chain.ok) {
		return validateOcspResponseFailureResult(
			'responder_chain_invalid',
			'OCSP responder certificate chain does not validate',
		);
	}
	const [responderLink, ...caCertificates] = responderPathLinks(
		chain.value,
		issuer,
		issuerWorkingKey,
	);
	return {
		ok: true,
		parametersDer: pathWorkingKey(chain.value, 0).parametersDer,
		issuer: responderLink?.issuer ?? issuer,
		issuerWorkingKey: responderLink?.issuerWorkingKey ?? issuerWorkingKey,
		caCertificates,
	};
}

/**
 * Each certificate of a delegated responder's validated path below the OCSP
 * issuer, with the next certificate as its issuer and the OCSP issuer above
 * the last.
 */
function responderPathLinks(
	path: CandidatePath,
	issuer: ResolvedOcspKey,
	issuerWorkingKey: WorkingPublicKey,
): readonly ResponderPathLink[] {
	const below = path.anchorCertificateInChain ? path.chain.slice(0, -1) : path.chain;
	return below.map((certificate, index) => {
		const next = path.chain[index + 1];
		return next === undefined
			? { certificate, issuer, issuerWorkingKey }
			: {
					certificate,
					issuer: { kind: 'certificate', certificate: next },
					issuerWorkingKey: pathWorkingKey(path, index + 1),
				};
	});
}

/**
 * Where a delegated responder's path starts: the issuer certificate as root,
 * or trust anchor information carrying the issuer's working key when the
 * issuer inherits its parameters or is a bare anchor.
 */
function delegatedPathStart(
	issuer: ResolvedOcspKey,
	issuerWorkingKey: WorkingPublicKey,
):
	| { readonly roots: readonly Uint8Array[] }
	| { readonly roots: readonly Uint8Array[]; readonly trustAnchors: readonly TrustAnchor[] } {
	if (issuer.kind === 'trust_anchor') {
		return { roots: [], trustAnchors: [issuer.trustAnchor] };
	}
	const own = certificateWorkingKey(issuer.certificate).parametersDer;
	const working = issuerWorkingKey.parametersDer;
	if (working === undefined || (own !== undefined && sameDer(own, working))) {
		return { roots: [issuer.certificate.der] };
	}
	return {
		roots: [],
		trustAnchors: [withWorkingParameters(trustAnchorFromCertificate(issuer.certificate), working)],
	};
}

function sameDer(left: Uint8Array, right: Uint8Array): boolean {
	return left.length === right.length && left.every((byte, index) => byte === right[index]);
}

/** The ocspSigning and revocation checks on a delegated responder whose path validated. */
async function validateDelegatedOcspResponder(
	input: OcspValidationOptions,
	issuer: ResolvedOcspKey,
	signer: ParsedCertificate,
	context: ResolvedOcspCallerVerification,
): Promise<ValidateOcspResponseFailureBranch | undefined> {
	if (signer.extendedKeyUsage === undefined || !signer.extendedKeyUsage.includes('ocspSigning')) {
		return validateOcspResponseFailureResult(
			'ocsp_signing_missing',
			'Delegated OCSP responder lacks ocspSigning EKU',
		);
	}
	const responderRevocation = await checkDelegatedResponderRevocation(
		signer,
		issuer,
		input,
		context,
	);
	return responderRevocation.ok ? undefined : responderRevocation;
}

interface OcspFreshnessContext {
	readonly at: Date;
	readonly skew: number;
	readonly profile: NonNullable<ValidateOcspResponseInput['profile']>;
}

/** Checks response-level and per-certificate OCSP timestamps against the validation time. */
async function validateOcspResponseFreshness(
	parsedResponse: ParsedOcspResponse,
	issuer: OcspIssuerKey,
	context: OcspFreshnessContext,
): Promise<ValidateOcspResponseFailureBranch | undefined> {
	if (
		parsedResponse.producedAt !== undefined &&
		parsedResponse.producedAt.getTime() - context.skew > context.at.getTime()
	) {
		return validateOcspResponseFailureResult(
			'stale_response',
			'OCSP response producedAt is later than requested time',
		);
	}
	for (const response of parsedResponse.responses ?? []) {
		const responseFreshness = await validateOcspSingleResponseFreshness(
			response,
			parsedResponse.producedAt,
			issuer,
			context,
		);
		if (responseFreshness !== undefined) return responseFreshness;
	}
	return undefined;
}

async function validateOcspSingleResponseFreshness(
	response: ParsedOcspSingleResponse,
	producedAt: Date | undefined,
	issuer: OcspIssuerKey,
	context: OcspFreshnessContext,
): Promise<ValidateOcspResponseFailureBranch | undefined> {
	let expected: ParsedOcspCertId;
	try {
		expected = await buildParsedOcspCertId(
			response.certId.hashAlgorithmOid,
			issuer,
			response.certId.serialNumberHex,
		);
	} catch {
		return validateOcspResponseFailureResult(
			'signature_invalid',
			'OCSP response CertID hash algorithm is unsupported',
		);
	}
	if (
		response.certId.issuerNameHashHex !== expected.issuerNameHashHex ||
		response.certId.issuerKeyHashHex !== expected.issuerKeyHashHex
	) {
		return validateOcspResponseFailureResult(
			'issuer_mismatch',
			'OCSP response certId does not match issuer certificate',
		);
	}
	return validateOcspSingleResponseTimes(response, producedAt, context);
}

function validateOcspSingleResponseTimes(
	response: ParsedOcspSingleResponse,
	producedAt: Date | undefined,
	{ at, skew, profile }: OcspFreshnessContext,
): ValidateOcspResponseFailureBranch | undefined {
	if (profile === 'rfc9919' && response.nextUpdate === undefined) {
		return validateOcspResponseFailureResult(
			'next_update_missing',
			'OCSP response omits nextUpdate, which the RFC 9919 profile requires',
		);
	}
	if (
		response.thisUpdate.getTime() - skew > at.getTime() ||
		(response.nextUpdate !== undefined && response.nextUpdate.getTime() + skew < at.getTime())
	) {
		return validateOcspResponseFailureResult(
			'stale_response',
			'OCSP response is not valid at requested time',
		);
	}
	if (
		producedAt !== undefined &&
		response.nextUpdate !== undefined &&
		producedAt.getTime() - skew > response.nextUpdate.getTime()
	) {
		return validateOcspResponseFailureResult(
			'stale_response',
			'OCSP response producedAt is later than nextUpdate',
		);
	}
	return undefined;
}

function validateOcspRequestCoverage(
	requestSource: OcspRequestSource,
	parsedResponse: ParsedOcspResponse,
): ValidateOcspResponseFailureBranch | undefined {
	let request: ParsedOcspRequest;
	try {
		request = normalizeOcspRequest(requestSource);
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? validateOcspResponseFailureResult('malformed', 'OCSP request input is malformed')
			: validateOcspResponseFailureResult(refusal.code, refusal.message);
	}
	if (request.nonce !== undefined && request.nonce !== parsedResponse.nonce) {
		return validateOcspResponseFailureResult(
			'nonce_mismatch',
			'OCSP response nonce does not match request nonce',
		);
	}
	const requestIds = new Set(request.requests.map((entry) => serializeCertId(entry)));
	const responseIds = new Set(
		(parsedResponse.responses ?? []).map((response) => serializeCertId(response.certId)),
	);
	return validateOcspRequestIdCoverage(requestIds, responseIds, parsedResponse.responses ?? []);
}

function validateOcspRequestIdCoverage(
	requestIds: ReadonlySet<string>,
	responseIds: ReadonlySet<string>,
	responses: readonly ParsedOcspSingleResponse[],
): ValidateOcspResponseFailureBranch | undefined {
	for (const response of responses) {
		if (!requestIds.has(serializeCertId(response.certId))) {
			return validateOcspResponseFailureResult(
				'request_mismatch',
				'OCSP response includes a certId not present in request',
			);
		}
	}
	for (const requestId of requestIds) {
		if (!responseIds.has(requestId)) {
			return validateOcspResponseFailureResult(
				'request_mismatch',
				'OCSP response does not cover every requested certId',
			);
		}
	}
	return undefined;
}

/** Builds a `VerifyOcspResponseSignatureFailureResult`. */
function verifyOcspResponseFailureResult(
	code: 'signature_invalid' | DecodeFailureCode,
	message: string,
): ErrorResult<
	'signature_invalid' | DecodeFailureCode,
	Record<never, never>,
	VerifyOcspResponseSignatureFailure
> {
	return failureResult(code, message);
}

/** Builds a `ValidateOcspResponseFailureResult`. */
function validateOcspResponseFailureResult(
	code: ValidateOcspResponseErrorCode,
	message: string,
): ErrorResult<ValidateOcspResponseErrorCode, Record<never, never>, ValidateOcspResponseFailure> {
	return failureResult(code, message);
}

/**
 * Reports whether a certificate carries the `id-pkix-ocsp-nocheck` extension
 * (RFC 6960 §4.2.2.2.1) — the CA's assertion that relying parties may trust
 * this OCSP responder certificate for its lifetime without revocation checks.
 * An extension whose value is not the NULL that §4.2.2.2.1 requires does not count.
 */
export function hasOcspNoCheckExtension(certificate: OcspCertificateSource): boolean {
	return carriesOcspNoCheck(normalizeCertificate(certificate));
}

/**
 * The extension that exempts a certificate from revocation checking (RFC 9608
 * §4): `'no_rev_avail'` for noRevAvail (RFC 9608 §2) or `'ocsp_nocheck'` for
 * id-pkix-ocsp-nocheck.
 */
export type RevocationSkipReason = 'no_rev_avail' | 'ocsp_nocheck';

/** The RFC 9608 §4 exemption a certificate parsed from its signed DER carries. */
export function revocationSkipReasonOf(
	certificate: ParsedCertificate,
): RevocationSkipReason | undefined {
	if (certificate.noRevAvail === true) return 'no_rev_avail';
	return carriesOcspNoCheck(certificate) ? 'ocsp_nocheck' : undefined;
}

/** Whether a parsed certificate carries `id-pkix-ocsp-nocheck` with its NULL value. */
export function carriesOcspNoCheck(certificate: ParsedCertificate): boolean {
	return certificate.extensions.some(
		(extension) => extension.oid === OIDS.ocspNoCheck && extension.valueHex === '0500',
	);
}

/** The CRLs among `sources` that parse, split into complete and delta CRLs. */
function partitionResponderCrls(sources: readonly CrlSource[]): {
	readonly complete: readonly ParsedCertificateRevocationList[];
	readonly delta: readonly ParsedCertificateRevocationList[];
} {
	const complete: ParsedCertificateRevocationList[] = [];
	const delta: ParsedCertificateRevocationList[] = [];
	for (const source of sources) {
		let crl: ParsedCertificateRevocationList;
		try {
			crl = normalizeCrl(source);
		} catch {
			continue; // Unusable evidence — try remaining CRLs
		}
		(crl.baseCrlNumber === undefined ? complete : delta).push(crl);
	}
	return { complete: distinctSignedCrls(complete), delta: distinctSignedCrls(delta) };
}

function responderCrlCheck(input: OcspValidationOptions): CrlCheckOptions {
	return {
		at: input.at ?? new Date(),
		...(input.responderRevocationCrlMaxAgeMs === undefined
			? {}
			: { maxAgeMs: input.responderRevocationCrlMaxAgeMs }),
		...(input.clockSkewMs === undefined ? {} : { clockSkewMs: input.clockSkewMs }),
		...(input.responderRevocationUnrecognizedReasonCode === undefined
			? {}
			: { unrecognizedReasonCode: input.responderRevocationUnrecognizedReasonCode }),
		...(input.responderRevocationUnreadSupersededDeltaCrls === undefined
			? {}
			: { unreadSupersededDeltaCrls: input.responderRevocationUnreadSupersededDeltaCrls }),
	};
}

/** The responder revocation outcome that `policy` and the responder's own extensions settle before any CRL is read. */
function responderRevocationSettledWithoutCrls(
	signer: ParsedCertificate,
	policy: OcspResponderRevocationPolicy,
): { readonly ok: true } | ReturnType<typeof validateOcspResponseFailureResult> | undefined {
	if (policy === 'skip') {
		return { ok: true };
	}
	const skipReason = revocationSkipReasonOf(signer);
	if (skipReason === 'no_rev_avail') {
		return policy === 'require-evidence'
			? validateOcspResponseFailureResult(
					'responder_revocation_unknown',
					'Delegated OCSP responder carries noRevAvail, which no CRL lists',
				)
			: { ok: true };
	}
	return skipReason === 'ocsp_nocheck' && policy !== 'require-evidence' ? { ok: true } : undefined;
}

/**
 * Applies the delegated-responder revocation policy (RFC 6960 §4.2.2.2.1).
 * See {@linkcode OcspResponderRevocationPolicy} for the policy semantics.
 */
async function checkDelegatedResponderRevocation(
	signer: ParsedCertificate,
	issuer: ResolvedOcspKey,
	input: OcspValidationOptions,
	context: ResolvedOcspCallerVerification,
): Promise<{ readonly ok: true } | ReturnType<typeof validateOcspResponseFailureResult>> {
	const policy = input.responderRevocationPolicy ?? 'nocheck-or-evidence';
	const settled = responderRevocationSettledWithoutCrls(signer, policy);
	if (settled !== undefined) {
		return settled;
	}
	const crlCheck = responderCrlCheck(input);
	const verification = {
		verifiers: context.verifiers,
		workingParameters: { parametersDer: context.issuerWorkingKey.parametersDer },
	};
	const crls = partitionResponderCrls(input.responderRevocationCrls ?? []);
	const coveredReasons = new Set<string>();
	let sawUnrecognizedReason = false;
	let sawUnsettledDelta = false;
	for (const crl of crls.complete) {
		const outcome = await checkCertificateRevocationAgainstCrlsBy(
			signer,
			crl,
			crls.delta,
			issuer,
			crlCheck,
			verification,
			[context.deltaBudget],
		);
		if (outcome.kind === 'unsettled') {
			sawUnsettledDelta = true;
			continue;
		}
		const result = outcome.result;
		if (!result.ok) {
			sawUnrecognizedReason ||= result.code === 'reason_code_unrecognized';
			continue; // CRL does not apply to the responder certificate
		}
		if (result.value.status === 'revoked') {
			return validateOcspResponseFailureResult(
				'responder_revoked',
				'Delegated OCSP responder certificate is revoked',
			);
		}
		for (const reason of result.value.coveredReasons) {
			coveredReasons.add(reason);
		}
	}
	if (sawUnrecognizedReason) {
		return validateOcspResponseFailureResult(
			'responder_revocation_unknown',
			'Delegated OCSP responder carries an unrecognized CRL reason code',
		);
	}
	if (sawUnsettledDelta) {
		return validateOcspResponseFailureResult(
			'responder_revocation_unknown',
			'A delta CRL for the delegated OCSP responder could not settle its status',
		);
	}
	// A definitive good requires every revocation reason to be covered; a single
	// reason-scoped CRL does not prove the responder unrevoked.
	if (
		coversAllDistributionPointReasons(coveredReasons) ||
		(policy === 'honor-nocheck' && !hasCriticalCrlDistributionPoints(signer))
	) {
		return { ok: true };
	}
	return validateOcspResponseFailureResult(
		'responder_revocation_unknown',
		'Delegated OCSP responder revocation status could not be established',
	);
}

function hasCriticalCrlDistributionPoints(certificate: ParsedCertificate): boolean {
	return certificate.extensions.some(
		(extension) => extension.oid === OIDS.cRLDistributionPoints && extension.critical,
	);
}

/** Accepts PEM, DER, or already-parsed OCSP response and returns a parsed response. */
function normalizeOcspResponse(
	response: string | Uint8Array | ParsedOcspResponse,
): ParsedOcspResponse {
	if (typeof response === 'string') {
		return parseOcspResponsePemOrThrow(response);
	}
	if (response instanceof Uint8Array) {
		return parseOcspResponseDerOrThrow(response);
	}
	if (hasReparseableOcspResponseShape(response)) {
		return parseOcspResponseDerOrThrow(new Uint8Array(response.der));
	}
	throw new Error('OCSP response input is malformed');
}

/** Accepts PEM, DER, or already-parsed OCSP request and returns a parsed request. */
function normalizeOcspRequest(request: OcspRequestSource): ParsedOcspRequest {
	if (typeof request === 'string') {
		return parseOcspRequestPemOrThrow(request);
	}
	if (request instanceof Uint8Array) {
		return parseOcspRequestDerOrThrow(request);
	}
	if (hasReparseableOcspRequestShape(request)) {
		return parseOcspRequestDerOrThrow(new Uint8Array(request.der));
	}
	throw new Error('OCSP request input is malformed');
}

function parseSignedOcspResponseData(responseDataDer: Uint8Array): {
	readonly responderId: ParsedOcspResponderId;
	readonly producedAt: Date;
	readonly responses: readonly ParsedOcspSingleResponse[];
	readonly nonce?: string;
} {
	const responseDataChildren = readSequenceChildren(responseDataDer);
	if (responseDataChildren.length < 3 || responseDataChildren.length > 5) {
		throw new Error('Malformed OCSP responseData');
	}
	let index = 0;
	if (responseDataChildren[index]?.tag === 0xa0) {
		const versionWrapper = requireElement(responseDataChildren[index], 'version');
		const versionFields = childrenOf(responseDataDer, versionWrapper);
		const versionElement = requireElement(versionFields[0], 'version');
		if (versionFields.length !== 1 || versionElement.tag !== 0x02) {
			throw new Error('version must use INTEGER');
		}
		if (decodeNonNegativeIntegerNumber(versionElement.value, 'OCSP response version') !== 0) {
			throw new Error('Unsupported OCSP response version');
		}
		index += 1;
	}
	const responderIdElement = requireElement(responseDataChildren[index], 'responderID');
	const responderId = parseOcspResponderId(responseDataDer, responderIdElement);
	index += 1;
	const producedAtElement = requireElement(responseDataChildren[index], 'producedAt');
	const responsesElement = requireElement(responseDataChildren[index + 1], 'responses');
	if (responsesElement.tag !== 0x30) {
		throw new Error('responses must use SEQUENCE');
	}
	if (childrenOf(responseDataDer, responsesElement).length === 0) {
		throw new Error('responses must not be empty');
	}
	const responseExtensions = responseDataChildren[index + 2];
	if (responseExtensions !== undefined && responseExtensions.tag !== 0xa1) {
		throw new Error('Malformed OCSP responseData');
	}
	if (responseDataChildren.length !== index + 2 + (responseExtensions === undefined ? 0 : 1)) {
		throw new Error('Malformed OCSP responseData');
	}
	const nonce =
		responseExtensions === undefined
			? undefined
			: parseOcspNonceFromExtensions(responseDataDer, responseExtensions);
	const parsedResponses = childrenOf(responseDataDer, responsesElement).map((singleResponse) =>
		parseSingleResponse(responseDataDer, singleResponse),
	);
	assertUniqueOcspResponseCertIds(parsedResponses);
	return {
		responderId,
		producedAt: parseTime(producedAtElement),
		responses: parsedResponses,
		...(nonce === undefined ? {} : { nonce }),
	};
}

/** Searches embedded certificates for one whose subject or key hash matches the responder ID. */
async function findMatchingOcspResponderCertificate(
	certificates: readonly ParsedCertificate[] | undefined,
	responderId: ParsedOcspResponderId | undefined,
): Promise<ParsedCertificate | undefined> {
	if (certificates === undefined || responderId === undefined) {
		return undefined;
	}
	for (const certificate of certificates) {
		if (await matchesOcspResponderId(responderId, certificate)) {
			return certificate;
		}
	}
	return undefined;
}

/** Verifies that the signer certificate matches the response's responder ID (byName or byKeyHash). */
async function validateOcspResponderIdBinding(
	responderId: ParsedOcspResponderId | undefined,
	signer: OcspIssuerKey,
): Promise<Extract<ValidateOcspResponseResult, { readonly ok: false }> | { readonly ok: true }> {
	if (responderId === undefined) {
		return { ok: true };
	}
	if (await matchesOcspResponderId(responderId, signer)) {
		return { ok: true };
	}
	return responderId.type === 'byName'
		? validateOcspResponseFailureResult(
				'responder_id_mismatch',
				'OCSP responder certificate subject does not match responderID byName',
			)
		: validateOcspResponseFailureResult(
				'responder_id_mismatch',
				'OCSP responder certificate public key does not match responderID byKeyHash',
			);
}

/** Returns `true` if the certificate matches the responder ID (subject name or key hash). */
async function matchesOcspResponderId(
	responderId: ParsedOcspResponderId,
	certificate: OcspIssuerKey,
): Promise<boolean> {
	if (responderId.type === 'byName') {
		return compareOcspResponderNames(responderId.name, certificate.subject);
	}
	const certificateKeyHashHex = toHex(
		await digestBytes('SHA-1', extractSubjectPublicKeyBytes(certificate.subjectPublicKeyInfoDer)),
	);
	return certificateKeyHashHex === responderId.keyHashHex;
}

/** Identity check — same serial, issuer, subject, and SPKI. */
function isSameOcspCertificate(left: ParsedCertificate, right: ParsedCertificate): boolean {
	return (
		left.serialNumberHex === right.serialNumberHex &&
		compareDistinguishedNames(left.issuer, right.issuer) &&
		compareDistinguishedNames(left.subject, right.subject) &&
		left.subjectPublicKeyInfoDer.length === right.subjectPublicKeyInfoDer.length &&
		left.subjectPublicKeyInfoDer.every(
			(byte, index) => byte === right.subjectPublicKeyInfoDer[index],
		)
	);
}

/** Returns `true` if `signer` was directly issued by `issuer` (name + AKI match). */
function isDirectlyIssuedByOcspIssuer(signer: ParsedCertificate, issuer: OcspIssuerKey): boolean {
	if (!compareDistinguishedNames(signer.issuer, issuer.subject)) {
		return false;
	}
	if (
		signer.authorityKeyIdentifier !== undefined &&
		issuer.subjectKeyIdentifier !== undefined &&
		signer.authorityKeyIdentifier !== issuer.subjectKeyIdentifier
	) {
		return false;
	}
	return true;
}

/** Filters embedded certificates to produce an intermediate chain (excluding signer and issuer). */
function buildOcspResponderIntermediates(
	certificates: readonly ParsedCertificate[] | undefined,
	signer: ParsedCertificate,
	issuer: ParsedCertificate | undefined,
): readonly Uint8Array[] {
	if (certificates === undefined) {
		return [];
	}
	const intermediates: Uint8Array[] = [];
	for (const certificate of certificates) {
		if (
			isSameOcspCertificate(certificate, signer) ||
			(issuer !== undefined && isSameOcspCertificate(certificate, issuer))
		) {
			continue;
		}
		intermediates.push(certificate.der);
	}
	return intermediates;
}

/** DER-encodes a CertID SEQUENCE (hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber). */
async function encodeOcspCertId(
	certificate: ParsedCertificate,
	issuer: ParsedCertificate,
	hashAlgorithm: OcspHashAlgorithm,
): Promise<Uint8Array> {
	const hashAlgorithmOid =
		hashAlgorithm === 'SHA-1' ? DIGESTS['SHA-1'].oid : DIGESTS['SHA-256'].oid;
	const parsed = await buildParsedOcspCertId(hashAlgorithmOid, issuer, certificate.serialNumberHex);
	return sequence([
		sequence([objectIdentifier(hashAlgorithmOid), nullValue()]),
		octetString(hexToBytes(parsed.issuerNameHashHex)),
		octetString(hexToBytes(parsed.issuerKeyHashHex)),
		integer(hexToBytes(parsed.serialNumberHex)),
	]);
}

/** Computes issuer name/key hashes for a CertID given the hash algorithm OID and issuer certificate. */
async function buildParsedOcspCertId(
	hashAlgorithmOid: string,
	issuer: OcspIssuerKey,
	serialNumberHex: string,
): Promise<ParsedOcspCertId> {
	const hashAlgorithm = ocspHashAlgorithmFromOid(hashAlgorithmOid);
	return {
		hashAlgorithmOid,
		hashAlgorithmName: describeHashAlgorithm(hashAlgorithmOid),
		issuerNameHashHex: toHex(await digestBytes(hashAlgorithm, hexToBytes(issuer.subject.derHex))),
		issuerKeyHashHex: toHex(
			await digestBytes(
				hashAlgorithm,
				extractSubjectPublicKeyBytes(issuer.subjectPublicKeyInfoDer),
			),
		),
		serialNumberHex,
	};
}

/** Hashes `bytes` with the given WebCrypto algorithm name. */
async function digestBytes(algorithm: OcspHashAlgorithm, bytes: Uint8Array): Promise<Uint8Array> {
	return new Uint8Array(await getCrypto().subtle.digest(algorithm, toArrayBuffer(bytes)));
}

/** DER-encodes a SingleResponse (certId, certStatus, thisUpdate, optional nextUpdate). */
async function encodeSingleResponse(
	certificate: ParsedCertificate,
	issuer: ParsedCertificate,
	input: CreateOcspSingleResponseInput,
	hashAlgorithm: OcspHashAlgorithm,
): Promise<Uint8Array> {
	const certId = await encodeOcspCertId(certificate, issuer, hashAlgorithm);
	const certStatus = encodeOcspCertStatus(input);
	return sequence([
		certId,
		certStatus,
		generalizedTime(input.thisUpdate ?? new Date()),
		...(input.nextUpdate === undefined
			? []
			: [explicitContext(0, generalizedTime(input.nextUpdate))]),
	]);
}

/** DER-encodes the CertStatus CHOICE (good [0], revoked [1], unknown [2]). */
function encodeOcspCertStatus(input: CreateOcspSingleResponseInput): Uint8Array {
	switch (input.certStatus) {
		case 'good':
			return tlv(0x80, new Uint8Array());
		case 'unknown':
			return tlv(0x82, new Uint8Array());
		case 'revoked': {
			const revokedFields: Uint8Array[] = [
				generalizedTime(input.revokedAt ?? input.thisUpdate ?? new Date()),
			];
			if (input.revocationReasonCode !== undefined) {
				revokedFields.push(explicitContext(0, enumeratedFromNumber(input.revocationReasonCode)));
			}
			return tlv(0xa1, concatBytes(revokedFields));
		}
		default: {
			const _exhaustive: never = input;
			throw new Error(`Unhandled CertStatus type: ${String(_exhaustive)}`);
		}
	}
}

/** Accepts PEM, DER, or already-parsed certificate and returns a parsed certificate. */
function normalizeCertificate(source: OcspCertificateSource): ParsedCertificate {
	if (hasParsedCertificateShape(source)) {
		return parseCertificateDerOrThrow(new Uint8Array(source.der));
	}
	return parseCertificateFromSource(source);
}

/** Type guard: distinguishes a `ParsedCertificate` from raw `Uint8Array`. */
function hasParsedCertificateShape(value: OcspCertificateSource): value is ParsedCertificate {
	return typeof value !== 'string' && 'subjectPublicKeyInfoDer' in value;
}

/** Decodes a DER-encoded CertID SEQUENCE into a {@linkcode ParsedOcspCertId}. */
function parseOcspCertId(der: Uint8Array): ParsedOcspCertId {
	const root = readRootElement(der, { maxDepth: DEFAULT_MAX_DER_DEPTH });
	if (root.tag !== 0x30) {
		throw new Error('CertID must use SEQUENCE');
	}
	const children = childrenOf(der, root);
	if (children.length !== 4) {
		throw new Error(
			'CertID must contain hashAlgorithm, issuerNameHash, issuerKeyHash, and serialNumber',
		);
	}
	const hashAlgorithm = requireElement(children[0], 'hashAlgorithm');
	if (hashAlgorithm.tag !== 0x30) {
		throw new Error('hashAlgorithm must use SEQUENCE');
	}
	const algorithmChildren = childrenOf(der, hashAlgorithm);
	if (algorithmChildren.length < 1 || algorithmChildren.length > 2) {
		throw new Error('Malformed hashAlgorithm');
	}
	const algorithmOid = requireElement(algorithmChildren[0], 'hashAlgorithm OID');
	const hashAlgorithmOid = decodeObjectIdentifier(algorithmOid.value);
	if (requireElement(children[1], 'issuerNameHash').tag !== 0x04) {
		throw new Error('issuerNameHash must use OCTET STRING');
	}
	if (requireElement(children[2], 'issuerKeyHash').tag !== 0x04) {
		throw new Error('issuerKeyHash must use OCTET STRING');
	}
	const serialNumber = requireElement(children[3], 'serialNumber');
	if (serialNumber.tag !== 0x02) {
		throw new Error('serialNumber must use INTEGER');
	}
	return {
		hashAlgorithmOid,
		hashAlgorithmName: describeHashAlgorithm(hashAlgorithmOid),
		issuerNameHashHex: toHex(requireElement(children[1], 'issuerNameHash').value),
		issuerKeyHashHex: toHex(requireElement(children[2], 'issuerKeyHash').value),
		serialNumberHex: toHex(serialNumber.value),
	};
}

/** Decodes a SingleResponse from its ASN.1 element within the ResponseData. */
function parseSingleResponse(source: Uint8Array, element: DerElement): ParsedOcspSingleResponse {
	const children = childrenOf(source, element);
	if (children.length < 3 || children.length > 5) {
		throw new Error('Malformed OCSP SingleResponse');
	}
	const certId = requireElement(children[0], 'certId');
	const certStatus = requireElement(children[1], 'certStatus');
	const thisUpdate = requireElement(children[2], 'thisUpdate');
	let cursor = 3;
	const nextUpdateElement = children[cursor]?.tag === 0xa0 ? children[cursor] : undefined;
	if (nextUpdateElement !== undefined) {
		validateOcspSingleResponseNextUpdate(source, nextUpdateElement);
		cursor += 1;
	}
	const singleExtensions = children[cursor];
	if (singleExtensions !== undefined && singleExtensions.tag !== 0xa1) {
		throw new Error('Malformed OCSP SingleResponse');
	}
	if (children.length !== cursor + (singleExtensions === undefined ? 0 : 1)) {
		throw new Error('Malformed OCSP SingleResponse');
	}
	return {
		certId: parseOcspCertId(source.slice(certId.start - certId.headerLength, certId.end)),
		thisUpdate: parseTime(thisUpdate),
		...parseOcspSingleResponseNextUpdate(source, nextUpdateElement),
		...parseOcspCertStatusFields(source, certStatus),
	};
}

function parseOcspSingleResponseNextUpdate(
	source: Uint8Array,
	nextUpdateElement: DerElement | undefined,
): { readonly nextUpdate?: Date } {
	return nextUpdateElement === undefined
		? {}
		: {
				nextUpdate: parseTime(
					requireElement(childrenOf(source, nextUpdateElement)[0], 'nextUpdate'),
				),
			};
}

function parseOcspCertStatusFields(
	source: Uint8Array,
	certStatus: DerElement,
): ParsedOcspCertStatus {
	if (certStatus.tag === 0x80) {
		if (certStatus.value.length !== 0) {
			throw new Error('OCSP good certStatus must be empty');
		}
		return { certStatus: 'good' };
	}
	if (certStatus.tag === 0x82) {
		if (certStatus.value.length !== 0) {
			throw new Error('OCSP unknown certStatus must be empty');
		}
		return { certStatus: 'unknown' };
	}
	if (certStatus.tag !== 0xa1) {
		throw new Error(`Unsupported OCSP certStatus tag: ${String(certStatus.tag)}`);
	}
	const revokedInfo = childrenOf(source, certStatus);
	if (revokedInfo.length < 1 || revokedInfo.length > 2) {
		throw new Error('Malformed OCSP revoked certStatus');
	}
	return {
		certStatus: 'revoked',
		revokedAt: parseTime(requireElement(revokedInfo[0], 'revocationTime')),
		...parseOcspRevocationReason(source, revokedInfo[1]),
	};
}

function parseOcspRevocationReason(
	source: Uint8Array,
	reason: DerElement | undefined,
): { readonly revocationReasonCode?: bigint } {
	if (reason === undefined) {
		return {};
	}
	if (reason.tag !== 0xa0) {
		throw new Error('Malformed OCSP revoked certStatus');
	}
	const reasonChildren = childrenOf(source, reason);
	const enumerated = requireElement(reasonChildren[0], 'revocationReason');
	if (reasonChildren.length !== 1 || enumerated.tag !== 0x0a) {
		throw new Error('revocationReason must use ENUMERATED');
	}
	return {
		revocationReasonCode: decodeNonNegativeIntegerBigInt(enumerated.value, 'OCSP revocationReason'),
	};
}

/** Decodes a ResponderID from its context-tagged ASN.1 element (byName [1] or byKeyHash [2]). */
function parseOcspResponderId(source: Uint8Array, element: DerElement): ParsedOcspResponderId {
	switch (element.tag) {
		case 0xa2: {
			const inner = childrenOf(source, element);
			if (inner.length !== 1) {
				throw new Error('ResponderID byKey must wrap exactly one OCTET STRING');
			}
			const keyHash = requireElement(inner[0], 'ResponderID byKey');
			if (keyHash.tag !== 0x04) {
				throw new Error('ResponderID byKey must wrap an OCTET STRING');
			}
			// KeyHash is the SHA-1 hash of the responder's public key (RFC 6960 §4.2.1).
			if (keyHash.value.length !== DIGESTS['SHA-1'].bytes) {
				throw new Error('ResponderID byKey must be a 20-byte SHA-1 KeyHash');
			}
			return { type: 'byKeyHash', keyHashHex: toHex(keyHash.value) };
		}
		case 0xa1:
			if (childrenOf(source, element).length !== 1) {
				throw new Error('ResponderID byName must wrap exactly one Name');
			}
			return {
				type: 'byName',
				name: parseResponderName(
					source,
					requireElement(childrenOf(source, element)[0], 'ResponderID byName'),
				),
			};
		default:
			throw new Error(`Unsupported OCSP responderID tag: ${String(element.tag)}`);
	}
}

/** Decodes a Name SEQUENCE from the ResponderID byName form. */
function parseResponderName(source: Uint8Array, element: DerElement): ParsedName {
	if (element.tag !== 0x30) {
		throw new Error('ResponderID byName must use Name SEQUENCE');
	}
	const rdns: ParsedRelativeDistinguishedName[] = [];
	const attributes: ParsedNameAttribute[] = [];
	const values: Partial<Record<NameFieldKey, string>> = {};
	for (const setElement of childrenOf(source, element)) {
		const rdn = parseResponderNameAttributeSet(source, setElement);
		rdns.push(rdn);
		for (const attribute of rdn.attributes) {
			attributes.push(attribute);
			if (attribute.key !== undefined && values[attribute.key] === undefined) {
				values[attribute.key] = attribute.value;
			}
		}
	}
	return {
		derHex: toHex(source.slice(element.start - element.headerLength, element.end)),
		rdns,
		attributes,
		values,
	};
}

/** Decodes one RDN SET from a responder name. */
function parseResponderNameAttributeSet(
	source: Uint8Array,
	setElement: DerElement,
): ParsedRelativeDistinguishedName {
	const attributes: ParsedNameAttribute[] = [];
	const values: Partial<Record<NameFieldKey, string>> = {};
	for (const attributeSequence of childrenOf(source, setElement)) {
		const parts = childrenOf(source, attributeSequence);
		const oid = decodeObjectIdentifier(requireElement(parts[0], 'name OID').value);
		const valueElement = requireElement(parts[1], 'name value');
		const key = responderNameKeyFromOid(oid);
		const value = decodeString(valueElement.tag, valueElement.value);
		const attribute: ParsedNameAttribute =
			key === undefined
				? { oid, valueTag: valueElement.tag, value }
				: { oid, key, valueTag: valueElement.tag, value };
		attributes.push(attribute);
		if (key !== undefined && values[key] === undefined) {
			values[key] = value;
		}
	}
	return {
		derHex: toHex(source.slice(setElement.start - setElement.headerLength, setElement.end)),
		attributes,
		values,
	};
}

/** RDN-by-RDN responder name comparison with RFC 4518 string prep. */
function compareOcspResponderNames(left: ParsedName, right: ParsedName): boolean {
	if (left.rdns.length !== right.rdns.length) {
		return false;
	}
	for (let index = 0; index < left.rdns.length; index += 1) {
		const leftRdn = left.rdns[index];
		const rightRdn = right.rdns[index];
		if (leftRdn === undefined || rightRdn === undefined) {
			return false;
		}
		if (!compareOcspRelativeDistinguishedNames(leftRdn, rightRdn)) {
			return false;
		}
	}
	return true;
}

/** Set-equality comparison for RDN attribute sets (order-independent). */
function compareOcspRelativeDistinguishedNames(
	left: ParsedRelativeDistinguishedName,
	right: ParsedRelativeDistinguishedName,
): boolean {
	if (left.attributes.length !== right.attributes.length) {
		return false;
	}
	const matched = Array.from({ length: right.attributes.length }, () => false);
	for (const leftAttribute of left.attributes) {
		let found = false;
		for (let index = 0; index < right.attributes.length; index += 1) {
			const rightAttribute = right.attributes[index];
			if (rightAttribute === undefined || matched[index]) {
				continue;
			}
			if (!compareOcspNameAttributeValue(leftAttribute, rightAttribute)) {
				continue;
			}
			matched[index] = true;
			found = true;
			break;
		}
		if (!found) {
			return false;
		}
	}
	return true;
}

/** Compares two name attributes with RFC 4518 string prep for directory-string types. */
function compareOcspNameAttributeValue(
	left: ParsedNameAttribute,
	right: ParsedNameAttribute,
): boolean {
	if (left.oid !== right.oid) {
		return false;
	}
	if (isOcspDirectoryStringTag(left.valueTag) && isOcspDirectoryStringTag(right.valueTag)) {
		const preparedLeft = prepareOcspNameCompareString(left.value);
		const preparedRight = prepareOcspNameCompareString(right.value);
		if (preparedLeft === undefined || preparedRight === undefined) {
			return false;
		}
		return preparedLeft === preparedRight;
	}
	return left.valueTag === right.valueTag && left.value === right.value;
}

/** Returns `true` for UTF8String (0x0c) and PrintableString (0x13). */
function isOcspDirectoryStringTag(tag: number): boolean {
	return tag === 0x0c || tag === 0x13;
}

/** NFKC-normalises, lowercases, trims, and collapses whitespace for RFC 4518 name comparison. */
function prepareOcspNameCompareString(value: string): string | undefined {
	const normalized = value.normalize('NFKC');
	if (/[^\P{Cc}\t\n\r]/u.test(normalized)) {
		return undefined;
	}
	return normalized.toLowerCase().trim().replace(/\s+/gu, ' ');
}

/** Maps a directory attribute type OID (X.520 `id-at` arc plus the legacy PKCS #9 emailAddress) to its friendly key name for responder name parsing. */
function responderNameKeyFromOid(oid: string): ParsedNameAttribute['key'] {
	switch (oid) {
		case OIDS.commonName:
			return 'commonName';
		case OIDS.surname:
			return 'surname';
		case OIDS.serialNumber:
			return 'serialNumber';
		case OIDS.countryName:
			return 'country';
		case OIDS.localityName:
			return 'locality';
		case OIDS.stateOrProvinceName:
			return 'state';
		case OIDS.streetAddress:
			return 'street';
		case OIDS.organizationName:
			return 'organization';
		case OIDS.organizationalUnitName:
			return 'organizationalUnit';
		case OIDS.title:
			return 'title';
		case OIDS.givenName:
			return 'givenName';
		case OIDS.emailAddress:
			return 'emailAddress';
		default:
			return undefined;
	}
}

/** Extracts the nonce value (as hex) from an OCSP extensions wrapper, if present. */
function parseOcspNonceFromExtensions(source: Uint8Array, element: DerElement): string | undefined {
	const extensionsChildren = childrenOf(source, element);
	const extensionsSequence = requireElement(extensionsChildren[0], 'extensions');
	if (extensionsChildren.length !== 1 || extensionsSequence.tag !== 0x30) {
		throw new Error('Malformed OCSP extensions');
	}
	const seenOids = new Set<string>();
	let nonce: string | undefined;
	for (const extension of childrenOf(source, extensionsSequence)) {
		const parts = childrenOf(source, extension);
		if (parts.length < 2 || parts.length > 3) {
			throw new Error('Malformed OCSP extension');
		}
		if (parts.length === 3 && parts[1]?.tag !== 0x01) {
			throw new Error('Malformed OCSP extension');
		}
		const oid = decodeObjectIdentifier(requireElement(parts[0], 'extension OID').value);
		if (seenOids.has(oid)) {
			throw new Error(`Duplicate OCSP extension OID: ${oid}`);
		}
		seenOids.add(oid);
		const extnValue = requireElement(parts[parts.length - 1], 'extnValue');
		if (extnValue.tag !== 0x04) {
			throw new Error('OCSP extension value must use OCTET STRING');
		}
		if (oid !== OIDS.ocspNonce) {
			continue;
		}
		const nonceElement = readRootElement(extnValue.value, { maxDepth: DEFAULT_MAX_DER_DEPTH });
		if (nonceElement.tag !== 0x04) {
			throw new Error('OCSP nonce extension value must use OCTET STRING');
		}
		nonce = toHex(nonceElement.value);
	}
	return nonce;
}

/** Decodes the optional `certs [0]` field from a BasicOCSPResponse. */
function parseEmbeddedCertificates(
	source: Uint8Array,
	element: DerElement,
): readonly ParsedCertificate[] {
	const certificates: ParsedCertificate[] = [];
	// certs [0] EXPLICIT SEQUENCE OF Certificate (RFC 6960 §4.2.1): the single
	// child of [0] is the SEQUENCE whose elements are the certificates.
	const sequenceElement = childrenOf(source, element)[0];
	if (sequenceElement === undefined || sequenceElement.tag !== 0x30) {
		throw new Error('Malformed BasicOCSPResponse certs');
	}
	let offset = sequenceElement.start;
	while (offset < sequenceElement.end) {
		const child = readElement(source, offset);
		certificates.push(parseCertificateDerOrThrow(source.slice(offset, child.end)));
		offset = child.end;
	}
	return certificates;
}

/** Extracts the raw public key bytes (without BIT STRING padding byte) from SPKI DER. */
function extractSubjectPublicKeyBytes(spkiDer: Uint8Array): Uint8Array {
	const top = childrenOf(spkiDer, readElement(spkiDer));
	const bitStringElement = requireElement(top[1], 'subjectPublicKey BIT STRING');
	if (bitStringElement.tag !== 0x03) {
		throw new Error('SPKI missing subjectPublicKey BIT STRING');
	}
	return bitStringElement.value.slice(1);
}

/** Maps an integer response-status code to its {@linkcode OcspResponseStatus} string. */
function ocspResponseStatusFromCode(code: number | undefined): OcspResponseStatus {
	switch (code) {
		case 0:
			return 'successful';
		case 1:
			return 'malformedRequest';
		case 2:
			return 'internalError';
		case 3:
			return 'tryLater';
		case 5:
			return 'sigRequired';
		case 6:
			return 'unauthorized';
		default:
			throw new Error(`Unsupported OCSP responseStatus value: ${String(code)}`);
	}
}

function hasReparseableOcspRequestShape(
	request: ParsedOcspRequest,
): request is ParsedOcspRequest & { readonly der: Uint8Array } {
	return 'der' in request && request.der instanceof Uint8Array;
}

function hasReparseableOcspResponseShape(
	response: ParsedOcspResponse,
): response is ParsedOcspResponse & { readonly der: Uint8Array } {
	return 'der' in response && response.der instanceof Uint8Array;
}

function assertUniqueOcspResponseCertIds(responses: readonly ParsedOcspSingleResponse[]): void {
	const seen = new Set<string>();
	for (const response of responses) {
		const key = serializeCertId(response.certId);
		if (seen.has(key)) {
			throw new Error('Duplicate OCSP response CertID');
		}
		seen.add(key);
	}
}

function hasDuplicateOcspResponseCertificateSerial(
	responses: readonly ParsedOcspSingleResponse[],
): boolean {
	const seen = new Set<string>();
	for (const response of responses) {
		const serial = normalizeHex(response.certId.serialNumberHex);
		if (seen.has(serial)) {
			return true;
		}
		seen.add(serial);
	}
	return false;
}

function validateOcspRequestorName(source: Uint8Array, element: DerElement): void {
	const children = childrenOf(source, element);
	const requestorName = requireElement(children[0], 'requestorName');
	if (children.length !== 1 || (requestorName.tag & 0xc0) !== 0x80) {
		throw new Error('requestorName must wrap exactly one GeneralName');
	}
}

function validateOcspOptionalSignature(source: Uint8Array, element: DerElement): void {
	const wrapperChildren = childrenOf(source, element);
	const signatureSequence = requireElement(wrapperChildren[0], 'optionalSignature');
	if (wrapperChildren.length !== 1 || signatureSequence.tag !== 0x30) {
		throw new Error('optionalSignature must wrap exactly one Signature');
	}
	const signatureChildren = childrenOf(source, signatureSequence);
	if (
		signatureChildren.length < 2 ||
		signatureChildren.length > 3 ||
		signatureChildren[0]?.tag !== 0x30 ||
		(signatureChildren[2] !== undefined && signatureChildren[2]?.tag !== 0xa0)
	) {
		throw new Error('Malformed optionalSignature');
	}
	const signatureAlgorithm = requireElement(signatureChildren[0], 'signatureAlgorithm');
	const signatureValue = requireElement(signatureChildren[1], 'signature');
	const certificates = signatureChildren[2];
	validateAlgorithmIdentifierShape(source, signatureAlgorithm, 'optionalSignature algorithm');
	extractBitStringValue(signatureValue);
	if (certificates !== undefined) {
		const certificateChildren = childrenOf(source, certificates);
		if (certificateChildren.length !== 1 || certificateChildren[0]?.tag !== 0x30) {
			throw new Error('optionalSignature certs must use SEQUENCE OF Certificate');
		}
	}
}

function validateOcspSingleResponseNextUpdate(source: Uint8Array, element: DerElement): void {
	const children = childrenOf(source, element);
	const nextUpdate = requireElement(children[0], 'nextUpdate');
	if (children.length !== 1 || (nextUpdate.tag !== 0x17 && nextUpdate.tag !== 0x18)) {
		throw new Error('nextUpdate must wrap exactly one time value');
	}
}

function validateAlgorithmIdentifierShape(
	source: Uint8Array,
	element: DerElement,
	label: string,
): void {
	const children = childrenOf(source, element);
	if (
		element.tag !== 0x30 ||
		children.length < 1 ||
		children.length > 2 ||
		children[0]?.tag !== 0x06
	) {
		throw new Error(`${label} must use AlgorithmIdentifier SEQUENCE`);
	}
	decodeObjectIdentifier(requireElement(children[0], `${label} OID`).value);
}

function normalizeHex(value: string): string {
	return value.toLowerCase();
}

/** Maps a hash algorithm OID to the WebCrypto algorithm name. Throws on unsupported OIDs. */
function ocspHashAlgorithmFromOid(oid: string): OcspHashAlgorithm {
	const name = digestByOid(oid)?.name;
	if (name === 'SHA-1' || name === 'SHA-256') return name;
	throw new Error(`Unsupported OCSP hash algorithm OID: ${oid}`);
}

/** Produces a colon-delimited canonical string for CertID set comparison. */
function serializeCertId(certId: ParsedOcspCertId): string {
	return [
		certId.hashAlgorithmOid,
		certId.issuerNameHashHex,
		certId.issuerKeyHashHex,
		certId.serialNumberHex,
	].join(':');
}
