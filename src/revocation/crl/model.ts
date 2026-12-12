/**
 * CRL material, certificate sources, authority types and results.
 *
 * @module
 */

import type { SignatureVerifiers } from '#micro509/internal/crypto/sig-verify';
import type { DecodeFailureCode, ErrorResult, Micro509Error } from '#micro509/result/result';
import type { TrustAnchor } from '#micro509/verify/anchors';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import type {
	DistributionPoint,
	DistributionPointReason,
	IssuingDistributionPoint,
	ParsedDistributionPoint,
	ParsedIssuingDistributionPoint,
} from '#micro509/x509/extensions/model';
import type { GeneralName, NameInput, ParsedName } from '#micro509/x509/names/model';

/**
 * Single revoked certificate entry for {@linkcode createCertificateRevocationList}.
 */
export interface RevokedCertificateInput {
	/** DER-encoded certificate serial number to revoke. */
	readonly serialNumber: Uint8Array;
	/** When the certificate was revoked. Defaults to `thisUpdate` of the CRL. */
	readonly revocationDate?: Date;
	/** RFC 5280 CRLReason code. Omit for `unspecified`. */
	readonly reasonCode?: RevocationReason;
	/** When the key or certificate became suspect — may predate `revocationDate`. */
	readonly invalidityDate?: Date;
}

/**
 * RFC 5280 [§5.3.1](https://datatracker.ietf.org/doc/html/rfc5280#section-5.3.1) CRLReason code values.
 *
 * `removeFromCRL` is used in delta CRLs to un-hold a certificate.
 */
export type RevocationReason =
	| 'unspecified'
	| 'keyCompromise'
	| 'cACompromise'
	| 'affiliationChanged'
	| 'superseded'
	| 'cessationOfOperation'
	| 'certificateHold'
	| 'removeFromCRL'
	| 'privilegeWithdrawn'
	| 'aACompromise';

/**
 * A CRLReason code outside the RFC 5280 §5.3.1 enumeration, such as the unused
 * value 7 or X.509 (10/2019) `weakAlgorithmOrKey (11)`.
 */
export interface UnrecognizedRevocationReason {
	/** Discriminator for a code with no {@linkcode RevocationReason} name. */
	readonly type: 'unrecognized';
	/** The decoded ENUMERATED value. */
	readonly code: bigint;
}

/** A decoded CRLReason: a named {@linkcode RevocationReason} or an {@linkcode UnrecognizedRevocationReason}. */
export type ParsedRevocationReason = RevocationReason | UnrecognizedRevocationReason;

/**
 * Treatment of revocation evidence whose CRLReason is an
 * {@linkcode UnrecognizedRevocationReason}. RFC 5280 §5.3.1 and Appendix B do
 * not say what a relying party does with such a code.
 *
 * - `'revoked'`: the certificate is revoked, with the code reported (default).
 *   A certificate that a CRL or OCSP response revokes is never reported `good`.
 * - `'reject'`: the evidence cannot settle the certificate's status.
 */
export type UnrecognizedReasonCodePolicy = 'revoked' | 'reject';

/**
 * Treatment of delta CRLs that the attempt limits leave unread when a delta
 * CRL already read supersedes them by both `thisUpdate` and CRL number. RFC
 * 5280 §5.2.4 has a relying party use the most recent delta CRL, and §3.3 and
 * §5.3.1 keep a lasting revocation listed in every later CRL, so reading the
 * older ones is a check on the issuer's consistency.
 *
 * - `'indeterminate'`: any unread candidate leaves the status
 *   `delta_crl_retry_limit_exceeded`, unless a revocation no delta CRL can
 *   remove already settled it (default).
 * - `'ignore'`: an unread candidate does not count when the delta CRL that
 *   settled the status as good supersedes it, or, without a good status, when
 *   it is not current and a delta CRL read supersedes it.
 */
export type SupersededDeltaCrlPolicy = 'indeterminate' | 'ignore';

/**
 * Input for {@linkcode createCertificateRevocationList}.
 */
export interface CreateCertificateRevocationListInput {
	/** Distinguished name of the CRL issuer (typically the signing CA). */
	readonly issuer: NameInput;
	/** Private key used to sign the CRL. Algorithm is inferred from the key. */
	readonly signerPrivateKey: CryptoKey;
	/**
	 * Certificate of the CRL issuer. Its subject key identifier becomes the
	 * Authority Key Identifier extension (RFC 5280 §5.2.1). An issuer
	 * certificate without one yields a key identifier derived from its public key.
	 */
	readonly issuerCertificate: CrlCertificateSource;
	/** Issuance timestamp. Defaults to `new Date()`. */
	readonly thisUpdate?: Date;
	/** Date by which the next CRL will be issued. Must be at least one second later than `thisUpdate`. */
	readonly nextUpdate: Date;
	/** Certificates to list as revoked in this CRL. */
	readonly revokedCertificates?: readonly RevokedCertificateInput[];
	/**
	 * Monotonically-increasing CRL sequence number (CRLNumber extension, RFC 5280
	 * §5.2.3): non-negative and at most 20 octets encoded. Pass a `bigint` above
	 * `Number.MAX_SAFE_INTEGER`.
	 */
	readonly crlNumber: number | bigint;
	/** If set, marks this CRL as a delta CRL referencing the given base CRL number, bounded like {@linkcode crlNumber}. */
	readonly baseCrlNumber?: number | bigint;
	/** Issuing distribution point extension — scopes this CRL to a subset of certificates. */
	readonly issuingDistributionPoint?: IssuingDistributionPoint;
	/** Freshest CRL distribution points — tells relying parties where to find delta CRLs. */
	readonly freshestCrlDistributionPoints?: readonly DistributionPoint[];
}

/**
 * Encoded CRL in multiple serialisation formats, returned by {@linkcode createCertificateRevocationList}.
 */
export interface CertificateRevocationListMaterial {
	/** Raw DER bytes of the signed CRL. */
	readonly der: Uint8Array;
	/** PEM-encoded CRL (`-----BEGIN X509 CRL-----`). */
	readonly pem: string;
	/** Base64-encoded DER (no PEM armour). */
	readonly base64: string;
}

/**
 * A single revoked-certificate entry decoded from a CRL.
 */
export interface ParsedRevokedCertificate {
	/** Hex-encoded serial number of the revoked certificate. */
	readonly serialNumberHex: string;
	/** When the CA declared this certificate revoked. */
	readonly revocationDate: Date;
	/** RFC 5280 CRLReason, if the entry carries one. */
	readonly reasonCode?: ParsedRevocationReason;
	/** When the key or certificate actually became suspect, if present. */
	readonly invalidityDate?: Date;
	/** Indirect-CRL certificate issuer override (RFC 5280 §5.3.3). */
	readonly certificateIssuer?: readonly GeneralName[];
}

/**
 * Decoded X.509 CRL, returned by {@linkcode parseCertificateRevocationListDer}
 * and {@linkcode parseCertificateRevocationListPem}.
 */
export interface ParsedCertificateRevocationList {
	/** Original DER bytes when this object came from {@linkcode parseCertificateRevocationListDer} or PEM parsing. */
	readonly der?: Uint8Array;
	/** CRL version (1 = v1, 2 = v2 with extensions). */
	readonly version: number;
	/** DER-encoded TBSCertList — the signed payload for signature verification. */
	readonly tbsCertListDer: Uint8Array;
	/** Signature bytes: the `signatureValue` BIT STRING content after its unused-bit count. */
	readonly signatureValue: Uint8Array;
	/** Unused bits in the final octet of {@linkcode signatureValue}, 0 through 7. */
	readonly signatureValueUnusedBits: number;
	/** CRL issuer distinguished name. */
	readonly issuer: ParsedName;
	/** Issue date of this CRL. */
	readonly thisUpdate: Date;
	/** Date by which the next CRL will be issued. Absent when the encoded CRL omits it. */
	readonly nextUpdate?: Date;
	/** OID of the algorithm used to sign this CRL. */
	readonly signatureAlgorithmOid: string;
	/** Human-readable signature algorithm name (e.g. `"ECDSA with SHA-256"`). */
	readonly signatureAlgorithmName: string;
	/** DER-encoded signature algorithm parameters (e.g. DER NULL for RSA PKCS#1 v1.5). */
	readonly signatureAlgorithmParametersDer?: Uint8Array;
	/** OID of the issuer's public key algorithm, when available. */
	readonly issuerPublicKeyAlgorithmOid?: string;
	/** OID of the issuer's public key parameters (e.g. named curve), when available. */
	readonly issuerPublicKeyParametersOid?: string;
	/** Hex-encoded Authority Key Identifier, if the extension is present. */
	readonly authorityKeyIdentifier?: string;
	/** CRLNumber extension value — monotonically increasing sequence number. */
	readonly crlNumber?: bigint;
	/** Delta CRL indicator — present only on delta CRLs, referencing the base CRL number. */
	readonly baseCrlNumber?: bigint;
	/** Issuing distribution point extension — scopes this CRL to a certificate subset. */
	readonly issuingDistributionPoint?: ParsedIssuingDistributionPoint;
	/** Freshest CRL extension — points to delta CRL locations. */
	readonly freshestCrlDistributionPoints?: readonly ParsedDistributionPoint[];
	/** All revoked certificate entries (empty array if none). */
	readonly revokedCertificates: readonly ParsedRevokedCertificate[];
}

/** PEM string, DER bytes, or already-parsed CRL. */
export type CrlSource = string | Uint8Array | ParsedCertificateRevocationList;

/** PEM string, DER bytes, or already-parsed certificate. */
export type CrlCertificateSource = string | Uint8Array | ParsedCertificate;

/**
 * Failure detail when CRL signature verification fails. `unsupported` and
 * `limit_exceeded` report a CRL or issuer certificate micro509 cannot decode
 * (see {@linkcode ParseCertificateRevocationListErrorCode}).
 */
export interface VerifyCertificateRevocationListSignatureFailure
	extends Micro509Error<'signature_invalid' | DecodeFailureCode> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/**
 * Result of {@linkcode verifyCertificateRevocationListSignature}.
 *
 * On success, `value` is the parsed CRL whose signature has been verified.
 */
export type VerifyCertificateRevocationListSignatureResult =
	| {
			readonly ok: true;
			/** Parsed CRL with a verified signature. */
			readonly value: ParsedCertificateRevocationList;
	  }
	| ErrorResult<
			'signature_invalid' | DecodeFailureCode,
			Record<never, never>,
			VerifyCertificateRevocationListSignatureFailure
	  >;

/** Options for {@linkcode verifyCertificateRevocationListSignature}. */
export interface VerifyCertificateRevocationListSignatureOptions {
	/**
	 * Caller verifiers for signature algorithms micro509 does not verify through
	 * WebCrypto, keyed by dotted-decimal signature algorithm OID. One runs only
	 * where the CRL signature would otherwise use unsupported algorithm
	 * parameters, with the parameters in the issuer certificate. A key that
	 * micro509 verifies natively, a key that is no OID, or a value that is no
	 * function throws `RangeError`.
	 */
	readonly signatureVerifiers?: SignatureVerifiers;
}

/**
 * Input for {@linkcode validateCertificateRevocationList}.
 */
export interface ValidateCertificateRevocationListInput {
	/** The CRL to validate. */
	readonly crl: CrlSource;
	/** Certificate of the CA that should have signed the CRL. */
	readonly issuerCertificate: CrlCertificateSource;
	/** Evaluation time for freshness checks. Defaults to `new Date()`. */
	readonly at?: Date;
	/**
	 * Tolerance in milliseconds for clock skew when checking `thisUpdate` and
	 * `nextUpdate`. It also widens `maxAgeMs` by the same amount. Throws
	 * `RangeError` when negative or not finite.
	 */
	readonly clockSkewMs?: number;
	/**
	 * Maximum age of `thisUpdate` at `at`, in milliseconds. A CRL older than
	 * this fails with `stale_crl` even when `nextUpdate` is absent or later.
	 * Unbounded by default, in which case a CRL without `nextUpdate` fails with
	 * `stale_crl`. RFC 5280 §3.3 leaves the required recency of revocation data
	 * to local policy. {@linkcode checkCertificateRevocationAgainstCrl} still
	 * reports a revocation such a CRL lists with a reason other than
	 * certificateHold, for a certificate that has not expired (RFC 5280 §5.3.1).
	 */
	readonly maxAgeMs?: number;
	/**
	 * Caller verifiers for signature algorithms micro509 does not verify through
	 * WebCrypto, keyed by dotted-decimal signature algorithm OID. One runs only
	 * where the CRL signature would otherwise use unsupported algorithm
	 * parameters, with the parameters in the issuer certificate. A key that
	 * micro509 verifies natively, a key that is no OID, or a value that is no
	 * function throws `RangeError`.
	 */
	readonly signatureVerifiers?: SignatureVerifiers;
}

/**
 * Failure detail for {@linkcode validateCertificateRevocationList}.
 *
 * Possible codes: `signature_invalid`, `issuer_mismatch`, `stale_crl`, `crl_sign_not_permitted`,
 * and `unsupported` or `limit_exceeded` for a CRL or issuer certificate micro509 cannot decode.
 */
export interface ValidateCertificateRevocationListFailure
	extends Micro509Error<
		| 'signature_invalid'
		| 'issuer_mismatch'
		| 'stale_crl'
		| 'crl_sign_not_permitted'
		| DecodeFailureCode
	> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/**
 * Result of {@linkcode validateCertificateRevocationList}.
 *
 * On success, the CRL has passed signature, issuer, key-usage, and freshness checks.
 */
export type ValidateCertificateRevocationListResult =
	| {
			readonly ok: true;
			/** Validated and parsed CRL. */
			readonly value: ParsedCertificateRevocationList;
	  }
	| ErrorResult<
			| 'signature_invalid'
			| 'issuer_mismatch'
			| 'stale_crl'
			| 'crl_sign_not_permitted'
			| DecodeFailureCode,
			Record<never, never>,
			ValidateCertificateRevocationListFailure
	  >;

/**
 * Input for {@linkcode checkCertificateRevocationAgainstCrl}.
 */
export interface CheckCertificateRevocationAgainstCrlInput {
	/** Certificate whose revocation status to check. */
	readonly certificate: CrlCertificateSource;
	/** Issuer of `certificate` — also expected signer of the CRL. */
	readonly issuerCertificate: CrlCertificateSource;
	/** Complete (base) CRL to check against. */
	readonly crl: CrlSource;
	/**
	 * Optional delta CRL for more recent revocation information. With a delta
	 * CRL, the freshness checks and `maxAgeMs` apply to the delta CRL alone,
	 * whose `thisUpdate` and `nextUpdate` the constructed CRL takes
	 * (RFC 5280 §5.2.4, §6.3.3(a)(1)(i)). A delta CRL without `nextUpdate` is
	 * never current and fails with `stale_crl`.
	 */
	readonly deltaCrl?: CrlSource;
	/** Evaluation time. Defaults to `new Date()`. */
	readonly at?: Date;
	/**
	 * Clock-skew tolerance in milliseconds for freshness checks. It also widens
	 * `maxAgeMs`. Throws `RangeError` when negative or not finite.
	 */
	readonly clockSkewMs?: number;
	/** Maximum age of each CRL's `thisUpdate` in milliseconds. See {@linkcode ValidateCertificateRevocationListInput.maxAgeMs}. */
	readonly maxAgeMs?: number;
	/**
	 * Treatment of a revoked entry whose CRLReason is unrecognized. `'reject'`
	 * fails the check with `reason_code_unrecognized`. Defaults to `'revoked'`.
	 */
	readonly unrecognizedReasonCode?: UnrecognizedReasonCodePolicy;
	/**
	 * Caller verifiers for signature algorithms micro509 does not verify through
	 * WebCrypto, keyed by dotted-decimal signature algorithm OID. One runs only
	 * where the CRL signature would otherwise use unsupported algorithm
	 * parameters, with the parameters in the issuer certificate. A key that
	 * micro509 verifies natively, a key that is no OID, or a value that is no
	 * function throws `RangeError`.
	 */
	readonly signatureVerifiers?: SignatureVerifiers;
}

/** Error codes that {@linkcode checkCertificateRevocationAgainstCrl} may return. */
export type CheckCertificateRevocationAgainstCrlErrorCode =
	| 'signature_invalid'
	| 'issuer_mismatch'
	| 'stale_crl'
	| 'crl_sign_not_permitted'
	| 'non_applicable'
	| 'reason_code_unrecognized'
	| DecodeFailureCode;

/** Structured reason why a CRL was deemed non-applicable to a given certificate. */
export type CrlApplicabilityFailureReason =
	| 'certificate_scope_mismatch'
	| 'delta_crl_incompatible'
	| 'unsupported_delta_crl'
	| 'distribution_point_mismatch'
	| 'unsupported_indirect_crl'
	| 'issuer_mismatch'
	| 'reasons_mismatch';

/** Structured details attached to a {@linkcode CheckCertificateRevocationAgainstCrlFailure}. */
export interface CheckCertificateRevocationAgainstCrlFailureDetails {
	/** Why the CRL was non-applicable, when the error code is `non_applicable`. */
	readonly reason?: CrlApplicabilityFailureReason;
}

/** Failure detail for {@linkcode checkCertificateRevocationAgainstCrl}. */
export interface CheckCertificateRevocationAgainstCrlFailure
	extends Micro509Error<
		CheckCertificateRevocationAgainstCrlErrorCode,
		CheckCertificateRevocationAgainstCrlFailureDetails
	> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/** Success value when the certificate is not found in the CRL. */
export interface CheckCertificateRevocationAgainstCrlGoodValue {
	/** Certificate is not revoked. */
	readonly status: 'good';
	/** The validated CRL that was checked. */
	readonly crl: ParsedCertificateRevocationList;
	/**
	 * Revocation reasons this check covered, the RFC 5280 §6.3.3 (d)
	 * interim_reasons_mask: the matched distribution point's reasons intersected
	 * with the CRL's `onlySomeReasons`, either alone when the other is absent,
	 * or every reason when both are.
	 */
	readonly coveredReasons: readonly DistributionPointReason[];
}

/** Success value when the certificate is found as revoked in the CRL. */
export interface CheckCertificateRevocationAgainstCrlRevokedValue {
	/** Certificate is revoked. */
	readonly status: 'revoked';
	/** The validated CRL that contained the revocation entry. */
	readonly crl: ParsedCertificateRevocationList;
	/** When the CA declared this certificate revoked. */
	readonly revocationDate: Date;
	/** CRLReason from the entry, if present. */
	readonly reasonCode?: ParsedRevocationReason;
}

/** Discriminated union of `good` and `revoked` outcomes. */
export type CheckCertificateRevocationAgainstCrlValue =
	| CheckCertificateRevocationAgainstCrlGoodValue
	| CheckCertificateRevocationAgainstCrlRevokedValue;

/**
 * Result of {@linkcode checkCertificateRevocationAgainstCrl}.
 *
 * On success `value.status` is `'good'` or `'revoked'`.
 * On failure the CRL could not be validated or was non-applicable.
 */
export type CheckCertificateRevocationAgainstCrlResult =
	| {
			readonly ok: true;
			readonly value: CheckCertificateRevocationAgainstCrlValue;
	  }
	| ErrorResult<
			CheckCertificateRevocationAgainstCrlErrorCode,
			CheckCertificateRevocationAgainstCrlFailureDetails,
			CheckCertificateRevocationAgainstCrlFailure
	  >;

/** Machine-readable failure reason for the CRL parsers. */
export type ParseCertificateRevocationListErrorCode = DecodeFailureCode;

/** Structured failure payload for CRL parsing. */
export interface ParseCertificateRevocationListFailure
	extends Micro509Error<ParseCertificateRevocationListErrorCode> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/** Success-or-failure result from {@linkcode parseCertificateRevocationListDer} / {@linkcode parseCertificateRevocationListPem}. */
export type ParseCertificateRevocationListResult =
	| { readonly ok: true; readonly value: ParsedCertificateRevocationList }
	| ErrorResult<
			ParseCertificateRevocationListErrorCode,
			Record<never, never>,
			ParseCertificateRevocationListFailure
	  >;

/**
 * The key that signs a CRL: a CA certificate, or a bare trust anchor, which
 * X.509 (2019) §7.5 lets issue CRLs that its own key verifies.
 */
export type CrlAuthority =
	| { readonly kind: 'certificate'; readonly certificate: CrlCertificateSource }
	| { readonly kind: 'trust_anchor'; readonly trustAnchor: TrustAnchor };

/**
 * The options of a CRL check once its certificate, CRL and authority are
 * resolved. `unreadSupersededDeltaCrls` applies when
 * {@linkcode checkCertificateRevocationAgainstCrlsBy} runs out of attempts.
 */
export type CrlCheckOptions = Omit<
	CheckCertificateRevocationAgainstCrlInput,
	'certificate' | 'issuerCertificate' | 'crl'
> & { readonly unreadSupersededDeltaCrls?: SupersededDeltaCrlPolicy };

/**
 * Delta CRL checks left to spend across one revocation check, an
 * implementation limit shared by every complete CRL it reads.
 */
export interface DeltaCrlBudget {
	remaining: number;
}
