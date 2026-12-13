/**
 * Parsed X.509 certificates and certificate decoding results.
 *
 * @module
 */

import type { DecodeFailureCode, ErrorResult, Micro509Error } from '#micro509/result/result';
import type {
	AuthorityInformationAccess,
	BasicConstraints,
	CertificatePolicies,
	DecodedExtensionMap,
	DecodedExtensionValue,
	ExtendedKeyUsage,
	ExtensionDecoderMap,
	InhibitAnyPolicy,
	KeyUsage,
	NameConstraints,
	ParsedBitFlags,
	ParsedDistributionPoint,
	ParsedExtension,
	ParsedNameConstraintForm,
	PolicyConstraints,
	PolicyMappings,
} from '#micro509/x509/extensions/model';
import type { ParsedName, SubjectAltName } from '#micro509/x509/names/model';

/**
 * Machine-readable failure reason for {@linkcode parseCertificateDer} / {@linkcode parseCertificatePem}.
 *
 * `malformed` is input that breaks DER, ASN.1 or the RFC 5280 profile.
 * `unsupported` is input the profile may allow but micro509 does not decode: a
 * TeletexString octet outside the X.690 §8.23.5.2 initial state.
 * `limit_exceeded` is an implementation limit: an OBJECT IDENTIFIER
 * sub-identifier encoded in more than 64 octets, a tag number of 2^53 or more,
 * or DER nested deeper than 64 levels.
 */
export type ParseCertificateErrorCode = DecodeFailureCode;

/** Structured failure payload for certificate parsing. */
export interface ParseCertificateFailure extends Micro509Error<ParseCertificateErrorCode> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/** Success-or-failure result from {@linkcode parseCertificateDer} / {@linkcode parseCertificatePem}. */
export type ParseCertificateResult<TMap extends ExtensionDecoderMap = Record<never, never>> =
	| { readonly ok: true; readonly value: ParsedCertificate<TMap> }
	| ErrorResult<ParseCertificateErrorCode, Record<never, never>, ParseCertificateFailure>;

/** Success-or-failure result from {@linkcode parseCertificateChainPem}. */
export type ParseCertificateChainResult<TMap extends ExtensionDecoderMap = Record<never, never>> =
	| { readonly ok: true; readonly value: readonly ParsedCertificate<TMap>[] }
	| ErrorResult<ParseCertificateErrorCode, Record<never, never>, ParseCertificateFailure>;

/**
 * A fully decoded X.509 certificate.
 *
 * Built-in extensions (basicConstraints, keyUsage, etc.) are decoded into
 * typed fields automatically.\
 * Supply {@linkcode ParseOptions} to also decode custom extensions.
 */
export interface ParsedCertificate<TMap extends ExtensionDecoderMap = Record<never, never>> {
	/** Complete DER encoding of the certificate (copied from the input). */
	readonly der: Uint8Array;
	/** X.509 version number (1, 2, or 3). Almost always 3. */
	readonly version: number;
	/** Hex-encoded serial number assigned by the issuing CA. */
	readonly serialNumberHex: string;
	/** DER encoding of the TBSCertificate, used for signature verification. */
	readonly tbsCertificateDer: Uint8Array;
	/** DER encoding of the SubjectPublicKeyInfo, used for key import. */
	readonly subjectPublicKeyInfoDer: Uint8Array;
	/** Signature bytes: the `signatureValue` BIT STRING content after its unused-bit count. */
	readonly signatureValue: Uint8Array;
	/** Unused bits in the final octet of {@linkcode signatureValue}, 0 through 7. */
	readonly signatureValueUnusedBits: number;
	/** Distinguished name of the certificate issuer. */
	readonly issuer: ParsedName;
	/** Distinguished name of the certificate subject. */
	readonly subject: ParsedName;
	/** Start of the certificate validity period. */
	readonly notBefore: Date;
	/** End of the certificate validity period. */
	readonly notAfter: Date;
	/** OID of the algorithm used to sign this certificate (e.g. `"1.2.840.113549.1.1.11"` for SHA-256 with RSA). */
	readonly signatureAlgorithmOid: string;
	/** Human-readable signature algorithm name (e.g. `"ECDSA with SHA-256"`). */
	readonly signatureAlgorithmName: string;
	/** DER-encoded parameters for the signature algorithm. Absent for algorithms with no parameters. */
	readonly signatureAlgorithmParametersDer?: Uint8Array;
	/** OID of the subject's public key algorithm (e.g. `"1.2.840.10045.2.1"` for EC). */
	readonly publicKeyAlgorithmOid: string;
	/** Human-readable public key algorithm name (e.g. `"EC P-256"`). */
	readonly publicKeyAlgorithmName: string;
	/** DER-encoded parameters for the public key algorithm. Absent when implicit. */
	readonly publicKeyAlgorithmParametersDer?: Uint8Array;
	/** OID of the named curve or other key sub-parameter, when present. */
	readonly publicKeyParametersOid?: string;
	/** All extensions as raw {@linkcode ParsedExtension}s, in certificate order. */
	readonly extensions: readonly ParsedExtension[];
	/** Decoded Basic Constraints (RFC 5280 §4.2.1.9). */
	readonly basicConstraints?: BasicConstraints;
	/** Decoded Key Usage bit flags (RFC 5280 §4.2.1.3). */
	readonly keyUsage?: ParsedBitFlags<KeyUsage>;
	/** Decoded Extended Key Usage purposes (RFC 5280 §4.2.1.12). */
	readonly extendedKeyUsage?: readonly ExtendedKeyUsage[];
	/** Decoded Subject Alternative Names (RFC 5280 §4.2.1.6). */
	readonly subjectAltNames?: readonly SubjectAltName[];
	/** Decoded Issuer Alternative Names (RFC 5280 §4.2.1.7). */
	readonly issuerAltNames?: readonly SubjectAltName[];
	/** Decoded Name Constraints (RFC 5280 §4.2.1.10). */
	readonly nameConstraints?: NameConstraints<ParsedNameConstraintForm>;
	/** Decoded Certificate Policies (RFC 5280 §4.2.1.4). */
	readonly certificatePolicies?: CertificatePolicies;
	/** Decoded Policy Mappings (RFC 5280 §4.2.1.5). */
	readonly policyMappings?: PolicyMappings;
	/** Decoded Policy Constraints (RFC 5280 §4.2.1.11). */
	readonly policyConstraints?: PolicyConstraints;
	/** Decoded Inhibit anyPolicy (RFC 5280 §4.2.1.14). */
	readonly inhibitAnyPolicy?: InhibitAnyPolicy;
	/** Decoded Authority Information Access — GeneralName access locations (RFC 5280 §4.2.2.1). */
	readonly authorityInfoAccess?: readonly AuthorityInformationAccess[];
	/** Decoded CRL Distribution Points (RFC 5280 §4.2.1.13). */
	readonly crlDistributionPoints?: readonly ParsedDistributionPoint[];
	/** `true` when the certificate carries No Revocation Available (RFC 9608 §2). */
	readonly noRevAvail?: true;
	/** Custom-decoded extensions from {@linkcode ParseOptions.decoders}. */
	readonly decodedExtensions?: readonly DecodedExtensionValue<unknown>[];
	/** Custom-decoded extensions from {@linkcode ParseOptions.decoderMap}, keyed by map key. */
	readonly decodedExtensionMap?: DecodedExtensionMap<TMap>;
	/** Hex-encoded Subject Key Identifier (RFC 5280 §4.2.1.2). */
	readonly subjectKeyIdentifier?: string;
	/** Hex-encoded Authority Key Identifier (RFC 5280 §4.2.1.1). */
	readonly authorityKeyIdentifier?: string;
}
