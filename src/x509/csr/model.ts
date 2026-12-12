/**
 * Parsed PKCS#10 certification requests and decoding results.
 *
 * @module
 */

import type { ErrorResult, Micro509Error } from '#micro509/result/result';
import type { ParseCertificateErrorCode } from '#micro509/x509/certificate/model';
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

/** Machine-readable failure reason for the CSR parsers, with the codes of {@linkcode ParseCertificateErrorCode}. */
export type ParseCertificateSigningRequestErrorCode = ParseCertificateErrorCode;

/** Structured failure payload for CSR parsing. */
export interface ParseCertificateSigningRequestFailure
	extends Micro509Error<ParseCertificateSigningRequestErrorCode> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/**
 * Success-or-failure result from {@linkcode parseCertificateSigningRequestDer} /
 * {@linkcode parseCertificateSigningRequestPem}.
 */
export type ParseCertificateSigningRequestResult<
	TMap extends ExtensionDecoderMap = Record<never, never>,
> =
	| { readonly ok: true; readonly value: ParsedCertificateSigningRequest<TMap> }
	| ErrorResult<
			ParseCertificateSigningRequestErrorCode,
			Record<never, never>,
			ParseCertificateSigningRequestFailure
	  >;

/**
 * A fully decoded PKCS#10 Certificate Signing Request.
 *
 * Extension fields mirror {@linkcode ParsedCertificate} but come from the
 * CSR's extensionRequest attribute rather than the v3 extensions block.
 */
export interface ParsedCertificateSigningRequest<
	TMap extends ExtensionDecoderMap = Record<never, never>,
> {
	/** PKCS#10 version, normalized to the v1 ordinal `1`. The encoded CertificationRequestInfo version INTEGER is `0` (RFC 2986 §4.1). */
	readonly version: number;
	/** DER encoding of the CertificationRequestInfo, used for signature verification. */
	readonly certificationRequestInfoDer: Uint8Array;
	/** DER encoding of the SubjectPublicKeyInfo. */
	readonly subjectPublicKeyInfoDer: Uint8Array;
	/** Signature bytes: the `signatureValue` BIT STRING content after its unused-bit count. */
	readonly signatureValue: Uint8Array;
	/** Unused bits in the final octet of {@linkcode signatureValue}, 0 through 7. */
	readonly signatureValueUnusedBits: number;
	/** Distinguished name the requester wants on the certificate. */
	readonly subject: ParsedName;
	/** OID of the algorithm used to sign this CSR. */
	readonly signatureAlgorithmOid: string;
	/** Human-readable signature algorithm name (e.g. `"ECDSA with SHA-256"`). */
	readonly signatureAlgorithmName: string;
	/** DER-encoded parameters for the signature algorithm. Absent for algorithms with no parameters. */
	readonly signatureAlgorithmParametersDer?: Uint8Array;
	/** OID of the subject's public key algorithm. */
	readonly publicKeyAlgorithmOid: string;
	/** Human-readable public key algorithm name (e.g. `"EC P-256"`). */
	readonly publicKeyAlgorithmName: string;
	/** DER-encoded parameters for the public key algorithm. */
	readonly publicKeyAlgorithmParametersDer?: Uint8Array;
	/** OID of the named curve or other key sub-parameter, when present. */
	readonly publicKeyParametersOid?: string;
	/** All requested extensions as raw {@linkcode ParsedExtension}s. */
	readonly requestedExtensions: readonly ParsedExtension[];
	/** Decoded Basic Constraints from the extensionRequest attribute. */
	readonly basicConstraints?: BasicConstraints;
	/** Decoded Key Usage from the extensionRequest attribute. */
	readonly keyUsage?: ParsedBitFlags<KeyUsage>;
	/** Decoded Extended Key Usage from the extensionRequest attribute. */
	readonly extendedKeyUsage?: readonly ExtendedKeyUsage[];
	/** Decoded Subject Alternative Names from the extensionRequest attribute. */
	readonly subjectAltNames?: readonly SubjectAltName[];
	/** Decoded Name Constraints from the extensionRequest attribute. */
	readonly nameConstraints?: NameConstraints<ParsedNameConstraintForm>;
	/** Decoded Certificate Policies from the extensionRequest attribute. */
	readonly certificatePolicies?: CertificatePolicies;
	/** Decoded Policy Mappings from the extensionRequest attribute. */
	readonly policyMappings?: PolicyMappings;
	/** Decoded Policy Constraints from the extensionRequest attribute. */
	readonly policyConstraints?: PolicyConstraints;
	/** Decoded Inhibit anyPolicy from the extensionRequest attribute. */
	readonly inhibitAnyPolicy?: InhibitAnyPolicy;
	/** Decoded Authority Information Access from the extensionRequest attribute. */
	readonly authorityInfoAccess?: readonly AuthorityInformationAccess[];
	/** Decoded CRL Distribution Points from the extensionRequest attribute. */
	readonly crlDistributionPoints?: readonly ParsedDistributionPoint[];
	/** `true` when the extensionRequest attribute carries No Revocation Available (RFC 9608 §2). */
	readonly noRevAvail?: true;
	/** Custom-decoded extensions from {@linkcode ParseOptions.decoders}. */
	readonly decodedExtensions?: readonly DecodedExtensionValue<unknown>[];
	/** Custom-decoded extensions from {@linkcode ParseOptions.decoderMap}. */
	readonly decodedExtensionMap?: DecodedExtensionMap<TMap>;
}
