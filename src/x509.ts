/**
 * Create and inspect certificates, CSRs, names, and extensions.
 *
 * Read existing material with {@linkcode parseCertificatePem}. Issue a
 * certificate with {@linkcode createCertificate}, or generate a key and
 * certificate together with {@linkcode createSelfSignedCertificate}.
 *
 * DER/PEM parsing, encoding, extension decoding, and text rendering return
 * synchronously. Certificate/CSR creation and WebCrypto-backed hashing and key
 * operations return promises and must be awaited.
 *
 * @module micro509/x509
 */

export type { SignatureProfileInput } from '#micro509/internal/crypto/signing';
export {
	allOnesMaskForIpAddress,
	decodeIpAddress,
	normalizeIpAddress,
	parseIpAddressToBytes,
} from '#micro509/internal/shared/ip';
export type {
	CertificateMaterial,
	CreateCertificateErrorCode,
	CreateCertificateFromIssuerInput,
	CreateCertificateInput,
	CreateSelfSignedCertificateBase,
	CreateSelfSignedCertificateInput,
	SelfSignedCertificateResult,
	SelfSignedKeySource,
	ValidityInput,
} from '#micro509/x509/certificate/issue';
export { createCertificate, createSelfSignedCertificate } from '#micro509/x509/certificate/issue';
export type {
	ParseCertificateChainResult,
	ParseCertificateErrorCode,
	ParseCertificateFailure,
	ParseCertificateResult,
	ParsedCertificate,
} from '#micro509/x509/certificate/model';
export {
	parseCertificateChainPem,
	parseCertificateChainPemOrThrow,
	parseCertificateDer,
	parseCertificateDerOrThrow,
	parseCertificatePem,
	parseCertificatePemOrThrow,
} from '#micro509/x509/certificate/read';
export type { CreateCsrInput, CsrMaterial } from '#micro509/x509/csr/issue';
export { createCertificateSigningRequest } from '#micro509/x509/csr/issue';
export type {
	ParseCertificateSigningRequestErrorCode,
	ParseCertificateSigningRequestFailure,
	ParseCertificateSigningRequestResult,
	ParsedCertificateSigningRequest,
} from '#micro509/x509/csr/model';
export {
	parseCertificateSigningRequestDer,
	parseCertificateSigningRequestDerOrThrow,
	parseCertificateSigningRequestPem,
	parseCertificateSigningRequestPemOrThrow,
} from '#micro509/x509/csr/read';
export { encodeExtension } from '#micro509/x509/extensions';
export {
	encodeAuthorityInfoAccess,
	getAuthorityInfoAccessMethodOid,
	parseAuthorityInfoAccess as decodeAuthorityInfoAccess,
	parseAuthorityInfoAccessMethodOid,
} from '#micro509/x509/extensions/access';
export {
	encodeAlternativeNames,
	encodeSubjectAltName,
	parseSubjectAltNames as decodeSubjectAltNames,
} from '#micro509/x509/extensions/alternative-names';
export {
	buildCertificateExtensions,
	buildRequestedExtensions,
} from '#micro509/x509/extensions/build';
export {
	encodeBasicConstraints,
	encodeNameConstraints,
	parseBasicConstraints as decodeBasicConstraints,
	parseNameConstraints as decodeNameConstraints,
} from '#micro509/x509/extensions/constraints';
export { EXTENSION_CRITICALITY } from '#micro509/x509/extensions/criticality';
export {
	decodeExtension,
	decodeExtensionMap,
	decodeExtensions,
	defineExtensionDecoder,
	defineExtensionDecoderMap,
	findExtension,
} from '#micro509/x509/extensions/custom';
export {
	encodeCrlDistributionPoints,
	parseCrlDistributionPoints as decodeCrlDistributionPoints,
} from '#micro509/x509/extensions/distribution-points';
export type { ExtensionEncoderErrorCode } from '#micro509/x509/extensions/errors';
export {
	buildSubjectKeyIdentifier as subjectKeyIdentifier,
	parseAuthorityKeyIdentifier as decodeAuthorityKeyIdentifier,
} from '#micro509/x509/extensions/key-identifiers';
export {
	encodeExtendedKeyUsage,
	encodeKeyUsage,
	getExtendedKeyUsageOid,
	parseExtendedKeyUsage as decodeExtendedKeyUsage,
	parseExtendedKeyUsageOid,
	parseKeyUsage as decodeKeyUsage,
} from '#micro509/x509/extensions/key-usage';
export type {
	AuthorityInfoAccessMethod,
	AuthorityInformationAccess,
	AuthorityInformationAccessInput,
	BasicConstraints,
	CertificateExtensionsInput,
	CertificatePolicies,
	CpsPolicyQualifierInfo,
	CustomAuthorityInfoAccessMethod,
	CustomExtendedKeyUsage,
	CustomExtension,
	CustomPolicyQualifierInfo,
	DecodedExtensionMap,
	DecodedExtensionValue,
	DisplayTextType,
	DistributionPoint,
	DistributionPointName,
	DistributionPointReason,
	ExtendedKeyUsage,
	ExtensionDecoder,
	ExtensionDecoderMap,
	GeneralSubtree,
	InhibitAnyPolicy,
	KeyUsage,
	KnownAuthorityInfoAccessMethod,
	KnownExtendedKeyUsage,
	NameConstraintForm,
	NameConstraints,
	OversizedDisplayText,
	ParsedBitFlags,
	ParsedDistributionPoint,
	ParsedDistributionPointName,
	ParsedExtension,
	ParsedNameConstraintForm,
	ParseOptions,
	PolicyConstraints,
	PolicyInformation,
	PolicyMapping,
	PolicyMappings,
	PolicyNoticeReference,
	PolicyQualifierInfo,
	UnsupportedNameConstraintForm,
	UserNoticePolicyQualifierInfo,
} from '#micro509/x509/extensions/model';
export { KEY_USAGES, KNOWN_EXTENDED_KEY_USAGES } from '#micro509/x509/extensions/model';
export {
	encodeCertificatePolicies,
	encodeInhibitAnyPolicy,
	encodePolicyConstraints,
	encodePolicyMappings,
	parseCertificatePolicies as decodeCertificatePolicies,
	parseInhibitAnyPolicy as decodeInhibitAnyPolicy,
	parsePolicyConstraints as decodePolicyConstraints,
	parsePolicyMappings as decodePolicyMappings,
} from '#micro509/x509/extensions/policies';
export type {
	CertificateFingerprint,
	CertificateFingerprintAlgorithm,
	CertificateFingerprintSource,
} from '#micro509/x509/fingerprint';
export {
	certificateFingerprint,
	subjectPublicKeyInfoFingerprint,
} from '#micro509/x509/fingerprint';
export type {
	MatchCertificatePrivateKeyErrorCode,
	MatchCertificatePrivateKeyFailure,
	MatchCertificatePrivateKeyFailureResult,
	MatchCertificatePrivateKeyResult,
	MatchCertificatePrivateKeySuccess,
} from '#micro509/x509/key-match';
export {
	certificateMatchesPrivateKey,
	getSubjectPublicKey,
	getSubjectPublicKeyOrThrow,
	matchCertificatePrivateKey,
} from '#micro509/x509/key-match';
export {
	canonicalDnKey,
	compareDistinguishedNames,
	isWithinDirectoryNameSubtree,
} from '#micro509/x509/names/compare';
export type { SubjectAltNameTextOptions } from '#micro509/x509/names/display';
export {
	distinguishedNameToString,
	relativeDistinguishedNameToString,
	subjectAltNameLabel,
	subjectAltNameToString,
} from '#micro509/x509/names/display';
export type { NameEncoderErrorCode } from '#micro509/x509/names/encode';
export { encodeName, encodeRelativeDistinguishedName } from '#micro509/x509/names/encode';
export {
	getNameFieldOid,
	parseNameFieldAlias,
	parseNameFieldOid,
} from '#micro509/x509/names/fields';
export type {
	GeneralName,
	NameAttribute,
	NameFieldKey,
	NameInput,
	NameObject,
	ParsedName,
	ParsedNameAttribute,
	ParsedRelativeDistinguishedName,
	RelativeDistinguishedNameInput,
	SubjectAltName,
} from '#micro509/x509/names/model';
export { parseDistinguishedNameDer } from '#micro509/x509/names/read';
export type {
	GeneralNameTagNumber,
	GeneralNameType,
	GeneralNameWireTag,
} from '#micro509/x509/names/tags';
export {
	GENERAL_NAME_TAGS,
	generalNameTypeByTagNumber,
	generalNameTypeByWireTag,
} from '#micro509/x509/names/tags';
export { parseCertificateFromSource, parseCertificatesFromSource } from '#micro509/x509/source';
