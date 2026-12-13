/**
 * Create and validate CRLs and OCSP responses, then check certificate status.
 *
 * Use {@linkcode checkCertificateRevocation} with evidence your application
 * supplies. Create evidence with {@linkcode createCertificateRevocationList}
 * or {@linkcode createOcspResponse}. Network retrieval belongs to the caller.
 *
 * @module micro509/revocation
 */

export { checkCertificateRevocation } from '#micro509/revocation/certificate';
export { checkChainRevocation } from '#micro509/revocation/chain';
export {
	validateCertificateRevocationList,
	verifyCertificateRevocationListSignature,
} from '#micro509/revocation/crl/authenticate';
export type { CrlEncoderErrorCode } from '#micro509/revocation/crl/issue';
export { createCertificateRevocationList } from '#micro509/revocation/crl/issue';
export type {
	CertificateRevocationListMaterial,
	CheckCertificateRevocationAgainstCrlErrorCode,
	CheckCertificateRevocationAgainstCrlFailure,
	CheckCertificateRevocationAgainstCrlFailureDetails,
	CheckCertificateRevocationAgainstCrlGoodValue,
	CheckCertificateRevocationAgainstCrlInput,
	CheckCertificateRevocationAgainstCrlResult,
	CheckCertificateRevocationAgainstCrlRevokedValue,
	CheckCertificateRevocationAgainstCrlValue,
	CreateCertificateRevocationListInput,
	CrlApplicabilityFailureReason,
	CrlCertificateSource,
	CrlSource,
	ParseCertificateRevocationListErrorCode,
	ParseCertificateRevocationListFailure,
	ParseCertificateRevocationListResult,
	ParsedCertificateRevocationList,
	ParsedRevocationReason,
	ParsedRevokedCertificate,
	RevocationReason,
	RevokedCertificateInput,
	SupersededDeltaCrlPolicy,
	UnrecognizedReasonCodePolicy,
	UnrecognizedRevocationReason,
	ValidateCertificateRevocationListFailure,
	ValidateCertificateRevocationListInput,
	ValidateCertificateRevocationListResult,
	VerifyCertificateRevocationListSignatureFailure,
	VerifyCertificateRevocationListSignatureOptions,
	VerifyCertificateRevocationListSignatureResult,
} from '#micro509/revocation/crl/model';
export {
	parseCertificateRevocationListDer,
	parseCertificateRevocationListDerOrThrow,
	parseCertificateRevocationListPem,
	parseCertificateRevocationListPemOrThrow,
} from '#micro509/revocation/crl/read';
export { revocationReasonFromCode } from '#micro509/revocation/crl/reasons';
export {
	checkCertificateRevocationAgainstCrl,
	isCertificateRevoked,
} from '#micro509/revocation/crl/status';
export type {
	ConfiguredOcspResponder,
	ConfiguredOcspResponderCertificate,
	OcspResponderCandidate,
	OcspResponderSource,
	ResolveOcspResponderCandidatesInput,
} from '#micro509/revocation/discovery';
export {
	getCertificateOcspResponderUris,
	resolveOcspResponderCandidates,
} from '#micro509/revocation/discovery';
export { hasOcspNoCheckExtension } from '#micro509/revocation/exemptions';
export type {
	CertificateRevocationStatus,
	CheckCertificateRevocationErrorCode,
	CheckCertificateRevocationFailureDetails,
	CheckCertificateRevocationInput,
	CheckCertificateRevocationResult,
	CheckCertificateRevocationValue,
	CheckChainRevocationInput,
	CheckChainRevocationResult,
	CheckChainRevocationValue,
	OcspResponseSource,
	RevocationCertificateSource,
	RevocationCheckGoodValue,
	RevocationCheckIndeterminateValue,
	RevocationCheckRevokedValue,
	RevocationCheckSkippedValue,
	RevocationCrlEvidenceInput,
	RevocationEvidenceInput,
	RevocationEvidenceKind,
	RevocationExecutionError,
	RevocationIndeterminateEvidence,
	RevocationIndeterminateReason,
	RevocationIndeterminateReasonCode,
	RevocationOcspEvidenceInput,
	RevocationParseError,
	RevocationPolicy,
	RevocationProcessingError,
	RevocationSkipReason,
	RevocationSource,
	RevocationStatus,
	TrustedOcspResponder,
} from '#micro509/revocation/model';
export {
	REVOCATION_INDETERMINATE_REASON_CODES,
	REVOCATION_INDETERMINATE_REASONS,
} from '#micro509/revocation/model';
export { createOcspRequest, createOcspResponse } from '#micro509/revocation/ocsp/issue';
export type {
	CreateOcspCertStatusInput,
	CreateOcspRequestInput,
	CreateOcspRequestItemInput,
	CreateOcspResponseInput,
	CreateOcspSingleResponseInput,
	OcspCertificateSource,
	OcspCertStatus,
	OcspEncoderErrorCode,
	OcspHashAlgorithm,
	OcspRequestMaterial,
	OcspRequestSource,
	OcspResponderRevocationPolicy,
	OcspResponseMaterial,
	OcspResponseStatus,
	ParsedOcspCertId,
	ParsedOcspCertStatus,
	ParsedOcspRequest,
	ParsedOcspResponderId,
	ParsedOcspResponse,
	ParsedOcspSingleResponse,
	ParseOcspRequestErrorCode,
	ParseOcspRequestFailure,
	ParseOcspRequestResult,
	ParseOcspResponseErrorCode,
	ParseOcspResponseFailure,
	ParseOcspResponseResult,
	ValidateOcspResponseErrorCode,
	ValidateOcspResponseFailure,
	ValidateOcspResponseInput,
	ValidateOcspResponseResult,
	VerifyOcspResponseSignatureFailure,
	VerifyOcspResponseSignatureOptions,
	VerifyOcspResponseSignatureResult,
} from '#micro509/revocation/ocsp/model';
export {
	parseOcspRequestDer,
	parseOcspRequestDerOrThrow,
	parseOcspRequestPem,
	parseOcspRequestPemOrThrow,
} from '#micro509/revocation/ocsp/request';
export {
	parseOcspResponseDer,
	parseOcspResponseDerOrThrow,
	parseOcspResponsePem,
	parseOcspResponsePemOrThrow,
} from '#micro509/revocation/ocsp/response';
export { verifyOcspResponseSignature } from '#micro509/revocation/ocsp/signature';
export { validateOcspResponse } from '#micro509/revocation/ocsp/validate';
export type {
	IssuingDistributionPoint,
	IssuingDistributionPointBase,
	IssuingDistributionPointForAttributeCerts,
	IssuingDistributionPointForCaCerts,
	IssuingDistributionPointForUserCerts,
	ParsedIssuingDistributionPoint,
	ParsedIssuingDistributionPointBase,
	ParsedIssuingDistributionPointScope,
} from '#micro509/x509/extensions/model';
