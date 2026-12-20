/**
 * Validate certificate chains, application purposes, and service identities.
 *
 * Start with {@linkcode verifyCertificateChain} and supply your trusted roots.
 * Use {@linkcode matchCertificateServiceIdentity} for identity matching alone,
 * or {@linkcode verifyCertificateSigningRequest} to check a CSR signature.
 *
 * @module micro509/verify
 */

export type {
	SignatureVerifier,
	SignatureVerifierInput,
	SignatureVerifiers,
} from '#micro509/internal/crypto/sig-verify';
export type { TrustAnchor } from '#micro509/verify/anchors';
export { trustAnchorFromCertificate } from '#micro509/verify/anchors';
export type {
	CsrSource,
	VerifyCertificateSigningRequestOptions,
	VerifyRequestFailure,
	VerifyRequestResult,
} from '#micro509/verify/csr';
export { verifyCertificateSigningRequest } from '#micro509/verify/csr';
export type { EkuCheckFailure, EkuCheckPurpose, EkuCheckResult } from '#micro509/verify/eku';
export { checkExtendedKeyUsage } from '#micro509/verify/eku';
export type {
	DnsServiceIdentityInput,
	IpServiceIdentityInput,
	MatchServiceIdentityErrorCode,
	MatchServiceIdentityFailure,
	MatchServiceIdentityFailureDetails,
	MatchServiceIdentityFailureResult,
	MatchServiceIdentityInput,
	MatchServiceIdentityResult,
	MatchServiceIdentitySuccess,
	ServiceIdentityInput,
	ServiceIdentityType,
	SrvServiceIdentityInput,
	UriServiceIdentityInput,
} from '#micro509/verify/identity';
export { matchCertificateServiceIdentity, matchServiceIdentity } from '#micro509/verify/identity';
export type {
	BuildCandidatePathInput,
	BuildCandidatePathResult,
	CandidatePath,
	CandidatePathAnchor,
	CandidatePathCertificates,
	CandidatePathPolicy,
	CertificateSource,
	ValidateCandidatePathInput,
	ValidateCandidatePathResult,
	ValidateCandidatePathSuccess,
	VerifiedCertificateChain,
	VerifiedPolicyOutcome,
	VerifyChainFailure,
	VerifyChainResult,
	VerifyErrorCode,
	VerifyFailureDetails,
	VerifyFailureSource,
	VerifyPurpose,
} from '#micro509/verify/model';
export { VERIFY_ERROR_CODES } from '#micro509/verify/model';
export { buildCandidatePath } from '#micro509/verify/path';
export type { InitialNameConstraintsInput } from '#micro509/verify/path/constraint-model';
export type {
	ConstrainedPolicy,
	PolicyValidationInput,
	PolicyValidationOutcome,
} from '#micro509/verify/path/policy-model';
export { validateCandidatePath } from '#micro509/verify/path/validation';
export type {
	ChainRevocationInput,
	ValidateForCaInput,
	ValidateForCodeSigningInput,
	ValidateForTlsClientInput,
	ValidateForTlsServerInput,
	VerifyCertificateChainInput,
} from '#micro509/verify/workflow';
export {
	validateForCa,
	validateForCodeSigning,
	validateForTlsClient,
	validateForTlsServer,
	verifyCertificateChain,
} from '#micro509/verify/workflow';
export { isSelfIssued as isSelfIssuedCertificate } from '#micro509/x509/names/compare';
