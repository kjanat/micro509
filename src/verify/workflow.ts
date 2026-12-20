/**
 * Verify certificate paths, match service identities and evaluate optional revocation evidence.
 *
 * @module
 */

import type { SignatureVerifiers } from '#micro509/internal/crypto/sig-verify';
import { parseIpAddressToBytes } from '#micro509/internal/shared/ip';
import { checkChainRevocation } from '#micro509/revocation/chain';
import type { CrlSource } from '#micro509/revocation/crl/model';
import type {
	CheckChainRevocationValue,
	RevocationCertificateSource,
	RevocationPolicy,
	TrustedOcspResponder,
} from '#micro509/revocation/model';
import { assertClockSkew, assertCrlMaxAge } from '#micro509/revocation/options';
import type { TrustAnchor } from '#micro509/verify/anchors';
import { carriesTrustAnchorKey } from '#micro509/verify/anchors';
import { reparseCertificateForTrust } from '#micro509/verify/certificates';
import type { EkuCheckPurpose } from '#micro509/verify/eku';
import { checkExtendedKeyUsage } from '#micro509/verify/eku';
import { detail, failure, verifyFailureResult } from '#micro509/verify/errors';
import type { ServiceIdentityInput } from '#micro509/verify/identity';
import { matchServiceIdentity } from '#micro509/verify/identity';
import type {
	BuildCandidatePathInput,
	CandidatePath,
	CandidatePathPolicy,
	CertificateSource,
	VerifiedCertificateChain,
	VerifyChainFailure,
	VerifyChainResult,
	VerifyPathInput,
	VerifyPurpose,
} from '#micro509/verify/model';
import { verifyPath } from '#micro509/verify/path';
import type { InitialNameConstraintsInput } from '#micro509/verify/path/constraint-model';
import type { NestedValidationInputs } from '#micro509/verify/path/input';
import { copyValidationInputs, isRecord } from '#micro509/verify/path/input';
import type { PolicyValidationInput } from '#micro509/verify/path/policy-model';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';

/** Input for chain-level revocation checking in {@linkcode verifyCertificateChain}. */
export interface ChainRevocationInput {
	/** CRLs to evaluate. */
	readonly crls?: readonly CrlSource[];
	/** OCSP responses to evaluate (PEM strings or DER bytes). */
	readonly ocspResponses?: readonly (string | Uint8Array)[];
	/** Extra certs for indirect CRL issuers / delegated OCSP responders. */
	readonly extraCertificates?: readonly RevocationCertificateSource[];
	/** Issuer-scoped trusted OCSP responders (RFC 6960 §4.2.2.2 criterion 1). */
	readonly trustedOcspResponders?: readonly TrustedOcspResponder[];
	/** Revocation policy. */
	readonly policy?: RevocationPolicy;
}

/** Input for {@linkcode verifyCertificateChain}. Combines path-building, validation, and identity options. */
export interface VerifyCertificateChainInput
	extends PolicyValidationInput,
		InitialNameConstraintsInput {
	/** Optional filter applied to each anchored candidate before validation. */
	readonly pathPolicy?: CandidatePathPolicy;
	/**
	 * SHA-256 hashes of complete DER SubjectPublicKeyInfo values to distrust.
	 * Supply 64 hexadecimal characters per hash (case-insensitive, no separators).
	 * Defaults to an empty list. Malformed entries throw RangeError.
	 * Applies to every path certificate and bare trust anchor, before revocation.
	 * A match returns `public_key_distrusted`, with the hash in `details.actual`.
	 */
	readonly distrustedSpkiSha256?: readonly string[];
	/** Nested policy validation overrides. */
	readonly policy?: PolicyValidationInput;
	/** Nested name constraint overrides. */
	readonly nameConstraints?: InitialNameConstraintsInput;
	/** End-entity certificate to verify. */
	readonly leaf: CertificateSource;
	/** Intermediate CA certificates available for path building. */
	readonly intermediates?: readonly CertificateSource[];
	/** Trusted root CA certificates. */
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
	 * function throws `RangeError`. The same verifiers check CRL and OCSP
	 * signatures under `revocation`.
	 */
	readonly signatureVerifiers?: SignatureVerifiers;
	/** Leaf purpose constraint to enforce during validation. */
	readonly purpose?: VerifyPurpose;
	/** DNS/IP/URI/SRV identity to match against the leaf's SAN. */
	readonly serviceIdentity?: ServiceIdentityInput;
	/** When `true`, allows a self-signed leaf. Defaults to `false`. */
	readonly allowSelfSignedLeaf?: boolean;
	/**
	 * When `true`, rejects a certificate whose user notice `explicitText` or
	 * `noticeRef` organization exceeds 200 characters with
	 * `display_text_oversized`. Defaults to `false`, and the parsed certificate
	 * reports such a value as `oversizedExplicitText` or `oversizedOrganization`.
	 */
	readonly rejectOversizedDisplayText?: boolean;
	/** Optional revocation checking. */
	readonly revocation?: ChainRevocationInput;
}

// Validation profile inputs

/** Input for {@linkcode validateForTlsServer}. Enforces `serverAuth` EKU and optional DNS/IP identity matching. */
export interface ValidateForTlsServerInput
	extends BuildCandidatePathInput,
		PolicyValidationInput,
		InitialNameConstraintsInput {
	/** Nested policy validation overrides. */
	readonly policy?: PolicyValidationInput;
	/** Nested name constraint overrides. */
	readonly nameConstraints?: InitialNameConstraintsInput;
	/** End-entity certificate to verify. */
	readonly leaf: CertificateSource;
	/** Intermediate CA certificates. */
	readonly intermediates?: readonly CertificateSource[];
	/** Trusted root CA certificates. */
	readonly roots: readonly CertificateSource[];
	/** Bare trust anchors. */
	readonly trustAnchors?: readonly TrustAnchor[];
	/** Validation time. Defaults to `new Date()`. */
	readonly at?: Date;
	/** DNS/IP identity to match against the leaf's SAN. */
	readonly serviceIdentity?: ServiceIdentityInput;
}

/** Input for {@linkcode validateForTlsClient}. Enforces `clientAuth` EKU. */
export interface ValidateForTlsClientInput
	extends BuildCandidatePathInput,
		PolicyValidationInput,
		InitialNameConstraintsInput {
	/** Nested policy validation overrides. */
	readonly policy?: PolicyValidationInput;
	/** Nested name constraint overrides. */
	readonly nameConstraints?: InitialNameConstraintsInput;
}
/** Input for {@linkcode validateForCodeSigning}. Enforces `codeSigning` EKU. */
export interface ValidateForCodeSigningInput
	extends BuildCandidatePathInput,
		PolicyValidationInput,
		InitialNameConstraintsInput {
	/** Nested policy validation overrides. */
	readonly policy?: PolicyValidationInput;
	/** Nested name constraint overrides. */
	readonly nameConstraints?: InitialNameConstraintsInput;
}
/** Input for {@linkcode validateForCa}. Enforces `basicConstraints.ca` on the leaf. */
export interface ValidateForCaInput
	extends BuildCandidatePathInput,
		PolicyValidationInput,
		InitialNameConstraintsInput {
	/** Nested policy validation overrides. */
	readonly policy?: PolicyValidationInput;
	/** Nested name constraint overrides. */
	readonly nameConstraints?: InitialNameConstraintsInput;
}

/** Pass/fail result for a single validation check (carries no value on success). */
type ValidationCheckResult =
	| {
			readonly ok: true;
	  }
	| VerifyChainFailure;

/**
 * Builds a certification path with {@linkcode buildCandidatePath}, then
 * checks time, constraints, policy and purpose with {@linkcode validateCandidatePath}.
 * If configured, service identity matching follows path validation and
 * revocation checking runs last.
 *
 * Success authenticates the certification path of `leaf`. Authenticating a
 * remote peer also takes the transport's proof that the peer holds the leaf's
 * private key: pass the certificate the handshake authenticated as `leaf`,
 * the rest of the peer's chain as `intermediates`, and apply authorization to
 * `value.leaf`.
 *
 * @example
 * ```ts
 * import { verifyCertificateChain } from 'micro509';
 *
 * const result = await verifyCertificateChain({
 *   leaf: serverCertPem,
 *   intermediates: [intermediatePem],
 *   roots: [rootCaPem],
 *   purpose: 'serverAuth',
 *   serviceIdentity: { type: 'dns', value: 'example.com' },
 * });
 * if (!result.ok) {
 *   console.error(result.error.code, result.error.message);
 * }
 * ```
 */
export async function verifyCertificateChain(
	callerInput: VerifyCertificateChainInput,
): Promise<VerifyChainResult> {
	const { serviceIdentity, revocation, ...pathInput } = {
		...callerInput,
		at: callerInput.at ?? new Date(),
	};
	if (pathInput.distrustedSpkiSha256 !== undefined) {
		pathInput.distrustedSpkiSha256 = [...pathInput.distrustedSpkiSha256];
	}
	assertCrlMaxAge(revocation?.policy?.crlMaxAgeMs);
	assertClockSkew(revocation?.policy?.clockSkewMs);

	const path = await verifyPath(pathInput);
	if (!path.ok) return path;
	if (serviceIdentity !== undefined) {
		const identity = validateServiceIdentity(path.value.leaf, serviceIdentity);
		if (!identity.ok) return verifyFailureResult(identity);
	}
	if (revocation !== undefined) {
		const denial = await validateVerifiedChainRevocation(path.value, revocation, pathInput);
		if (denial !== undefined) return denial;
	}
	return path;
}

/**
 * The bare anchor that issued the last certificate of `path`. A path that ends
 * with the anchor's own certificate has none: that certificate is the anchor,
 * which revocation checking leaves out.
 */
function revocationTrustAnchor(path: CandidatePath): TrustAnchor | undefined {
	const top = path.chain[path.chain.length - 1];
	if (path.trustAnchor === undefined || top === undefined) return undefined;
	return carriesTrustAnchorKey(top, path.trustAnchor) ? undefined : path.trustAnchor;
}

/** Applies optional revocation evidence to an otherwise verified certificate chain. */
async function validateVerifiedChainRevocation(
	path: CandidatePath,
	revocation: ChainRevocationInput,
	input: Pick<VerifyPathInput, 'at' | 'signatureVerifiers' | 'distrustedSpkiSha256'>,
): Promise<VerifyChainResult | undefined> {
	const { distrustedSpkiSha256 } = input;
	const trustAnchor = revocationTrustAnchor(path);
	const revocationResult = await checkChainRevocation({
		chain: path.chain,
		...(trustAnchor !== undefined && { trustAnchor }),
		...(revocation.crls !== undefined ? { crls: revocation.crls } : {}),
		...(revocation.ocspResponses !== undefined ? { ocspResponses: revocation.ocspResponses } : {}),
		...(revocation.extraCertificates !== undefined
			? { extraCertificates: revocation.extraCertificates }
			: {}),
		...(revocation.trustedOcspResponders !== undefined
			? { trustedOcspResponders: revocation.trustedOcspResponders }
			: {}),
		...(revocation.policy !== undefined ? { policy: revocation.policy } : {}),
		...(input.at !== undefined ? { at: input.at } : {}),
		...(input.signatureVerifiers !== undefined
			? { signatureVerifiers: input.signatureVerifiers }
			: {}),
		...(distrustedSpkiSha256 !== undefined ? { distrustedSpkiSha256 } : {}),
	});
	return revocationResult.value.decision === 'deny'
		? revocationFailureResult(revocationResult.value)
		: undefined;
}

function revocationFailureResult(value: CheckChainRevocationValue): VerifyChainResult {
	const firstRevoked = value.summary.revokedCertificates[0];
	if (firstRevoked !== undefined) {
		return verifyFailureResult(
			failure(
				'certificate_revoked',
				`certificate revoked: ${firstRevoked.subject.values.commonName ?? 'unknown'}`,
				revocationFailureIndex(value, 'revoked'),
				detail({ subjectCommonName: firstRevoked.subject.values.commonName }),
			),
		);
	}
	const firstIndeterminate = value.summary.indeterminateCertificates[0];
	const indeterminateReasons = value.certificates.find(
		(certificate) => certificate.status === 'indeterminate',
	)?.indeterminateReasons;
	return verifyFailureResult(
		failure(
			'revocation_indeterminate',
			`revocation status indeterminate: ${firstIndeterminate?.subject.values.commonName ?? 'unknown'}`,
			revocationFailureIndex(value, 'indeterminate'),
			detail({
				subjectCommonName: firstIndeterminate?.subject.values.commonName,
				actual: indeterminateReasons?.join(', '),
			}),
		),
	);
}

/** Revocation evaluates each non-anchor chain certificate in path order. */
function revocationFailureIndex(
	value: CheckChainRevocationValue,
	status: 'revoked' | 'indeterminate',
): number | undefined {
	const index = value.certificates.findIndex((certificate) => certificate.status === status);
	return index < 0 ? undefined : index;
}

// Validation profiles

/** Extracts defined optional fields from a base input for safe forwarding. */
function baseChainInput(
	input: BuildCandidatePathInput &
		PolicyValidationInput &
		InitialNameConstraintsInput &
		NestedValidationInputs,
): VerifyCertificateChainInput {
	return {
		leaf: input.leaf,
		roots: input.roots,
		...(input.intermediates !== undefined && {
			intermediates: input.intermediates,
		}),
		...(input.trustAnchors !== undefined && {
			trustAnchors: input.trustAnchors,
		}),
		...(input.at !== undefined && { at: input.at }),
		...(input.pathPolicy !== undefined && { pathPolicy: input.pathPolicy }),
		...(input.maxPathBuildingChecks !== undefined && {
			maxPathBuildingChecks: input.maxPathBuildingChecks,
		}),
		...(input.distrustedSpkiSha256 !== undefined && {
			distrustedSpkiSha256: input.distrustedSpkiSha256,
		}),
		...(input.signatureVerifiers !== undefined && {
			signatureVerifiers: input.signatureVerifiers,
		}),
		...copyValidationInputs(input),
	};
}

/**
 * Validates a certificate chain for TLS server use:
 * chain verification + `serverAuth` EKU (leaf + intermediate propagation)
 * + DNS/IP identity matching.
 *
 * @example
 * ```ts
 * import { validateForTlsServer } from 'micro509';
 *
 * const result = await validateForTlsServer({
 *   leaf: serverCertPem,
 *   roots: [rootCaPem],
 *   serviceIdentity: { type: 'dns', value: 'example.com' },
 * });
 * if (result.ok) {
 *   console.log('valid for', result.value.leaf.subject.values.commonName);
 * }
 * ```
 */
export async function validateForTlsServer(
	input: ValidateForTlsServerInput,
): Promise<VerifyChainResult> {
	const result = await verifyChainForExtendedKeyUsageProfile(input, 'serverAuth');
	if (!result.ok) {
		return result;
	}
	if (input.serviceIdentity !== undefined) {
		const serviceIdentityResult = validateServiceIdentity(result.value.leaf, input.serviceIdentity);
		if (!serviceIdentityResult.ok) {
			return verifyFailureResult(serviceIdentityResult);
		}
	}
	return result;
}

/**
 * Validates a certificate chain for TLS client use:
 * chain verification + `clientAuth` EKU (leaf + intermediate propagation).
 *
 * @example
 * ```ts
 * import { validateForTlsClient } from 'micro509';
 *
 * const result = await validateForTlsClient({
 *   leaf: clientCertPem,
 *   roots: [rootCaPem],
 * });
 * ```
 */
export function validateForTlsClient(input: ValidateForTlsClientInput): Promise<VerifyChainResult> {
	return verifyChainForExtendedKeyUsageProfile(input, 'clientAuth');
}

/**
 * Validates a certificate chain for code signing:
 * chain verification + `codeSigning` EKU (leaf + intermediate propagation).
 *
 * @example
 * ```ts
 * import { validateForCodeSigning } from 'micro509';
 *
 * const result = await validateForCodeSigning({
 *   leaf: codeSigningCertPem,
 *   roots: [rootCaPem],
 * });
 * ```
 */
export function validateForCodeSigning(
	input: ValidateForCodeSigningInput,
): Promise<VerifyChainResult> {
	return verifyChainForExtendedKeyUsageProfile(input, 'codeSigning');
}

/**
 * Validates a certificate chain for CA use:
 * chain verification + `basicConstraints.ca` check on the leaf.
 *
 * @example
 * ```ts
 * import { validateForCa } from 'micro509';
 *
 * const result = await validateForCa({
 *   leaf: intermediateCertPem,
 *   roots: [rootCaPem],
 * });
 * ```
 */
export function validateForCa(input: ValidateForCaInput): Promise<VerifyChainResult> {
	return verifyCertificateChain({
		...baseChainInput(input),
		purpose: 'ca',
	});
}

/** Matches the leaf's SAN against the requested service identity. */
function validateServiceIdentity(
	leaf: ParsedCertificate,
	serviceIdentity: ServiceIdentityInput,
): ValidationCheckResult {
	const malformedInput = validateServiceIdentityInput(serviceIdentity);
	if (!malformedInput.ok) {
		return malformedInput;
	}
	const result = matchServiceIdentity({
		certificate: reparseCertificateForTrust(leaf),
		serviceIdentity,
	});
	if (result.ok) {
		return { ok: true };
	}
	const error = result.error;
	if (error.code === 'service_identity_mismatch') {
		// SRV-ID service label mismatch — an identity mismatch, not malformed input
		return {
			ok: false,
			code: 'subject_alt_name_mismatch',
			message: error.message,
			index: 0,
			...(error.details === undefined ? {} : { details: error.details }),
		};
	}
	if (
		error.code !== 'subject_alt_name_mismatch' &&
		error.code !== 'common_name_fallback_suppressed' &&
		error.code !== 'malformed' &&
		error.code !== 'unsupported' &&
		error.code !== 'limit_exceeded'
	) {
		return failure(
			'subject_alt_name_mismatch',
			'service identity input is malformed',
			0,
			detail({ expected: serviceIdentity.value, actual: error.code }),
		);
	}
	return {
		ok: false,
		code: error.code,
		message: error.message,
		index: 0,
		...(error.details === undefined ? {} : { details: error.details }),
	};
}

function validateServiceIdentityInput(
	serviceIdentity: ServiceIdentityInput,
): ValidationCheckResult {
	if (!isRecord(serviceIdentity)) {
		return failure('malformed', 'service identity input is malformed', 0);
	}
	if (
		serviceIdentity.type !== 'dns' &&
		serviceIdentity.type !== 'ip' &&
		serviceIdentity.type !== 'uri' &&
		serviceIdentity.type !== 'srv'
	) {
		return failure(
			'malformed',
			'service identity input is malformed',
			0,
			detail({ actual: String(serviceIdentity.type) }),
		);
	}
	if (typeof serviceIdentity.value !== 'string') {
		return failure(
			'malformed',
			'service identity input is malformed',
			0,
			detail({ actual: serviceIdentity.type }),
		);
	}
	if (serviceIdentity.type === 'ip') {
		try {
			parseIpAddressToBytes(serviceIdentity.value);
		} catch {
			return failure(
				'malformed',
				'service identity input is malformed',
				0,
				detail({ expected: serviceIdentity.value, actual: 'ip' }),
			);
		}
	}
	return { ok: true };
}

/** Applies an EKU check to a successfully verified chain and maps failures to verify error codes. */
function applyEkuCheck(
	result: {
		readonly ok: true;
		readonly value: VerifiedCertificateChain;
	},
	purpose: EkuCheckPurpose,
): VerifyChainResult {
	const ekuCheck = checkExtendedKeyUsage(result.value.chain, purpose);
	if (!ekuCheck.ok) {
		return verifyFailureResult(
			failure(
				ekuCheck.code === 'leaf_eku_missing'
					? 'extended_key_usage_invalid'
					: 'intermediate_eku_constraint',
				ekuCheck.message,
				ekuCheck.index,
			),
		);
	}
	return result;
}

/** Verifies a chain then checks that all certificates permit the given EKU purpose. */
async function verifyChainForExtendedKeyUsageProfile(
	input: BuildCandidatePathInput & PolicyValidationInput & InitialNameConstraintsInput,
	purpose: EkuCheckPurpose,
): Promise<VerifyChainResult> {
	const result = await verifyCertificateChain(baseChainInput(input));
	if (!result.ok) {
		return result;
	}
	return applyEkuCheck(result, purpose);
}
