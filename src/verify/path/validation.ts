/**
 * Validate a supplied certificate chain, its constraints and leaf purpose.
 *
 * @module
 */

import { DECODE_REFUSAL_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
import { OIDS } from '#micro509/internal/asn1/oids';
import type { CallerVerification, SignatureVerifier } from '#micro509/internal/crypto/sig-verify';
import { resolveSignatureVerifiers } from '#micro509/internal/crypto/sig-verify';
import { asciiLowercase } from '#micro509/internal/shared/idna';
import { presentedSmtpUtf8MailboxDomain } from '#micro509/internal/shared/mailbox';
import { normalizeValidationChain } from '#micro509/verify/certificates';
import {
	certificateSourceFailure,
	detail,
	failure,
	verifyFailureResult,
} from '#micro509/verify/errors';
import type {
	ValidateCandidatePathInput,
	ValidateCandidatePathResult,
	VerifyChainFailure,
	VerifyPurpose,
} from '#micro509/verify/model';
import { checkCandidatePolicy } from '#micro509/verify/path/candidate-policy';
import { evaluateNameConstraints } from '#micro509/verify/path/constraints';
import { createSpkiDistrustCheck } from '#micro509/verify/path/distrust';
import type { ValidationState } from '#micro509/verify/path/input';
import { buildValidationState } from '#micro509/verify/path/input';
import {
	authorityKeyIdentifierMismatch,
	describeDateTime,
	isWithinValidity,
	verifyCertificateSignature,
} from '#micro509/verify/path/issuer';
import { isNonNegativeInteger } from '#micro509/verify/path/limits';
import { evaluatePolicyChain } from '#micro509/verify/path/policy';
import type { PolicyValidationOutcome } from '#micro509/verify/path/policy-model';
import { pathWorkingParameters } from '#micro509/verify/path/working-key';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import { parseCertificateDerOrThrow } from '#micro509/x509/certificate/read';
import type { ExtendedKeyUsage } from '#micro509/x509/extensions/model';
import { compareDistinguishedNames, isSelfIssued } from '#micro509/x509/names/compare';
import type { SubjectAltName } from '#micro509/x509/names/model';
import { parsePresentedSrvName } from '#micro509/x509/names/profile';

/** Internal result from raw candidate-path validation before wrapping. */
type ValidateCandidatePathRawResult =
	| {
			readonly ok: true;
			readonly policyValidation: PolicyValidationOutcome;
	  }
	| VerifyChainFailure;

/**
 * OIDs of extensions this verifier processes during path validation.
 * Per RFC 5280 §6.1, certificates with unrecognized critical extensions
 * that are not in this set must be rejected.
 */
const PROCESSED_EXTENSION_OIDS: ReadonlySet<string> = new Set([
	OIDS.basicConstraints,
	OIDS.keyUsage,
	OIDS.extendedKeyUsage,
	OIDS.subjectAltName,
	OIDS.issuerAltName,
	OIDS.nameConstraints,
	OIDS.authorityKeyIdentifier,
	OIDS.subjectKeyIdentifier,
	OIDS.authorityInfoAccess,
	OIDS.cRLDistributionPoints,
	OIDS.certificatePolicies,
	OIDS.policyMappings,
	OIDS.policyConstraints,
	OIDS.inhibitAnyPolicy,
	OIDS.noRevAvail,
]);

/**
 * Validates a pre-built certificate chain for time, constraints, policy, and
 * optionally leaf purpose. Wrap the result of {@linkcode buildCandidatePath}.
 */
export async function validateCandidatePath(
	input: ValidateCandidatePathInput,
): Promise<ValidateCandidatePathResult> {
	const normalized = normalizeValidationChain(input.chain);
	if (!normalized.ok) {
		const { error, index } = normalized;
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		if (refusal !== undefined) {
			return verifyFailureResult(
				failure(refusal.code, refusal.message, index, detail({ actual: refusal.message })),
			);
		}
		return verifyFailureResult(
			failure(
				'malformed',
				'certificate input is malformed',
				index,
				detail({
					actual: error instanceof Error ? error.message : 'certificate input is malformed',
				}),
			),
		);
	}
	const result = await validateCandidatePathRaw({ ...input, chain: normalized.chain });
	return result.ok
		? validateCandidatePathSuccessResult(result.policyValidation)
		: verifyFailureResult(result);
}

/**
 * Validates a pre-built candidate path: time window, critical extensions,
 * inter-certificate signatures, CA/keyUsage/AKI constraints, pathLength,
 * policy processing, name constraints, and leaf purpose checks.
 *
 * Construction authenticates the final certificate against a trusted root
 * or bare anchor. Here we recheck signatures between adjacent certificates.
 */
async function validateCandidatePathRaw(
	input: ValidateCandidatePathInput,
): Promise<ValidateCandidatePathRawResult> {
	const distrust = createSpkiDistrustCheck(input.distrustedSpkiSha256);
	if (
		input.distrustedSpkiSha256?.length &&
		input.anchorCertificateInChain === false &&
		input.trustAnchor === undefined
	) {
		throw new RangeError('trustAnchor is required to check distrust on a path with a bare anchor');
	}
	if (
		input.pathPolicy !== undefined &&
		input.anchorCertificateInChain === false &&
		input.trustAnchor === undefined
	) {
		throw new RangeError('trustAnchor is required to apply pathPolicy with a bare anchor');
	}
	const chain = input.chain;
	const distrustFailure = await validatePathDistrust(input, distrust);
	if (distrustFailure !== undefined) return distrustFailure;
	const at = input.at ?? new Date();
	const validationStateResult = buildValidationState(input, chain.length);
	if (!validationStateResult.ok) {
		return validationStateResult;
	}
	const leaf = chain[0];

	if (leaf === undefined) {
		return failure('issuer_not_found', 'chain is empty', 0);
	}

	const verifiers = resolveSignatureVerifiers(input.signatureVerifiers);
	const workingParameters = pathWorkingParameters(input);
	const selfSignedLeafFailure = await validateSelfSignedLeafAllowed(leaf, chain.length, input, {
		verifiers,
		workingParameters: { parametersDer: workingParameters(0) },
	});
	if (selfSignedLeafFailure !== undefined) return selfSignedLeafFailure;
	const certificateFailure = await validatePathCertificates(
		chain,
		at,
		input.rejectOversizedDisplayText === true,
		verifiers,
		workingParameters,
	);
	if (certificateFailure !== undefined) return certificateFailure;
	if (input.pathPolicy !== undefined) {
		const rejected = await checkCandidatePolicy(
			input.pathPolicy,
			chain,
			at,
			input.anchorCertificateInChain === false ? input.trustAnchor : undefined,
		);
		if (rejected !== undefined) return rejected;
	}
	const pathLengthFailure = validatePathLengthConstraints(chain);
	if (pathLengthFailure !== undefined) return pathLengthFailure;
	const policyResult = validatePolicyAndNameConstraints(
		chain,
		validationStateResult.value,
		input.anchorCertificateInChain ?? true,
	);
	if (!policyResult.ok) return policyResult;

	return validateLeaf(leaf, input, policyResult.policyValidation);
}

/** Checks signed certificate SPKIs and the separately supplied bare anchor. */
async function validatePathDistrust(
	input: ValidateCandidatePathInput,
	distrust: (spki: Uint8Array) => Promise<string | undefined>,
): Promise<VerifyChainFailure | undefined> {
	if (!input.distrustedSpkiSha256?.length) return undefined;
	for (const [index, certificate] of input.chain.entries()) {
		let parsed: ParsedCertificate;
		try {
			parsed = parseCertificateDerOrThrow(certificate.der);
		} catch (error) {
			return { ...certificateSourceFailure(error, undefined), index };
		}
		const hash = await distrust(parsed.subjectPublicKeyInfoDer);
		if (hash !== undefined) {
			return failure(
				'public_key_distrusted',
				'certificate public key is explicitly distrusted',
				index,
				detail({ subjectCommonName: parsed.subject.values.commonName, actual: hash }),
			);
		}
	}
	if (input.trustAnchor !== undefined) {
		const hash = await distrust(input.trustAnchor.subjectPublicKeyInfoDer);
		if (hash !== undefined) {
			return failure(
				'public_key_distrusted',
				'bare trust anchor public key is explicitly distrusted',
				undefined,
				detail({ actual: hash }),
			);
		}
	}
	return undefined;
}

/**
 * RFC 5280 §3.2 makes a self-issued certificate self-signed only when the
 * public key it binds verifies its signature, with the parameters its path
 * gives that key (RFC 5280 §6.1.4 (e)).
 */
async function validateSelfSignedLeafAllowed(
	leaf: ParsedCertificate,
	chainLength: number,
	input: ValidateCandidatePathInput,
	verification: CallerVerification,
): Promise<VerifyChainFailure | undefined> {
	if (chainLength !== 1 || !isSelfIssued(leaf) || input.allowSelfSignedLeaf === true)
		return undefined;
	const selfSignature = await verifyCertificateSignature(leaf, leaf, verification);
	if (!selfSignature.ok || !selfSignature.valid) return undefined;
	return failure(
		'self_signed_leaf_not_allowed',
		'self-signed leaf not allowed',
		0,
		detail({ subjectCommonName: leaf.subject.values.commonName }),
	);
}

/** Validates every certificate and issuer relationship in a candidate path. */
async function validatePathCertificates(
	chain: readonly ParsedCertificate[],
	at: Date,
	rejectOversizedDisplayText: boolean,
	verifiers: ReadonlyMap<string, SignatureVerifier>,
	workingParameters: (issuerIndex: number) => Uint8Array | undefined,
): Promise<VerifyChainFailure | undefined> {
	for (let index = 0; index < chain.length; index += 1) {
		const current = chain[index];
		if (current === undefined) return failure('issuer_not_found', 'chain element missing', index);
		const certificateValidation = validateCertificateAtPathIndex(current, index, at);
		if (certificateValidation !== undefined) return certificateValidation;
		if (rejectOversizedDisplayText) {
			const displayTextValidation = validateDisplayTextAtPathIndex(current, index);
			if (displayTextValidation !== undefined) return displayTextValidation;
		}
		const issuerValidation = await validatePathIssuerAtIndex(
			chain,
			current,
			index,
			verifiers,
			workingParameters,
		);
		if (issuerValidation !== undefined) return issuerValidation;
	}
	return undefined;
}

/** RFC 5280 §4.2.1.4 bounds a DisplayText at 200 characters; PKITS 4.8.19 lets the application reject a longer explicitText. */
function validateDisplayTextAtPathIndex(
	current: ParsedCertificate,
	index: number,
): VerifyChainFailure | undefined {
	for (const policy of current.certificatePolicies ?? []) {
		for (const qualifier of policy.policyQualifiers ?? []) {
			if (qualifier.type !== 'userNotice') {
				continue;
			}
			const oversized = [
				['explicitText', 'explicitText', qualifier.oversizedExplicitText],
				[
					'noticeRefOrganization',
					'noticeRef organization',
					qualifier.noticeRef?.oversizedOrganization,
				],
			] as const;
			for (const [field, label, size] of oversized) {
				if (size === undefined) {
					continue;
				}
				return failure(
					'display_text_oversized',
					`certificate policy ${policy.policyIdentifier} carries a user notice ${label} of ${String(size.characters)} characters`,
					index,
					detail({
						subjectCommonName: current.subject.values.commonName,
						expected: String(size.limit),
						actual: String(size.characters),
						userNoticeField: field,
					}),
				);
			}
		}
	}
	return undefined;
}

async function validatePathIssuerAtIndex(
	chain: readonly ParsedCertificate[],
	current: ParsedCertificate,
	index: number,
	verifiers: ReadonlyMap<string, SignatureVerifier>,
	workingParameters: (issuerIndex: number) => Uint8Array | undefined,
): Promise<VerifyChainFailure | undefined> {
	if (index === chain.length - 1) return undefined;
	const issuer = chain[index + 1];
	if (issuer === undefined) return failure('issuer_not_found', 'issuer missing', index);
	return await validateIssuerAtPathIndex(
		current,
		issuer,
		index,
		verifiers,
		workingParameters(index + 1),
	);
}

/** Counts non-self-issued CA certificates in positions 1..(index-1) for pathLength checking. */
function countCaCertificatesBelowParsed(
	chain: readonly ParsedCertificate[],
	index: number,
): number {
	let total = 0;
	for (let cursor = 1; cursor < index; cursor += 1) {
		const certificate = chain[cursor];
		if (certificate?.basicConstraints?.ca === true && !isSelfIssued(certificate)) {
			total += 1;
		}
	}
	return total;
}

function validatePathLengthConstraints(
	chain: readonly ParsedCertificate[],
): VerifyChainFailure | undefined {
	for (let index = 1; index < chain.length; index += 1) {
		const current = chain[index];
		if (current === undefined) return failure('issuer_not_found', 'chain element missing', index);
		const maxCaBelow = countCaCertificatesBelowParsed(chain, index);
		const pathLength = current.basicConstraints?.pathLength;
		if (isNonNegativeInteger(pathLength) && maxCaBelow > pathLength) {
			return pathLengthExceededFailure(current, index, pathLength, maxCaBelow);
		}
	}
	return undefined;
}

function pathLengthExceededFailure(
	certificate: ParsedCertificate,
	index: number,
	pathLength: number,
	maxCaBelow: number,
): VerifyChainFailure {
	return failure(
		'path_length_exceeded',
		'path length constraint exceeded',
		index,
		detail({
			subjectCommonName: certificate.subject.values.commonName,
			expected: String(pathLength),
			actual: String(maxCaBelow),
		}),
	);
}

function validatePolicyAndNameConstraints(
	chain: readonly ParsedCertificate[],
	validationState: ValidationState,
	anchorInChain: boolean,
): ValidateCandidatePathRawResult {
	const policyResult = evaluatePolicyChain(chain, validationState.policy, anchorInChain);
	if (!policyResult.ok) {
		return failure(
			policyResult.error.code,
			policyResult.error.message,
			0,
			detail({
				expected: policyResult.error.details?.expected,
				actual: policyResult.error.details?.actual,
			}),
		);
	}
	const nameConstraintResult = evaluateNameConstraints(
		chain,
		validationState.nameConstraints,
		anchorInChain,
	);
	return nameConstraintResult.ok
		? { ok: true, policyValidation: policyResult.value }
		: nameConstraintResult;
}

function validateCertificateAtPathIndex(
	current: ParsedCertificate,
	index: number,
	at: Date,
): VerifyChainFailure | undefined {
	if (!isWithinValidity(current, at)) {
		return failure(
			'certificate_expired',
			'certificate not valid at requested time',
			index,
			detail({
				subjectCommonName: current.subject.values.commonName,
				expected: describeDateTime(at),
				actual: `${describeDateTime(current.notBefore)}..${describeDateTime(current.notAfter)}`,
			}),
		);
	}
	const criticalFailure = validateCriticalExtensions(current, index);
	if (criticalFailure !== undefined) return criticalFailure;
	const noRevAvailConflict = findNoRevAvailConflict(current);
	if (noRevAvailConflict !== undefined) {
		return failure(
			'no_rev_avail_conflict',
			`certificate carries noRevAvail with ${noRevAvailConflict}`,
			index,
			detail({
				subjectCommonName: current.subject.values.commonName,
				actual: noRevAvailConflict,
			}),
		);
	}
	return validateEcDomainParametersAtPathIndex(current, index);
}

/**
 * RFC 9608 §3: a relying party MUST consider a certificate carrying noRevAvail
 * invalid when it also asserts cA, points at a CRL, or names an OCSP responder.
 */
function findNoRevAvailConflict(certificate: ParsedCertificate): string | undefined {
	if (certificate.noRevAvail !== true) return undefined;
	if (certificate.basicConstraints?.ca === true) return 'basicConstraints cA TRUE';
	if (certificate.crlDistributionPoints !== undefined) return 'cRLDistributionPoints';
	if (certificate.extensions.some((extension) => extension.oid === OIDS.freshestCRL)) {
		return 'freshestCRL';
	}
	if (certificate.authorityInfoAccess?.some((entry) => entry.method === 'ocsp') === true) {
		return 'an id-ad-ocsp authorityInfoAccess entry';
	}
	return undefined;
}

/**
 * RFC 5480 §2.1.1 admits only the namedCurve alternative of ECParameters, and
 * requires clients to reject a certificate whose elliptic curve domain
 * parameters are not present.
 */
function validateEcDomainParametersAtPathIndex(
	current: ParsedCertificate,
	index: number,
): VerifyChainFailure | undefined {
	if (
		current.publicKeyAlgorithmOid !== OIDS.ecPublicKey ||
		current.publicKeyParametersOid !== undefined
	) {
		return undefined;
	}
	return failure(
		'ec_domain_parameters_missing',
		'elliptic curve public key carries no namedCurve domain parameters',
		index,
		detail({
			subjectCommonName: current.subject.values.commonName,
			expected: 'namedCurve OBJECT IDENTIFIER',
			actual:
				current.publicKeyAlgorithmParametersDer === undefined
					? 'absent'
					: `tag 0x${(current.publicKeyAlgorithmParametersDer[0] ?? 0).toString(16).padStart(2, '0')}`,
		}),
	);
}

async function validateIssuerAtPathIndex(
	current: ParsedCertificate,
	issuer: ParsedCertificate,
	index: number,
	verifiers: ReadonlyMap<string, SignatureVerifier>,
	workingParametersDer: Uint8Array | undefined,
): Promise<VerifyChainFailure | undefined> {
	if (!compareDistinguishedNames(current.issuer, issuer.subject)) {
		return failure(
			'issuer_not_found',
			'issuer distinguished name does not match the candidate issuer subject',
			index,
			detail({
				subjectCommonName: current.subject.values.commonName,
				issuerCommonName: issuer.subject.values.commonName,
			}),
		);
	}
	const signatureResult = await verifyCertificateSignature(current, issuer, {
		verifiers,
		workingParameters: { parametersDer: workingParametersDer },
	});
	if (!signatureResult.ok) {
		return failure(
			signatureResult.code,
			signatureResult.reason,
			index,
			detail({
				subjectCommonName: current.subject.values.commonName,
				issuerCommonName: issuer.subject.values.commonName,
				actual: signatureResult.reason,
			}),
		);
	}
	if (!signatureResult.valid) {
		return failure(
			'signature_invalid',
			'certificate signature does not verify',
			index,
			detail({
				subjectCommonName: current.subject.values.commonName,
				issuerCommonName: issuer.subject.values.commonName,
			}),
		);
	}
	return validateIssuerConstraintsAtPathIndex(current, issuer, index);
}

function validateIssuerConstraintsAtPathIndex(
	current: ParsedCertificate,
	issuer: ParsedCertificate,
	index: number,
): VerifyChainFailure | undefined {
	if (issuer.basicConstraints?.ca !== true) {
		return failure(
			'ca_required',
			'issuer must be a CA certificate',
			index + 1,
			detail({
				subjectCommonName: issuer.subject.values.commonName,
			}),
		);
	}
	if (issuer.keyUsage !== undefined && !issuer.keyUsage.flags.includes('keyCertSign')) {
		return failure(
			'key_cert_sign_required',
			'issuer missing keyCertSign',
			index + 1,
			detail({
				subjectCommonName: issuer.subject.values.commonName,
			}),
		);
	}
	if (!authorityKeyIdentifierMismatch(current, issuer)) {
		return undefined;
	}
	return failure(
		'authority_key_identifier_mismatch',
		'authorityKeyIdentifier does not match issuer subjectKeyIdentifier',
		index,
		detail({
			subjectCommonName: current.subject.values.commonName,
			issuerCommonName: issuer.subject.values.commonName,
			expected: issuer.subjectKeyIdentifier,
			actual: current.authorityKeyIdentifier,
		}),
	);
}

/** Enforces purpose-specific constraints on the leaf certificate (CA flag or EKU). */
function validateLeaf(
	leaf: ParsedCertificate,
	input: {
		readonly purpose?: VerifyPurpose;
	},
	policyValidation: PolicyValidationOutcome,
): ValidateCandidatePathRawResult {
	const purpose = input.purpose;
	if (purpose !== undefined) {
		if (purpose === 'ca') {
			if (leaf.basicConstraints?.ca !== true) {
				return failure(
					'ca_required',
					'leaf is not a CA certificate',
					0,
					detail({
						subjectCommonName: leaf.subject.values.commonName,
					}),
				);
			}
		} else if (leaf.extendedKeyUsage !== undefined && !leaf.extendedKeyUsage.includes(purpose)) {
			return failure(
				'extended_key_usage_invalid',
				`leaf missing EKU ${purpose}`,
				0,
				detail({
					subjectCommonName: leaf.subject.values.commonName,
					expected: purpose,
					actual: leaf.extendedKeyUsage.map(formatEku).join(','),
				}),
			);
		}
	}
	return { ok: true, policyValidation };
}

function validateCriticalExtensions(
	certificate: ParsedCertificate,
	index: number,
): VerifyChainFailure | undefined {
	for (const { critical, oid } of certificate.extensions) {
		if (!critical) continue;

		// RFC 5280 §4.2 requires processing the entire critical SAN, even when
		// another entry matches the requested service identity.
		const unprocessedName =
			oid === OIDS.subjectAltName
				? certificate.subjectAltNames?.find(isUninterpretedGeneralName)
				: undefined;
		if (unprocessedName === undefined && PROCESSED_EXTENSION_OIDS.has(oid)) continue;

		return failure(
			'unrecognized_critical_extension',
			unprocessedName === undefined
				? `certificate contains unrecognized critical extension ${oid}`
				: `cannot process ${unprocessedName.type} in critical subjectAltName (${oid})`,
			index,
			detail({
				subjectCommonName: certificate.subject.values.commonName,
				actual: oid,
				unprocessedSubjectAltNameType: unprocessedName?.type,
			}),
		);
	}
	return undefined;
}

function isUninterpretedGeneralName(name: SubjectAltName): boolean {
	switch (name.type) {
		case 'srv':
			return parsePresentedSrvName(asciiLowercase(name.value)) === undefined;
		case 'smtpUtf8Mailbox':
			return presentedSmtpUtf8MailboxDomain(name.value) === undefined;
		case 'dns':
		case 'ip':
		case 'email':
		case 'uri':
		case 'directoryName':
		case 'registeredID':
			return false;
		case 'otherName':
		case 'upn':
		case 'krb5PrincipalName':
		case 'x400Address':
		case 'ediPartyName':
		case 'unknown':
			return true;
	}
}

/** Wraps a policy outcome into the validate-candidate-path success result shape. */
function validateCandidatePathSuccessResult(
	policyValidation: PolicyValidationOutcome,
): Extract<ValidateCandidatePathResult, { readonly ok: true }> {
	return {
		ok: true,
		value: { policyValidation },
	};
}

/** Formats an EKU value as a human-readable string (name or raw OID). */
function formatEku(value: ExtendedKeyUsage): string {
	return typeof value === 'string' ? value : value.value;
}
