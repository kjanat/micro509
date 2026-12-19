/**
 * Build and validate certification paths for end certificates and delegated signers.
 *
 * @module
 */

import { resolveSignatureVerifiers } from '#micro509/internal/crypto/sig-verify';
import {
	certificateSourceFailure,
	detail,
	failure,
	verifyFailureResult,
} from '#micro509/verify/errors';
import type {
	BuildCandidatePathInput,
	BuildCandidatePathResult,
	CandidatePath,
	CertificateSource,
	VerifyChainFailure,
	VerifyChainResult,
	VerifyFailureDetails,
	VerifyFailureSource,
	VerifyPathInput,
} from '#micro509/verify/model';
import { createSpkiDistrustCheck } from '#micro509/verify/path/distrust';
import { copyValidationInputs } from '#micro509/verify/path/input';
import { signatureChecksWith } from '#micro509/verify/path/issuer';
import { assertPathBuildingChecks } from '#micro509/verify/path/limits';
import { buildChainInternal } from '#micro509/verify/path/search';
import { validateCandidatePath } from '#micro509/verify/path/validation';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import { parseCertificatesFromSource } from '#micro509/x509/source';

/** Build and validate one path with the same evaluation time in both phases. */
export async function verifyPath(input: VerifyPathInput): Promise<VerifyChainResult> {
	const at = input.at ?? new Date();
	const buildResult = await buildCandidatePath({ ...input, at });
	if (!buildResult.ok) {
		return buildResult;
	}

	const validateResult = await validateCandidatePath({
		chain: buildResult.value.chain,
		anchorCertificateInChain: buildResult.value.anchorCertificateInChain,
		...(buildResult.value.trustAnchor !== undefined && {
			trustAnchor: buildResult.value.trustAnchor,
		}),
		...(input.distrustedSpkiSha256 !== undefined && {
			distrustedSpkiSha256: input.distrustedSpkiSha256,
		}),
		...(input.signatureVerifiers !== undefined && {
			signatureVerifiers: input.signatureVerifiers,
		}),
		at,
		...(input.purpose !== undefined && { purpose: input.purpose }),
		...copyValidationInputs(input),
		...(input.allowSelfSignedLeaf !== undefined && {
			allowSelfSignedLeaf: input.allowSelfSignedLeaf,
		}),
		...(input.rejectOversizedDisplayText !== undefined && {
			rejectOversizedDisplayText: input.rejectOversizedDisplayText,
		}),
	});
	if (!validateResult.ok) {
		return validateResult;
	}
	return {
		ok: true,
		value: {
			...buildResult.value,
			policyValidation: validateResult.value.policyValidation,
		},
	};
}

/**
 * Builds a signature-verified path from a leaf certificate to a trusted root.
 *
 * Parses the supplied certificates, walks the issuer chain, and returns the
 * first path whose links and optional `pathPolicy` pass. Each link checks
 * the signature, the issuer's validity period, CA and keyCertSign constraints,
 * path length, and key identifiers. {@linkcode validateCandidatePath} checks the leaf's validity
 * period, unrecognized critical extensions, certificate policies, name
 * constraints, and leaf purpose. The all-in-one
 * {@linkcode verifyCertificateChain} also checks service identity and
 * revocation.
 *
 * @example
 * ```ts
 * import { buildCandidatePath } from 'micro509';
 *
 * const result = await buildCandidatePath({
 *   leaf: leafPem,
 *   intermediates: [intermediatePem],
 *   roots: [rootPem],
 * });
 * if (result.ok) {
 *   console.log('path length:', result.value.chain.length);
 * }
 * ```
 */
export async function buildCandidatePath(
	input: BuildCandidatePathInput,
): Promise<BuildCandidatePathResult> {
	const result = await buildCandidatePathRaw(input);
	return result.ok ? result : verifyFailureResult(result);
}

/**
 * Search checks each candidate issuer before following its link.
 * Leaf validity, certificate policies and name constraints are checked
 * separately by {@linkcode validateCandidatePath}.
 */
async function buildCandidatePathRaw(input: BuildCandidatePathInput): Promise<
	| {
			readonly ok: true;
			readonly value: CandidatePath;
	  }
	| VerifyChainFailure
> {
	assertPathBuildingChecks(input.maxPathBuildingChecks);
	const distrust = createSpkiDistrustCheck(input.distrustedSpkiSha256);
	const signatureChecks = signatureChecksWith(resolveSignatureVerifiers(input.signatureVerifiers));
	let leaf: ParsedCertificate;
	try {
		leaf = loadSingleCertificate(input.leaf);
	} catch (error) {
		return certificateSourceFailure(error, undefined);
	}
	const intermediates = loadCertificatePool(input.intermediates ?? [], 'intermediates');
	if (!intermediates.ok) return intermediates;
	const roots = loadCertificatePool(input.roots, 'roots');
	if (!roots.ok) return roots;
	const anchors = input.trustAnchors ?? [];
	const at = input.at ?? new Date();
	const buildResult = await buildChainInternal(
		leaf,
		intermediates.certificates,
		roots.certificates,
		anchors,
		at,
		{ failure, detail },
		signatureChecks,
		input.maxPathBuildingChecks,
		distrust,
		input.pathPolicy,
	);
	const chain = buildResult.chain;

	if (!buildResult.foundTrustedRoot) {
		if (buildResult.failure !== undefined) {
			return buildResult.failure;
		}
		if (buildResult.missingIssuerAt !== undefined) {
			return failure(
				'issuer_not_found',
				'issuer certificate not found',
				buildResult.missingIssuerAt,
				buildFailureDetails(chain, buildResult.missingIssuerAt),
			);
		}
		return failure(
			'no_trusted_root',
			'no trusted root found',
			undefined,
			detail({
				chainCommonNames: chain.map(
					(certificate) => certificate.subject.values.commonName ?? '<unnamed>',
				),
			}),
		);
	}

	const root = chain[chain.length - 1];
	if (root === undefined) {
		return failure('no_trusted_root', 'no trusted root found');
	}

	return {
		ok: true,
		value: {
			leaf,
			chain,
			root,
			...(buildResult.trustAnchor === undefined
				? { anchorCertificateInChain: true }
				: { anchorCertificateInChain: false, trustAnchor: buildResult.trustAnchor }),
		},
	};
}

/** Parses exactly one certificate from a PEM/DER source. Throws if the source contains zero or multiple certificates. */
function loadSingleCertificate(source: CertificateSource): ParsedCertificate {
	const loaded = parseCertificatesFromSource(source);
	const first = loaded[0];
	if (first === undefined) {
		throw new Error('No certificate found');
	}
	if (loaded.length !== 1) {
		throw new Error('Expected a single certificate source');
	}
	return first;
}

function loadCertificatePool(
	sources: readonly CertificateSource[],
	kind: VerifyFailureSource['kind'],
): { readonly ok: true; readonly certificates: readonly ParsedCertificate[] } | VerifyChainFailure {
	const certificates: ParsedCertificate[] = [];
	for (const [position, source] of sources.entries()) {
		try {
			certificates.push(...parseCertificatesFromSource(source));
		} catch (error) {
			return certificateSourceFailure(error, { kind, position });
		}
	}
	return { ok: true, certificates };
}

/** Constructs failure details with subject/issuer CNs and full chain CN list. */
function buildFailureDetails(
	chain: readonly ParsedCertificate[],
	index: number,
): VerifyFailureDetails {
	const certificate = chain[index];
	return detail({
		subjectCommonName: certificate?.subject.values.commonName,
		issuerCommonName: certificate?.issuer.values.commonName,
		chainCommonNames: chain.map((entry) => entry.subject.values.commonName ?? '<unnamed>'),
	});
}
