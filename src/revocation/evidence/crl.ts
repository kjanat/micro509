/**
 * Evaluate complete and delta CRLs across signers and combine reason coverage for a chain member.
 *
 * @module
 */

import type { CallerVerification } from '#micro509/internal/crypto/sig-verify';
import { authenticateCrl } from '#micro509/revocation/crl/authenticate';
import {
	checkCertificateRevocationAgainstCrlsBy,
	distinctSignedCrls,
} from '#micro509/revocation/crl/delta';
import type {
	CheckCertificateRevocationAgainstCrlResult,
	CrlSource,
	DeltaCrlBudget,
	ParsedCertificateRevocationList,
	ParsedRevocationReason,
	SupersededDeltaCrlPolicy,
	UnrecognizedReasonCodePolicy,
} from '#micro509/revocation/crl/model';
import { normalizeCrl } from '#micro509/revocation/crl/read';
import {
	coversAllDistributionPointReasons,
	isCrlApplicableTo,
} from '#micro509/revocation/crl/scope';
import type {
	EvidenceEvaluation,
	RevocationIssuer,
	SignerValidationContext,
	SignerValidationState,
} from '#micro509/revocation/evidence/context';
import {
	evidenceParseError,
	laterEvidenceDate,
	signerVerification,
} from '#micro509/revocation/evidence/context';
import {
	collectCrlSignerCandidates,
	crlSignerChainsToAnchor,
	validateCrlSigner,
} from '#micro509/revocation/evidence/crl-signer';
import type {
	CertificateRevocationStatus,
	CheckChainRevocationInput,
	RevocationCertificateSource,
	RevocationExecutionError,
	RevocationIndeterminateReason,
} from '#micro509/revocation/model';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import type { DistributionPointReason } from '#micro509/x509/extensions/model';

/** The certificate that signed CRL or OCSP evidence, for its `source`. */
function signerCertificateOf(
	signer: RevocationIssuer,
): { readonly signerCertificate: ParsedCertificate } | Record<never, never> {
	return signer.kind === 'certificate' ? { signerCertificate: signer.certificate } : {};
}

/** Builds the `revoked` CertificateRevocationStatus for a CRL hit. */
function buildCrlRevokedStatus(
	cert: ParsedCertificate,
	signer: RevocationIssuer,
	thisUpdate: Date,
	revocationDate: Date,
	reasonCode?: ParsedRevocationReason,
): CertificateRevocationStatus {
	return {
		certificate: cert,
		status: 'revoked',
		source: { kind: 'crl', ...signerCertificateOf(signer), thisUpdate },
		revocationInfo: {
			revocationDate,
			...(reasonCode !== undefined ? { reason: reasonCode } : {}),
		},
	};
}

interface CrlEvidenceState {
	readonly executionErrors: RevocationExecutionError[];
	readonly coveredReasons: Set<string>;
	sawCrlSignerRevoked: boolean;
	sawCrlSignerIndeterminate: boolean;
	sawCrlSignerNotAuthorized: boolean;
	sawStaleCrl: boolean;
	sawDeltaCrlUnusable: boolean;
	sawDeltaCrlRetryLimit: boolean;
	sawUnrecognizedReasonCode: boolean;
	sawGood: boolean;
	freshestGood?: { readonly signer: RevocationIssuer; readonly thisUpdate: Date };
}

/** Inputs for resolving one base CRL against its candidate signers. */
interface BaseCrlResolution {
	readonly cert: ParsedCertificate;
	readonly baseCrl: ParsedCertificateRevocationList;
	readonly deltaCrls: readonly ParsedCertificateRevocationList[];
	readonly issuer: RevocationIssuer;
	readonly extraCertificates: readonly RevocationCertificateSource[];
	readonly chain: readonly ParsedCertificate[];
	readonly at: Date;
	readonly crlMaxAgeMs: number | undefined;
	readonly clockSkewMs: number | undefined;
	readonly unrecognizedReasonCode: UnrecognizedReasonCodePolicy;
	readonly signerCtx: SignerValidationContext;
	readonly state: CrlEvidenceState;
}

/**
 * Runs each candidate signer through the full pipeline for one base CRL:
 * signature/applicability, RFC 5280 §6.3.3(f) path to the anchor, then signer
 * revocation. A candidate that verifies the signature but fails a later step
 * does not shadow a subsequent usable signer, so the search continues. A
 * revocation stands from a signer whose own status is indeterminate, while
 * `good` needs a signer known good. Returns a revoked status when one is
 * found; otherwise records good or diagnostic evidence into `state`.
 */
async function resolveBaseCrlAgainstSigners(
	params: BaseCrlResolution,
): Promise<CertificateRevocationStatus | undefined> {
	const {
		cert,
		baseCrl,
		deltaCrls,
		issuer,
		extraCertificates,
		chain,
		at,
		crlMaxAgeMs,
		clockSkewMs,
		unrecognizedReasonCode,
		signerCtx,
		state,
	} = params;
	for (const candidate of collectCrlSignerCandidates(
		baseCrl,
		issuer,
		extraCertificates,
		chain,
		signerCtx.trustAnchor,
	)) {
		const authorized = await crlSignerChainsToAnchor(
			candidate,
			chain,
			extraCertificates,
			at,
			signerCtx,
		);
		const verification = signerVerification(signerCtx, candidate);
		if (!authorized) {
			state.sawCrlSignerNotAuthorized ||= (
				await authenticateCrl(baseCrl, candidate, verification)
			).ok;
			continue;
		}
		const resolved = await checkCrlAgainstDeltaCandidates({
			cert,
			baseCrl,
			deltaCrls,
			candidate,
			at,
			crlMaxAgeMs,
			clockSkewMs,
			unrecognizedReasonCode,
			unreadSupersededDeltaCrls: signerCtx.unreadSupersededDeltaCrls,
			budgets: [signerCtx.deltaBudget],
			state,
			verification,
		});
		if (resolved.kind === 'unusable_base') {
			continue;
		}
		const verdict = settleCrlSignerCandidate(
			cert,
			candidate,
			resolved,
			await validateCrlSigner(candidate, signerCtx),
			state,
		);
		if (verdict.kind === 'done') return verdict.status;
	}
	return undefined;
}

/** Whether a base CRL's search ends with one signer candidate, and the revoked status it found. */
type CrlSignerCandidateVerdict =
	| { readonly kind: 'next' }
	| { readonly kind: 'done'; readonly status: CertificateRevocationStatus | undefined };

const NEXT_CRL_SIGNER_CANDIDATE = { kind: 'next' } as const satisfies CrlSignerCandidateVerdict;

/**
 * Settles one authorized signer candidate's outcome for a base CRL by the
 * signer's own status. A revocation stands from a signer whose status is
 * indeterminate, while `good` needs a signer known good.
 */
function settleCrlSignerCandidate(
	cert: ParsedCertificate,
	candidate: RevocationIssuer,
	resolved: Exclude<DeltaCandidateOutcome, { readonly kind: 'unusable_base' }>,
	signerStatus: SignerValidationState,
	state: CrlEvidenceState,
): CrlSignerCandidateVerdict {
	if (signerStatus === 'resolved-revoked') {
		state.sawCrlSignerRevoked = true;
		return NEXT_CRL_SIGNER_CANDIDATE;
	}
	const revoked = revokedCrlStatus(cert, candidate, resolved);
	if (signerStatus === 'resolved-indeterminate') {
		state.sawCrlSignerIndeterminate = true;
		return revoked === undefined ? NEXT_CRL_SIGNER_CANDIDATE : { kind: 'done', status: revoked };
	}
	if (resolved.kind === 'reason_code_unrecognized') {
		state.sawUnrecognizedReasonCode = true;
	} else if (resolved.kind === 'delta_unusable') {
		state.sawDeltaCrlUnusable = true;
	} else if (resolved.kind === 'retry_limit') {
		state.sawDeltaCrlRetryLimit = true;
	} else if (resolved.checked.value.status === 'good') {
		recordGoodCrlEvidence(
			state,
			candidate,
			resolved.crlThisUpdate,
			resolved.checked.value.coveredReasons,
		);
	}
	return { kind: 'done', status: revoked };
}

/** The revoked status `resolved` reports for `cert`, signed by `signer`. */
function revokedCrlStatus(
	cert: ParsedCertificate,
	signer: RevocationIssuer,
	resolved: DeltaCandidateOutcome,
): CertificateRevocationStatus | undefined {
	return resolved.kind === 'checked' && resolved.checked.value.status === 'revoked'
		? buildCrlRevokedStatus(
				cert,
				signer,
				resolved.crlThisUpdate,
				resolved.checked.value.revocationDate,
				resolved.checked.value.reasonCode,
			)
		: undefined;
}

/**
 * Evaluates revocation status for a single certificate using available CRLs.
 * Returns both status and any execution errors encountered.
 *
 * Tries the chain issuer first; if that fails, searches extraCertificates
 * and chain for an indirect CRL issuer that matches the CRL's AKI or issuer DN.
 *
 * Also validates that CRL signers are not revoked (RFC 5280 §6.3.3).
 */
export async function evaluateCrlEvidence(
	cert: ParsedCertificate,
	issuer: RevocationIssuer,
	input: CheckChainRevocationInput,
	signerCtx: SignerValidationContext,
): Promise<EvidenceEvaluation> {
	const { crls = [], extraCertificates = [], chain = [], at = new Date() } = input;
	const state: CrlEvidenceState = {
		executionErrors: [],
		coveredReasons: new Set(),
		sawCrlSignerRevoked: false,
		sawCrlSignerIndeterminate: false,
		sawCrlSignerNotAuthorized: false,
		sawStaleCrl: false,
		sawDeltaCrlUnusable: false,
		sawDeltaCrlRetryLimit: false,
		sawUnrecognizedReasonCode: false,
		sawGood: false,
	};

	// Parse all CRLs and separate base CRLs from delta CRLs
	const parsedCrls = parseCrlEvidenceSources(crls, state.executionErrors);

	const baseCrls = distinctSignedCrls(
		parsedCrls.filter((crl) => crl.baseCrlNumber === undefined && isCrlApplicableTo(cert, crl)),
	);
	const deltaCrls = distinctSignedCrls(parsedCrls.filter((crl) => crl.baseCrlNumber !== undefined));

	// Process base CRLs (optionally paired with delta CRLs)
	const crlMaxAgeMs = input.policy?.crlMaxAgeMs;
	const clockSkewMs = input.policy?.clockSkewMs;
	for (const baseCrl of baseCrls) {
		const revoked = await resolveBaseCrlAgainstSigners({
			cert,
			baseCrl,
			deltaCrls,
			issuer,
			extraCertificates,
			chain,
			at,
			crlMaxAgeMs,
			clockSkewMs,
			unrecognizedReasonCode: input.policy?.unrecognizedReasonCode ?? 'revoked',
			signerCtx,
			state,
		});
		if (revoked !== undefined) {
			return { status: revoked, executionErrors: state.executionErrors };
		}
	}

	const blockingReasons = blockingCrlIndeterminateReasons(state);
	if (blockingReasons.length > 0) {
		return {
			status: { certificate: cert, status: 'indeterminate', indeterminateReasons: blockingReasons },
			executionErrors: state.executionErrors,
		};
	}

	// Return 'good' only if we saw at least one good result AND all reasons are covered
	if (state.sawGood && state.freshestGood !== undefined) {
		const allReasonsCovered = coversAllDistributionPointReasons(state.coveredReasons);
		if (allReasonsCovered) {
			return {
				status: {
					certificate: cert,
					status: 'good',
					source: {
						kind: 'crl',
						...signerCertificateOf(state.freshestGood.signer),
						thisUpdate: state.freshestGood.thisUpdate,
					},
				},
				executionErrors: state.executionErrors,
			};
		}
		// Not all reasons covered — indeterminate
		return {
			status: {
				certificate: cert,
				status: 'indeterminate',
				indeterminateReasons: ['reason_coverage_incomplete'],
			},
			executionErrors: state.executionErrors,
		};
	}

	return {
		status: {
			certificate: cert,
			status: 'indeterminate',
			indeterminateReasons: [crlUnavailableReason(state)],
		},
		executionErrors: state.executionErrors,
	};
}

/** CRL conditions that keep the status indeterminate despite `good` evidence. */
function blockingCrlIndeterminateReasons(
	state: CrlEvidenceState,
): readonly RevocationIndeterminateReason[] {
	return [
		...(state.sawDeltaCrlUnusable ? (['delta_crl_unusable'] as const) : []),
		...(state.sawDeltaCrlRetryLimit ? (['delta_crl_retry_limit_exceeded'] as const) : []),
		...(state.sawUnrecognizedReasonCode ? (['crl_reason_code_unrecognized'] as const) : []),
	];
}

/** Most specific indeterminate reason when no CRL yielded a usable verdict. */
function crlUnavailableReason(state: CrlEvidenceState): RevocationIndeterminateReason {
	if (state.sawCrlSignerRevoked) {
		return 'crl_signer_revoked';
	}
	if (state.sawCrlSignerNotAuthorized) {
		return 'crl_signer_not_authorized';
	}
	if (state.sawCrlSignerIndeterminate) {
		return 'crl_signer_indeterminate';
	}
	if (state.sawStaleCrl) {
		return 'crl_expired';
	}
	return 'no_applicable_crl';
}

/** Parses complete and delta CRL evidence while retaining source provenance. */
function parseCrlEvidenceSources(
	crls: readonly CrlSource[],
	executionErrors: RevocationExecutionError[],
): readonly ParsedCertificateRevocationList[] {
	const parsedCrls: ParsedCertificateRevocationList[] = [];
	for (const crlSource of crls) {
		try {
			parsedCrls.push(normalizeCrl(crlSource));
		} catch (error) {
			executionErrors.push(evidenceParseError(error, 'CRL parse failed'));
		}
	}
	return parsedCrls;
}

interface DeltaCandidateCheck {
	readonly cert: ParsedCertificate;
	readonly baseCrl: ParsedCertificateRevocationList;
	readonly deltaCrls: readonly ParsedCertificateRevocationList[];
	readonly candidate: RevocationIssuer;
	readonly at: Date;
	readonly crlMaxAgeMs: number | undefined;
	readonly clockSkewMs: number | undefined;
	readonly unrecognizedReasonCode: UnrecognizedReasonCodePolicy;
	readonly unreadSupersededDeltaCrls: SupersededDeltaCrlPolicy;
	readonly budgets: readonly DeltaCrlBudget[];
	readonly state: CrlEvidenceState;
	readonly verification: CallerVerification;
}

type DeltaCandidateOutcome =
	| {
			readonly kind: 'checked';
			readonly checked: Extract<CheckCertificateRevocationAgainstCrlResult, { readonly ok: true }>;
			readonly crlThisUpdate: Date;
	  }
	| { readonly kind: 'unusable_base' }
	| { readonly kind: 'reason_code_unrecognized' }
	| { readonly kind: 'delta_unusable' }
	| { readonly kind: 'retry_limit' };

/**
 * Checks `baseCrl`, signed by `candidate`, and its delta CRLs through
 * {@linkcode checkCertificateRevocationAgainstCrlsBy}, which every CRL
 * consumer shares, and maps the outcome to the chain's evidence.
 */
async function checkCrlAgainstDeltaCandidates(
	params: DeltaCandidateCheck,
): Promise<DeltaCandidateOutcome> {
	const {
		cert,
		baseCrl,
		deltaCrls,
		candidate,
		at,
		crlMaxAgeMs,
		clockSkewMs,
		unrecognizedReasonCode,
		unreadSupersededDeltaCrls,
		budgets,
		state,
		verification,
	} = params;
	const outcome = await checkCertificateRevocationAgainstCrlsBy(
		cert,
		baseCrl,
		deltaCrls,
		candidate,
		{
			at,
			...(crlMaxAgeMs === undefined ? {} : { maxAgeMs: crlMaxAgeMs }),
			...(clockSkewMs === undefined ? {} : { clockSkewMs }),
			unrecognizedReasonCode,
			unreadSupersededDeltaCrls,
		},
		verification,
		budgets,
	);
	if (outcome.kind === 'unsettled') {
		return outcome.reason === 'retry_limit' ? { kind: 'retry_limit' } : { kind: 'delta_unusable' };
	}
	const result = outcome.result;
	if (!result.ok) {
		if (result.code === 'stale_crl') state.sawStaleCrl = true;
		return result.code === 'reason_code_unrecognized'
			? { kind: 'reason_code_unrecognized' }
			: { kind: 'unusable_base' };
	}
	return {
		kind: 'checked',
		checked: result,
		crlThisUpdate:
			outcome.deltaCrl === undefined
				? baseCrl.thisUpdate
				: laterEvidenceDate(baseCrl.thisUpdate, outcome.deltaCrl.thisUpdate),
	};
}

function recordGoodCrlEvidence(
	state: CrlEvidenceState,
	signer: RevocationIssuer,
	thisUpdate: Date,
	coveredReasons: readonly DistributionPointReason[],
): void {
	state.sawGood = true;
	if (
		state.freshestGood === undefined ||
		thisUpdate.getTime() > state.freshestGood.thisUpdate.getTime()
	) {
		state.freshestGood = { signer, thisUpdate };
	}
	for (const reason of coveredReasons) {
		state.coveredReasons.add(reason);
	}
}
