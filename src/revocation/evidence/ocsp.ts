/**
 * Select OCSP responders and reconcile validated status entries for a chain member.
 *
 * @module
 */

import type {
	ParsedRevocationReason,
	UnrecognizedReasonCodePolicy,
} from '#micro509/revocation/crl/model';
import { revocationReasonFromCode } from '#micro509/revocation/crl/reasons';
import type {
	EvidenceEvaluation,
	RevocationIssuer,
	SignerValidationContext,
} from '#micro509/revocation/evidence/context';
import {
	evidenceParseError,
	laterEvidenceDate,
	parseCertificateSafe,
	sameCertificate,
} from '#micro509/revocation/evidence/context';
import type {
	CertificateRevocationStatus,
	CheckChainRevocationInput,
	OcspResponseSource,
	RevocationExecutionError,
	RevocationIndeterminateReason,
	RevocationParseError,
	RevocationPolicy,
} from '#micro509/revocation/model';
import { findOcspEntry } from '#micro509/revocation/ocsp/cert-id';
import type {
	ParsedOcspResponse,
	ParsedOcspSingleResponse,
	ValidateOcspResponseFailure,
	ValidateOcspResponseResult,
} from '#micro509/revocation/ocsp/model';
import {
	parseOcspResponseDerOrThrow,
	parseOcspResponsePemOrThrow,
} from '#micro509/revocation/ocsp/response';
import { validateOcspResponseBy } from '#micro509/revocation/ocsp/validate';
import { carriesTrustAnchorKey } from '#micro509/verify/anchors';
import { anchorWorkingKey } from '#micro509/verify/path/working-key';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';

interface OcspHoldEvidence {
	readonly status: CertificateRevocationStatus;
	readonly thisUpdate: Date;
}

type ClassifiedOcspEvidence =
	| { readonly kind: 'good'; readonly thisUpdate: Date }
	| { readonly kind: 'hold'; readonly evidence: OcspHoldEvidence }
	| { readonly kind: 'revoked'; readonly status: CertificateRevocationStatus }
	| { readonly kind: 'unknown' }
	| { readonly kind: 'unrecognized_reason' };

type ApplicableOcspResponse =
	| {
			readonly kind: 'applicable';
			readonly parsed: ParsedOcspResponse;
			readonly entry: ParsedOcspSingleResponse;
	  }
	| { readonly kind: 'parse_error'; readonly error: RevocationParseError }
	| { readonly kind: 'not_applicable' };

/** Parses an OCSP response from PEM string or DER bytes. */
function parseOcspResponseFromSource(source: OcspResponseSource): ParsedOcspResponse {
	if (typeof source === 'string') {
		return parseOcspResponsePemOrThrow(source);
	}
	return parseOcspResponseDerOrThrow(source);
}

/** Parses one OCSP source and locates the entry for the certificate under evaluation. */
function findApplicableOcspResponse(
	source: OcspResponseSource,
	cert: ParsedCertificate,
): ApplicableOcspResponse {
	let parsed: ParsedOcspResponse;
	try {
		parsed = parseOcspResponseFromSource(source);
	} catch (error) {
		return { kind: 'parse_error', error: evidenceParseError(error, 'OCSP response parse failed') };
	}
	const entry = findOcspEntry(parsed, cert);
	return entry === undefined ? { kind: 'not_applicable' } : { kind: 'applicable', parsed, entry };
}

/** Builds a definitive OCSP-revoked status from a validated response entry. */
function buildOcspRevokedStatus(
	cert: ParsedCertificate,
	thisUpdate: Date,
	revocationDate: Date,
	reason: ParsedRevocationReason | undefined,
): CertificateRevocationStatus {
	return {
		certificate: cert,
		status: 'revoked',
		source: { kind: 'ocsp', thisUpdate },
		revocationInfo: {
			revocationDate,
			...(reason !== undefined ? { reason } : {}),
		},
	};
}

/** Classifies one fully validated OCSP entry for aggregation. */
function classifyValidatedOcspEntry(
	cert: ParsedCertificate,
	entry: ParsedOcspSingleResponse,
	unrecognizedReasonCode: UnrecognizedReasonCodePolicy,
): ClassifiedOcspEvidence {
	if (entry.certStatus === 'good') {
		return { kind: 'good', thisUpdate: entry.thisUpdate };
	}
	if (entry.certStatus === 'unknown') {
		return { kind: 'unknown' };
	}
	const reason = revocationReasonFromCode(entry.revocationReasonCode);
	if (unrecognizedReasonCode === 'reject' && typeof reason === 'object') {
		return { kind: 'unrecognized_reason' };
	}
	const status = buildOcspRevokedStatus(cert, entry.thisUpdate, entry.revokedAt, reason);
	return reason === 'certificateHold'
		? { kind: 'hold', evidence: { status, thisUpdate: entry.thisUpdate } }
		: { kind: 'revoked', status };
}

/** Builds the definitive OCSP-good result or the accumulated indeterminate result. */
function finalizeOcspEvidence(
	cert: ParsedCertificate,
	freshestGoodThisUpdate: Date | undefined,
	reasons: Set<RevocationIndeterminateReason>,
	executionErrors: readonly RevocationExecutionError[],
): EvidenceEvaluation {
	if (freshestGoodThisUpdate !== undefined) {
		return {
			status: {
				certificate: cert,
				status: 'good',
				source: { kind: 'ocsp', thisUpdate: freshestGoodThisUpdate },
			},
			executionErrors,
		};
	}
	if (reasons.size === 0) {
		reasons.add('no_applicable_ocsp');
	}
	return {
		status: {
			certificate: cert,
			status: 'indeterminate',
			indeterminateReasons: [...reasons],
		},
		executionErrors,
	};
}

/** Maps a {@linkcode validateOcspResponse} failure code to an indeterminate reason. */
function ocspIndeterminateReasonFromFailure(
	code: ValidateOcspResponseFailure['code'],
): RevocationIndeterminateReason {
	switch (code) {
		case 'stale_response':
			return 'ocsp_response_expired';
		case 'next_update_missing':
			return 'ocsp_next_update_missing';
		case 'responder_id_mismatch':
		case 'responder_chain_invalid':
		case 'ocsp_signing_missing':
			return 'ocsp_responder_not_authorized';
		case 'responder_revoked':
			return 'ocsp_responder_revoked';
		case 'signature_invalid':
		case 'responder_revocation_unknown':
		case 'malformed':
		case 'unsupported':
		case 'limit_exceeded':
			return 'ocsp_responder_indeterminate';
		case 'response_status_invalid':
		case 'issuer_mismatch':
		case 'nonce_mismatch':
		case 'request_mismatch':
			return 'no_applicable_ocsp';
		default: {
			const _exhaustive: never = code;
			throw new Error(`Unhandled ValidateOcspResponse failure code: ${String(_exhaustive)}`);
		}
	}
}

/** Validation failures worth retrying with an explicit responder certificate. */
const OCSP_RESPONDER_FAILURE_CODES: ReadonlySet<ValidateOcspResponseFailure['code']> = new Set([
	'signature_invalid',
	'responder_id_mismatch',
	'responder_chain_invalid',
	'ocsp_signing_missing',
	'malformed',
	'unsupported',
	'limit_exceeded',
]);

/** The {@linkcode validateOcspResponse} options that a chain's `policy` sets. */
function ocspPolicyOptions(policy: RevocationPolicy | undefined) {
	return {
		...(policy?.ocspResponderRevocation !== undefined
			? { responderRevocationPolicy: policy.ocspResponderRevocation }
			: {}),
		...(policy?.crlMaxAgeMs !== undefined
			? { responderRevocationCrlMaxAgeMs: policy.crlMaxAgeMs }
			: {}),
		...(policy?.clockSkewMs !== undefined ? { clockSkewMs: policy.clockSkewMs } : {}),
		...(policy?.ocspProfile !== undefined ? { profile: policy.ocspProfile } : {}),
		...(policy?.unrecognizedReasonCode !== undefined
			? { responderRevocationUnrecognizedReasonCode: policy.unrecognizedReasonCode }
			: {}),
		...(policy?.unreadSupersededDeltaCrls !== undefined
			? { responderRevocationUnreadSupersededDeltaCrls: policy.unreadSupersededDeltaCrls }
			: {}),
	};
}

/**
 * Validates an OCSP response, retrying with caller-provided extra certificates
 * as explicit responder certificates when embedded discovery fails.
 */
async function validateOcspResponseWithResponderFallback(
	response: ParsedOcspResponse,
	cert: ParsedCertificate,
	issuer: RevocationIssuer,
	input: CheckChainRevocationInput,
	at: Date,
	signerCtx: SignerValidationContext,
): Promise<ValidateOcspResponseResult> {
	const context = {
		verifiers: signerCtx.verifiers,
		issuerWorkingKey:
			issuer.kind === 'certificate'
				? signerCtx.workingKeyOf(issuer.certificate)
				: anchorWorkingKey(issuer.trustAnchor),
		deltaBudget: signerCtx.deltaBudget,
		...(signerCtx.distrustedSpkiSha256 !== undefined && {
			distrustedSpkiSha256: signerCtx.distrustedSpkiSha256,
		}),
	};
	const trustedOcspResponders = input.trustedOcspResponders
		?.filter((trusted) => {
			const trustedIssuer = parseCertificateSafe(trusted.issuerCertificate);
			if (trustedIssuer === undefined) return false;
			return issuer.kind === 'certificate'
				? sameCertificate(trustedIssuer, issuer.certificate)
				: carriesTrustAnchorKey(trustedIssuer, issuer.trustAnchor);
		})
		.map((trusted) => trusted.responderCertificate);
	const ocspIssuer =
		issuer.kind === 'certificate' ? issuer : { ...issuer, certificateIssuer: cert.issuer };
	const shared = {
		at,
		...(trustedOcspResponders !== undefined ? { trustedOcspResponders } : {}),
		...ocspPolicyOptions(input.policy),
		// Chain-level CRLs double as responder revocation evidence
		...(input.crls !== undefined ? { responderRevocationCrls: input.crls } : {}),
		...(input.signatureVerifiers !== undefined
			? { signatureVerifiers: input.signatureVerifiers }
			: {}),
	};
	const primary = await validateOcspResponseBy({ response, ...shared }, ocspIssuer, context);
	if (primary.ok || !OCSP_RESPONDER_FAILURE_CODES.has(primary.code)) {
		return primary;
	}
	for (const source of input.extraCertificates ?? []) {
		const responder = parseCertificateSafe(source);
		if (responder === undefined) {
			continue;
		}
		const retry = await validateOcspResponseBy(
			{ response, ...shared, responderCertificate: responder },
			ocspIssuer,
			context,
		);
		if (retry.ok || !OCSP_RESPONDER_FAILURE_CODES.has(retry.code)) {
			return retry;
		}
	}
	return primary;
}

/**
 * Evaluates OCSP evidence for a single certificate (RFC 6960).
 *
 * Every response is fully validated — signature, responder binding and
 * authorization, and freshness — via {@linkcode validateOcspResponse} before
 * its status entry is trusted. Issuer binding of each CertID is enforced by
 * the validator, so a serial-number match on a validated response is
 * sufficient to attribute the entry to `cert`.
 */
export async function evaluateOcspEvidence(
	cert: ParsedCertificate,
	issuer: RevocationIssuer,
	input: CheckChainRevocationInput,
	signerCtx: SignerValidationContext,
): Promise<EvidenceEvaluation> {
	const { ocspResponses = [], at = new Date() } = input;
	const executionErrors: RevocationExecutionError[] = [];
	const state: OcspEvidenceState = { reasons: new Set(), sawUnrecognizedReason: false };

	for (const source of ocspResponses) {
		const applicable = findApplicableOcspResponse(source, cert);
		if (applicable.kind === 'parse_error') {
			executionErrors.push(applicable.error);
			continue;
		}
		if (applicable.kind === 'not_applicable') {
			continue; // Response does not cover this certificate
		}

		const validation = await validateOcspResponseWithResponderFallback(
			applicable.parsed,
			cert,
			issuer,
			input,
			at,
			signerCtx,
		);
		if (!validation.ok) {
			state.reasons.add(ocspIndeterminateReasonFromFailure(validation.code));
			continue;
		}

		const evidence = classifyValidatedOcspEntry(
			cert,
			applicable.entry,
			input.policy?.unrecognizedReasonCode ?? 'revoked',
		);
		if (evidence.kind === 'revoked') {
			return {
				status: evidence.status,
				executionErrors,
			};
		}
		recordOcspEvidence(state, evidence);
	}

	return settleOcspEvidence(cert, state, executionErrors);
}

/** What the non-revoked OCSP entries for one certificate established. */
interface OcspEvidenceState {
	readonly reasons: Set<RevocationIndeterminateReason>;
	freshestGoodThisUpdate?: Date;
	freshestHold?: OcspHoldEvidence;
	sawUnrecognizedReason: boolean;
}

function recordOcspEvidence(
	state: OcspEvidenceState,
	evidence: Exclude<ClassifiedOcspEvidence, { readonly kind: 'revoked' }>,
): void {
	if (evidence.kind === 'good') {
		state.freshestGoodThisUpdate = laterEvidenceDate(
			state.freshestGoodThisUpdate,
			evidence.thisUpdate,
		);
		return;
	}
	if (evidence.kind === 'hold') {
		if (
			state.freshestHold === undefined ||
			evidence.evidence.thisUpdate.getTime() > state.freshestHold.thisUpdate.getTime()
		) {
			state.freshestHold = evidence.evidence;
		}
		return;
	}
	if (evidence.kind === 'unrecognized_reason') {
		state.sawUnrecognizedReason = true;
		return;
	}
	state.reasons.add('ocsp_status_unknown');
}

/** The OCSP verdict once no response revoked the certificate outright. */
function settleOcspEvidence(
	cert: ParsedCertificate,
	state: OcspEvidenceState,
	executionErrors: readonly RevocationExecutionError[],
): EvidenceEvaluation {
	if (state.sawUnrecognizedReason) {
		state.reasons.add('ocsp_reason_code_unrecognized');
		return finalizeOcspEvidence(cert, undefined, state.reasons, executionErrors);
	}
	const { freshestGoodThisUpdate, freshestHold } = state;
	if (
		freshestHold !== undefined &&
		(freshestGoodThisUpdate === undefined ||
			freshestGoodThisUpdate.getTime() <= freshestHold.thisUpdate.getTime())
	) {
		return { status: freshestHold.status, executionErrors };
	}
	return finalizeOcspEvidence(cert, freshestGoodThisUpdate, state.reasons, executionErrors);
}
