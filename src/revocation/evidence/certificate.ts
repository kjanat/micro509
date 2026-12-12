/**
 * Check single-certificate evidence in order, sharing delta CRLs and their attempt budget.
 *
 * @module
 */

import { DECODE_REFUSAL_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
import {
	callerVerification,
	resolveSignatureVerifiers,
} from '#micro509/internal/crypto/sig-verify';
import { rethrowIfInvariant } from '#micro509/result/result';
import {
	checkCertificateRevocationAgainstCrlsBy,
	DELTA_CRL_ATTEMPTS_PER_CALL,
	distinctSignedCrls,
	signedCrlKey,
} from '#micro509/revocation/crl/delta';
import type {
	CheckCertificateRevocationAgainstCrlResult,
	CrlSource,
	DeltaCrlBudget,
	ParsedCertificateRevocationList,
} from '#micro509/revocation/crl/model';
import { normalizeCrl } from '#micro509/revocation/crl/read';
import { revocationReasonFromCode } from '#micro509/revocation/crl/reasons';
import type {
	CheckCertificateRevocationInput,
	RevocationCheckGoodValue,
	RevocationCheckRevokedValue,
	RevocationCrlEvidenceInput,
	RevocationEvidenceInput,
	RevocationEvidenceKind,
	RevocationIndeterminateEvidence,
	RevocationOcspEvidenceInput,
} from '#micro509/revocation/model';
import { findOcspEntry } from '#micro509/revocation/ocsp/cert-id';
import type { ValidateOcspResponseInput } from '#micro509/revocation/ocsp/model';
import { validateOcspResponseWith } from '#micro509/revocation/ocsp/validate';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import type { DistributionPointReason } from '#micro509/x509/extensions/model';

/** Internal intermediate result from evaluating a single piece of revocation evidence. */
type RevocationEvidenceCheck =
	| {
			readonly status: 'good';
			readonly result: RevocationCheckGoodValue;
			/** RFC 5280 §6.3.3(d) reasons this CRL covered; absent for OCSP (which is definitive). */
			readonly coveredReasons?: readonly DistributionPointReason[];
	  }
	| { readonly status: 'revoked'; readonly result: RevocationCheckRevokedValue }
	| { readonly status: 'indeterminate'; readonly detail: RevocationIndeterminateEvidence };

/** The checks of `evidence` in order, up to the first that revokes `certificate`. */
export async function checkRevocationEvidence(
	input: CheckCertificateRevocationInput,
	evidence: readonly RevocationEvidenceInput[],
	certificate: ParsedCertificate,
): Promise<readonly RevocationEvidenceCheck[]> {
	const parsed = evidence.map((entry) =>
		entry.kind === 'crl' ? parseCrlEvidence(entry) : undefined,
	);
	const deltaCrls = distinctSignedCrls(
		parsed.flatMap((entry) =>
			[entry?.crl, entry?.deltaCrl].flatMap((crl) =>
				crl?.kind === 'parsed' && crl.crl.baseCrlNumber !== undefined ? [crl.crl] : [],
			),
		),
	);
	const budget: DeltaCrlBudget = { remaining: DELTA_CRL_ATTEMPTS_PER_CALL };
	const checkedCompleteCrls = new Set<string>();
	const checks: RevocationEvidenceCheck[] = [];
	for (const [index, entry] of evidence.entries()) {
		const entryChecks =
			entry.kind === 'ocsp'
				? [await checkCertificateRevocationWithOcsp(input, entry, certificate, budget)]
				: await checkCrlEvidenceEntry(parsed[index], checkedCompleteCrls, (completeCrl) =>
						checkCertificateRevocationWithCrl(input, completeCrl, deltaCrls, certificate, budget),
					);
		checks.push(...entryChecks);
		if (entryChecks.some((check) => check.status === 'revoked')) return checks;
	}
	return checks;
}

/**
 * The checks of one CRL evidence entry: its CRLs that do not decode, then
 * `check` on each complete CRL not in `checked`, up to the first that revokes.
 */
async function checkCrlEvidenceEntry(
	entry: ReturnType<typeof parseCrlEvidence> | undefined,
	checked: Set<string>,
	check: (completeCrl: ParsedCertificateRevocationList) => Promise<RevocationEvidenceCheck>,
): Promise<readonly RevocationEvidenceCheck[]> {
	if (entry === undefined) return [];
	const checks = [entry.deltaCrl, entry.crl].flatMap((crl) =>
		crl?.kind === 'indeterminate' ? [crl.check] : [],
	);
	for (const completeCrl of completeCrlsOf(entry)) {
		const key = signedCrlKey(completeCrl);
		if (checked.has(key)) continue;
		checked.add(key);
		const result = await check(completeCrl);
		checks.push(result);
		if (result.status === 'revoked') break;
	}
	return checks;
}

/**
 * The CRLs of one evidence entry to check as complete CRLs: its `crl`, and
 * its `deltaCrl` when that carries no delta CRL indicator. A delta CRL in
 * `crl` is still checked, which reports it as no complete CRL.
 */
function completeCrlsOf(
	entry: ReturnType<typeof parseCrlEvidence>,
): readonly ParsedCertificateRevocationList[] {
	return [
		...(entry.crl.kind === 'parsed' ? [entry.crl.crl] : []),
		...(entry.deltaCrl?.kind === 'parsed' && entry.deltaCrl.crl.baseCrlNumber === undefined
			? [entry.deltaCrl.crl]
			: []),
	];
}

function undecodableEvidence(
	kind: RevocationEvidenceKind,
	error: unknown,
): RevocationEvidenceCheck {
	rethrowIfInvariant(error);
	const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
	return {
		status: 'indeterminate',
		detail: {
			kind,
			code: refusal?.code ?? 'malformed',
			message: refusal?.message ?? `${kind.toUpperCase()} evidence input is malformed`,
		},
	};
}

/** One CRL that decoded, or why it does not. */
type ParsedCrlEvidence =
	| { readonly kind: 'parsed'; readonly crl: ParsedCertificateRevocationList }
	| { readonly kind: 'indeterminate'; readonly check: RevocationEvidenceCheck };

/** A CRL evidence entry's complete and delta CRLs, each decoded on its own. */
function parseCrlEvidence(entry: RevocationCrlEvidenceInput): {
	readonly crl: ParsedCrlEvidence;
	readonly deltaCrl: ParsedCrlEvidence | undefined;
} {
	return {
		crl: parseOneCrl(entry.crl),
		deltaCrl: entry.deltaCrl === undefined ? undefined : parseOneCrl(entry.deltaCrl),
	};
}

function parseOneCrl(source: CrlSource): ParsedCrlEvidence {
	try {
		return { kind: 'parsed', crl: normalizeCrl(source) };
	} catch (error) {
		return { kind: 'indeterminate', check: undecodableEvidence('crl', error) };
	}
}

/**
 * Checks one complete CRL from `evidence`, updated by the newest delta CRL
 * among every delta CRL in `evidence` that applies to it, as chain revocation
 * does. A delta CRL that cannot settle the status yields `delta_crl_unusable`.
 */
async function checkCertificateRevocationWithCrl(
	input: CheckCertificateRevocationInput,
	completeCrl: ParsedCertificateRevocationList,
	deltaCrls: readonly ParsedCertificateRevocationList[],
	certificate: ParsedCertificate,
	budget: DeltaCrlBudget,
): Promise<RevocationEvidenceCheck> {
	const outcome = await checkCertificateRevocationAgainstCrlsBy(
		certificate,
		completeCrl,
		deltaCrls,
		{ kind: 'certificate', certificate: input.issuerCertificate },
		{
			...(input.at === undefined ? {} : { at: input.at }),
			...(input.clockSkewMs === undefined ? {} : { clockSkewMs: input.clockSkewMs }),
			...(input.crlMaxAgeMs === undefined ? {} : { maxAgeMs: input.crlMaxAgeMs }),
			...(input.unrecognizedReasonCode === undefined
				? {}
				: { unrecognizedReasonCode: input.unrecognizedReasonCode }),
			...(input.unreadSupersededDeltaCrls === undefined
				? {}
				: { unreadSupersededDeltaCrls: input.unreadSupersededDeltaCrls }),
		},
		callerVerification(input.signatureVerifiers),
		[budget],
	);
	if (outcome.kind === 'checked') return crlEvidenceCheck(outcome.result);
	return {
		status: 'indeterminate',
		detail:
			outcome.reason === 'retry_limit'
				? {
						kind: 'crl',
						code: 'delta_crl_retry_limit_exceeded',
						message: 'A delta CRL candidate remained unread after the attempt limit',
					}
				: {
						kind: 'crl',
						code: 'delta_crl_unusable',
						message: 'An applicable delta CRL could not settle the certificate status',
					},
	};
}

/** The evidence check for one CRL result. */
function crlEvidenceCheck(
	result: CheckCertificateRevocationAgainstCrlResult,
): RevocationEvidenceCheck {
	if (result.ok) {
		if (result.value.status === 'revoked') {
			return {
				status: 'revoked',
				result: {
					status: 'revoked',
					kind: 'crl',
					message: 'Certificate is revoked according to CRL evidence',
					revokedAt: result.value.revocationDate,
					...(result.value.reasonCode === undefined
						? {}
						: { revocationReason: result.value.reasonCode }),
				},
			};
		}
		return {
			status: 'good',
			result: {
				status: 'good',
				kind: 'crl',
				message: 'Certificate is not revoked according to CRL evidence',
			},
			coveredReasons: result.value.coveredReasons,
		};
	}
	return {
		status: 'indeterminate',
		detail: {
			kind: 'crl',
			code: result.code,
			message: result.message,
			...(result.details?.reason === undefined ? {} : { reason: result.details.reason }),
		},
	};
}

/** The {@linkcode validateOcspResponseWith} input for one OCSP evidence entry. */
function ocspEvidenceValidationInput(
	input: CheckCertificateRevocationInput,
	evidence: RevocationOcspEvidenceInput,
): ValidateOcspResponseInput {
	return {
		response: evidence.response,
		issuerCertificate: input.issuerCertificate,
		...(evidence.request === undefined ? {} : { request: evidence.request }),
		...(evidence.responderCertificate === undefined
			? {}
			: { responderCertificate: evidence.responderCertificate }),
		...(input.at === undefined ? {} : { at: input.at }),
		...(input.clockSkewMs === undefined ? {} : { clockSkewMs: input.clockSkewMs }),
		...(input.ocspProfile === undefined ? {} : { profile: input.ocspProfile }),
		...(input.ocspResponderRevocation === undefined
			? {}
			: { responderRevocationPolicy: input.ocspResponderRevocation }),
		responderRevocationCrls: (input.evidence ?? []).flatMap((entry) =>
			entry.kind !== 'crl'
				? []
				: entry.deltaCrl === undefined
					? [entry.crl]
					: [entry.crl, entry.deltaCrl],
		),
		...(input.crlMaxAgeMs === undefined
			? {}
			: { responderRevocationCrlMaxAgeMs: input.crlMaxAgeMs }),
		...(input.unrecognizedReasonCode === undefined
			? {}
			: { responderRevocationUnrecognizedReasonCode: input.unrecognizedReasonCode }),
		...(input.unreadSupersededDeltaCrls === undefined
			? {}
			: { responderRevocationUnreadSupersededDeltaCrls: input.unreadSupersededDeltaCrls }),
		...(input.signatureVerifiers === undefined
			? {}
			: { signatureVerifiers: input.signatureVerifiers }),
	};
}

/**
 * Evaluates a single OCSP evidence entry via {@linkcode validateOcspResponseWith},
 * spending delta CRL checks of a delegated responder from `budget`.
 */
async function checkCertificateRevocationWithOcsp(
	input: CheckCertificateRevocationInput,
	evidence: RevocationOcspEvidenceInput,
	certificate: ParsedCertificate,
	budget: DeltaCrlBudget,
): Promise<RevocationEvidenceCheck> {
	const response = await validateOcspResponseWith(ocspEvidenceValidationInput(input, evidence), {
		verifiers: resolveSignatureVerifiers(input.signatureVerifiers),
		deltaBudget: budget,
	});
	if (!response.ok) {
		return {
			status: 'indeterminate',
			detail: {
				kind: 'ocsp',
				code: response.code,
				message: response.message,
			},
		};
	}
	const matchedResponse = findOcspEntry(response.value, certificate);
	if (matchedResponse === undefined) {
		return {
			status: 'indeterminate',
			detail: {
				kind: 'ocsp',
				code: 'certificate_status_missing',
				message: 'OCSP response does not include certificate status for the target certificate',
			},
		};
	}
	if (matchedResponse.certStatus === 'revoked') {
		if (
			input.unrecognizedReasonCode === 'reject' &&
			typeof revocationReasonFromCode(matchedResponse.revocationReasonCode) === 'object'
		) {
			return {
				status: 'indeterminate',
				detail: {
					kind: 'ocsp',
					code: 'reason_code_unrecognized',
					message: `OCSP response carries unrecognized reason code ${String(matchedResponse.revocationReasonCode)}`,
				},
			};
		}
		return {
			status: 'revoked',
			result: {
				status: 'revoked',
				kind: 'ocsp',
				message: 'Certificate is revoked according to OCSP evidence',
				...(matchedResponse.revokedAt === undefined
					? {}
					: { revokedAt: matchedResponse.revokedAt }),
				...(matchedResponse.revocationReasonCode === undefined
					? {}
					: { revocationReasonCode: matchedResponse.revocationReasonCode }),
			},
		};
	}
	if (matchedResponse.certStatus === 'good') {
		return {
			status: 'good',
			result: {
				status: 'good',
				kind: 'ocsp',
				message: 'Certificate is not revoked according to OCSP evidence',
			},
		};
	}
	return {
		status: 'indeterminate',
		detail: {
			kind: 'ocsp',
			code: 'certificate_status_unknown',
			message: 'OCSP responder returned certificate status unknown',
		},
	};
}
