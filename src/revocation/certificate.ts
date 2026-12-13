/**
 * Settle a single certificate's status in evidence order, retaining indeterminate results.
 *
 * @module
 */

import { DECODE_REFUSAL_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
import { resolveSignatureVerifiers } from '#micro509/internal/crypto/sig-verify';
import { rethrowIfInvariant } from '#micro509/result/result';
import { coversAllDistributionPointReasons } from '#micro509/revocation/crl/scope';
import { checkRevocationEvidence } from '#micro509/revocation/evidence/certificate';
import type {
	CheckCertificateRevocationInput,
	CheckCertificateRevocationResult,
	CheckCertificateRevocationValue,
	RevocationCertificateSource,
	RevocationCheckGoodValue,
	RevocationEvidenceKind,
	RevocationIndeterminateEvidence,
} from '#micro509/revocation/model';
import { assertClockSkew, assertCrlMaxAge } from '#micro509/revocation/options';
import { normalizeCertificate } from '#micro509/revocation/source';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';

/**
 * Evaluates all provided CRL and OCSP evidence to determine the certificate's
 * revocation status. Returns the first `revoked` if any. Otherwise an OCSP
 * `good` settles the status, then a CRL `good` once the CRLs together cover
 * every revocation reason, else `indeterminate` with diagnostic details about
 * each indeterminate evidence.
 * Each CRL in `evidence` counts as a delta CRL when it carries the delta CRL
 * indicator and as a complete CRL otherwise, whichever field holds it. Each
 * distinct complete CRL is checked once, updated by the newest delta CRL
 * among them that applies to it, as `checkChainRevocation` does, within the
 * same attempt limits, which the CRL checks of delegated OCSP responders
 * share. A delta CRL that cannot settle the status records
 * `delta_crl_unusable` in `details.indeterminateEvidence`, and a candidate
 * the limits leave unread that counts under `unreadSupersededDeltaCrls`
 * records `delta_crl_retry_limit_exceeded` there; either keeps other evidence
 * from settling the status as `good`. Unless other evidence revokes the
 * certificate, the result is then `indeterminate` with the top-level code
 * `revocation_status_indeterminate`.
 * A certificate carrying noRevAvail is `skipped` without consulting evidence
 * (RFC 9608 §4). One carrying id-pkix-ocsp-nocheck is still checked against
 * the evidence, which may list it as revoked.
 *
 * @example
 * ```ts
 * import { checkCertificateRevocation } from 'micro509';
 *
 * const result = await checkCertificateRevocation({
 *   certificate: leafPem,
 *   issuerCertificate: caPem,
 *   evidence: [{ kind: 'crl', crl: crlPem }],
 * });
 * if (result.ok && result.value.status === 'revoked') {
 *   console.log('revoked at', result.value.revokedAt);
 * }
 * ```
 */
export async function checkCertificateRevocation(
	callerInput: CheckCertificateRevocationInput,
): Promise<CheckCertificateRevocationResult> {
	const input = { ...callerInput, at: callerInput.at ?? new Date() };
	assertCrlMaxAge(input.crlMaxAgeMs);
	assertClockSkew(input.clockSkewMs);
	resolveSignatureVerifiers(input.signatureVerifiers);
	const evidence = input.evidence ?? [];
	const checkedSources = evidence.map((entry) => entry.kind);
	if (carriesNoRevAvail(input.certificate)) {
		return revocationSuccess({
			status: 'skipped',
			skipReason: 'no_rev_avail',
			message: 'Certificate carries noRevAvail, so no revocation evidence applies',
		});
	}
	if (evidence.length === 0) {
		return revocationSuccess({
			status: 'indeterminate',
			code: 'revocation_evidence_missing',
			message: 'No CRL or OCSP evidence provided',
			details: {
				checkedSources,
				indeterminateEvidence: [],
			},
		});
	}
	let normalizedCertificate: ParsedCertificate;
	try {
		normalizedCertificate = normalizeCertificate(input.certificate);
	} catch (error) {
		return undecodableCertificateResult(error, checkedSources);
	}
	let ocspGoodResult: RevocationCheckGoodValue | undefined;
	let crlGoodResult: RevocationCheckGoodValue | undefined;
	const crlCoveredReasons = new Set<string>();
	const indeterminateEvidence: RevocationIndeterminateEvidence[] = [];
	for (const result of await checkRevocationEvidence(input, evidence, normalizedCertificate)) {
		if (result.status === 'revoked') {
			return revocationSuccess(result.result);
		}
		if (result.status === 'good') {
			if (result.coveredReasons === undefined) {
				ocspGoodResult ??= result.result;
			} else {
				crlGoodResult ??= result.result;
				for (const reason of result.coveredReasons) {
					crlCoveredReasons.add(reason);
				}
			}
			continue;
		}
		indeterminateEvidence.push(result.detail);
	}
	return settleRevocationEvidence(
		ocspGoodResult,
		crlGoodResult,
		crlCoveredReasons,
		indeterminateEvidence,
		checkedSources,
	);
}

/** The result once no evidence revoked the certificate outright. */
function settleRevocationEvidence(
	ocspGoodResult: RevocationCheckGoodValue | undefined,
	crlGoodResult: RevocationCheckGoodValue | undefined,
	crlCoveredReasons: Set<string>,
	indeterminateEvidence: RevocationIndeterminateEvidence[],
	checkedSources: readonly RevocationEvidenceKind[],
): CheckCertificateRevocationResult {
	const unrecognizedReason = indeterminateEvidence.some(
		(entry) =>
			entry.code === 'reason_code_unrecognized' ||
			entry.code === 'delta_crl_unusable' ||
			entry.code === 'delta_crl_retry_limit_exceeded',
	);
	// An OCSP good is per-certificate and definitive. A CRL good is definitive
	// only once the applicable CRLs together cover every revocation reason.
	if (ocspGoodResult !== undefined && !unrecognizedReason) {
		return revocationSuccess(ocspGoodResult);
	}
	if (
		crlGoodResult !== undefined &&
		!unrecognizedReason &&
		coversAllDistributionPointReasons(crlCoveredReasons)
	) {
		return revocationSuccess(crlGoodResult);
	}
	if (crlGoodResult !== undefined && !coversAllDistributionPointReasons(crlCoveredReasons)) {
		indeterminateEvidence.push({
			kind: 'crl',
			code: 'reason_coverage_incomplete',
			message: 'CRL evidence covers only some revocation reasons',
		});
	}
	return revocationSuccess({
		status: 'indeterminate',
		code: 'revocation_status_indeterminate',
		message: 'No revocation evidence established certificate status',
		details: {
			checkedSources,
			indeterminateEvidence,
		},
	});
}

function undecodableCertificateResult(
	error: unknown,
	checkedSources: readonly RevocationEvidenceKind[],
): CheckCertificateRevocationResult {
	const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
	return revocationSuccess({
		status: 'indeterminate',
		code: refusal?.code ?? 'malformed',
		message: refusal?.message ?? 'Certificate input is malformed',
		details: {
			checkedSources,
			indeterminateEvidence: [],
		},
	});
}

/** Whether `source` parses and carries noRevAvail in its signed DER. */
function carriesNoRevAvail(source: RevocationCertificateSource): boolean {
	try {
		return normalizeCertificate(source).noRevAvail === true;
	} catch (error) {
		rethrowIfInvariant(error);
		return false;
	}
}

/** Wraps a value into a successful `CheckCertificateRevocationResult`. */
function revocationSuccess(
	value: CheckCertificateRevocationValue,
): CheckCertificateRevocationResult {
	return { ok: true, value };
}
