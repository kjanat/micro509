/**
 * Rank applicable deltas and resolve their effects under per-base and shared attempt limits.
 *
 * @module
 */

import { toHex } from '#micro509/internal/asn1/asn1';
import type { CallerVerification } from '#micro509/internal/crypto/sig-verify';
import { rethrowIfInvariant } from '#micro509/result/result';
import {
	authenticateCrl,
	deltaCrlFreshnessFailure,
	isIssuedCrl,
} from '#micro509/revocation/crl/authenticate';
import type {
	CheckCertificateRevocationAgainstCrlResult,
	CrlAuthority,
	CrlCheckOptions,
	DeltaCrlBudget,
	ParsedCertificateRevocationList,
} from '#micro509/revocation/crl/model';
import {
	checkCertificateRevocationAgainstCrlFailureResult,
	checkCrlApplicability,
	checkDeltaCrlCompatibility,
} from '#micro509/revocation/crl/scope';
import type { AuthenticatedCrlCheckOutcome } from '#micro509/revocation/crl/status';
import {
	checkRevocationAgainstAuthenticatedCrl,
	irremovableCrlRevocation,
} from '#micro509/revocation/crl/status';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';

/**
 * A key equal for two CRLs exactly when their signed content and signature
 * are equal.
 *
 * @internal
 */
export function signedCrlKey(crl: ParsedCertificateRevocationList): string {
	return [
		crl.signatureAlgorithmOid,
		toHex(crl.signatureAlgorithmParametersDer ?? new Uint8Array()),
		toHex(crl.signatureValue),
		crl.signatureValueUnusedBits,
		toHex(crl.tbsCertListDer),
	].join(':');
}

/**
 * `crls` with each signed content and signature kept once.
 *
 * @internal
 */
export function distinctSignedCrls(
	crls: readonly ParsedCertificateRevocationList[],
): readonly ParsedCertificateRevocationList[] {
	const seen = new Set<string>();
	return crls.filter((crl) => {
		const key = signedCrlKey(crl);
		if (seen.has(key)) {
			return false;
		}
		seen.add(key);
		return true;
	});
}

/** Delta CRLs micro509 tries per complete CRL, an implementation limit. */
const DELTA_CRL_ATTEMPTS_PER_BASE = 4;

/** Delta CRLs micro509 tries in one revocation check, an implementation limit. */
export const DELTA_CRL_ATTEMPTS_PER_CALL = 32;

/**
 * Every delta CRL that can update `baseCrl` and was issued by `at`, newest
 * first. A delta CRL that is no longer current still settles a revocation no
 * later CRL could remove (RFC 5280 §5.3.1), so currency does not move it
 * behind older ones.
 */
function rankApplicableDeltaCrls(
	baseCrl: ParsedCertificateRevocationList,
	deltaCrls: readonly ParsedCertificateRevocationList[],
	at: Date,
	clockSkewMs: number,
): readonly ParsedCertificateRevocationList[] {
	return deltaCrls
		.filter(
			(deltaCrl) =>
				isCompatibleDeltaCrl(baseCrl, deltaCrl) && isIssuedCrl(deltaCrl, at, clockSkewMs),
		)
		.sort(compareDeltaCrlRecency);
}

/** Whether {@linkcode checkDeltaCrlCompatibility} accepts `deltaCrl` for `completeCrl`. */
function isCompatibleDeltaCrl(
	completeCrl: ParsedCertificateRevocationList,
	deltaCrl: ParsedCertificateRevocationList,
): boolean {
	try {
		return checkDeltaCrlCompatibility(completeCrl, deltaCrl) === undefined;
	} catch (error) {
		rethrowIfInvariant(error);
		return false;
	}
}

/**
 * Orders delta CRLs newest first by `thisUpdate`, the key RFC 5280 §5.2.4
 * names for the most current one, then by CRL number.
 */
function compareDeltaCrlRecency(
	left: ParsedCertificateRevocationList,
	right: ParsedCertificateRevocationList,
): number {
	const byTime = right.thisUpdate.getTime() - left.thisUpdate.getTime();
	if (byTime !== 0) return byTime;
	const leftNumber = left.crlNumber ?? 0n;
	const rightNumber = right.crlNumber ?? 0n;
	return leftNumber === rightNumber ? 0 : leftNumber < rightNumber ? 1 : -1;
}

/**
 * Whether `newer` supersedes `older` by both its `thisUpdate` and its CRL
 * number (RFC 5280 §5.2.3, §5.1.2.4). RFC 5280 leaves a pair whose keys
 * disagree unspecified, and micro509 ranks such a pair alike.
 */
function supersedesDeltaCrl(
	newer: ParsedCertificateRevocationList,
	older: ParsedCertificateRevocationList,
): boolean {
	return (
		newer.thisUpdate.getTime() > older.thisUpdate.getTime() &&
		newer.crlNumber !== undefined &&
		older.crlNumber !== undefined &&
		newer.crlNumber > older.crlNumber
	);
}

/**
 * Result of {@linkcode checkCertificateRevocationAgainstCrlsBy}. `checked`
 * names the delta CRL its result came from, if any. `unsettled` means an
 * applicable delta CRL could not settle the status (`delta_unusable`), or the
 * {@linkcode DELTA_CRL_ATTEMPTS_PER_BASE} limit or a shared
 * {@linkcode DeltaCrlBudget} left a delta CRL unread that counts under
 * `unreadSupersededDeltaCrls` (`retry_limit`). An unread delta CRL may then
 * revoke the certificate, so the complete CRL's good is no evidence.
 *
 * @internal
 */
export type CrlsCheckOutcome =
	| {
			readonly kind: 'checked';
			readonly result: CheckCertificateRevocationAgainstCrlResult;
			readonly deltaCrl?: ParsedCertificateRevocationList;
	  }
	| { readonly kind: 'unsettled'; readonly reason: 'delta_unusable' | 'retry_limit' };

/**
 * Checks `certificate` against `completeCrl`, which `authority` signs, and
 * the delta CRLs in `deltaCrls` that update it, newest first. A rejected
 * delta CRL, or one past its `nextUpdate` that records no lasting revocation,
 * passes the search to the next. The first current delta CRL settles the
 * status, and one past its `nextUpdate` settles a revocation no later CRL
 * could remove (RFC 5280 §5.3.1, §3.3). After a good status, older delta CRLs
 * are still read for such a revocation the newer one omits. Each delta CRL
 * check spends one from {@linkcode DELTA_CRL_ATTEMPTS_PER_BASE} and from every
 * budget in `budgets`. When they leave a delta CRL unread, the outcome is
 * `retry_limit` unless the complete CRL holds such a revocation. Under
 * `unreadSupersededDeltaCrls: 'ignore'`, only an unread delta CRL that
 * {@linkcode mayChangeSettledStatus} finds could change the status counts. A
 * complete CRL that does not cover `certificate` spends none.
 *
 * @internal
 */
export async function checkCertificateRevocationAgainstCrlsBy(
	certificate: ParsedCertificate,
	completeCrl: ParsedCertificateRevocationList,
	deltaCrls: readonly ParsedCertificateRevocationList[],
	authority: CrlAuthority,
	options: CrlCheckOptions,
	verification: CallerVerification,
	budgets: readonly DeltaCrlBudget[] = [],
): Promise<CrlsCheckOutcome> {
	const authenticated = await authenticateCrl(completeCrl, authority, verification);
	if (!authenticated.ok) {
		return {
			kind: 'checked',
			result: checkCertificateRevocationAgainstCrlFailureResult(
				authenticated.code,
				authenticated.message,
			),
		};
	}
	const at = options.at ?? new Date();
	const candidates = checkCrlApplicability(certificate, authenticated.value).ok
		? rankApplicableDeltaCrls(authenticated.value, deltaCrls, at, options.clockSkewMs ?? 0)
		: [];
	const search: DeltaCrlSearch = { attempts: 0, unread: [] };
	for (const [index, deltaCrl] of candidates.entries()) {
		if (!spendDeltaCrlAttempt(search, budgets)) {
			search.unread = candidates.slice(index);
			break;
		}
		recordDeltaCrlOutcome(
			search,
			certificate,
			deltaCrl,
			await checkRevocationAgainstAuthenticatedCrl(
				certificate,
				authenticated.value,
				authority,
				{ ...options, deltaCrl },
				verification,
			),
			at,
		);
		if (search.result !== undefined) return search.result;
	}
	const unreadMaySettle =
		options.unreadSupersededDeltaCrls === 'ignore'
			? search.unread.some((deltaCrl) => mayChangeSettledStatus(search, deltaCrl, at, options))
			: search.unread.length > 0;
	if (!unreadMaySettle && search.good !== undefined) return search.good;
	const alone = await checkRevocationAgainstAuthenticatedCrl(
		certificate,
		authenticated.value,
		authority,
		options,
		verification,
	);
	const aloneResult = alone.kind === 'checked' ? alone.result : alone.failure;
	return unreadMaySettle
		? settledOrUnsettled(irremovableCrlRevocation(certificate, aloneResult, at), 'retry_limit')
		: { kind: 'checked', result: aloneResult };
}

/**
 * Where {@linkcode checkCertificateRevocationAgainstCrlsBy} stands in its
 * delta CRL candidates: `newest` is the first one examined that was not
 * rejected, and `unread` the ones the limits left unread.
 */
interface DeltaCrlSearch {
	attempts: number;
	newest?: ParsedCertificateRevocationList;
	unread: readonly ParsedCertificateRevocationList[];
	good?: {
		readonly kind: 'checked';
		readonly result: CheckCertificateRevocationAgainstCrlResult;
		readonly deltaCrl: ParsedCertificateRevocationList;
	};
	result?: CrlsCheckOutcome;
}

/**
 * Whether reading the unread `deltaCrl` could change the status `search`
 * reached by more than an older entry its newer delta CRLs omit. After a good
 * status, only a delta CRL that the one settling it supersedes cannot.
 * Otherwise only one that is not current and that a delta CRL examined
 * supersedes cannot, since a current one settles the status.
 */
function mayChangeSettledStatus(
	search: DeltaCrlSearch,
	deltaCrl: ParsedCertificateRevocationList,
	at: Date,
	options: CrlCheckOptions,
): boolean {
	if (search.good !== undefined) return !supersedesDeltaCrl(search.good.deltaCrl, deltaCrl);
	const current =
		deltaCrlFreshnessFailure(deltaCrl, at, options.clockSkewMs ?? 0, options.maxAgeMs) ===
		undefined;
	return current || search.newest === undefined || !supersedesDeltaCrl(search.newest, deltaCrl);
}

/** Spends one delta CRL check from the per-base limit and every budget, or none when any is spent. */
function spendDeltaCrlAttempt(search: DeltaCrlSearch, budgets: readonly DeltaCrlBudget[]): boolean {
	if (
		search.attempts >= DELTA_CRL_ATTEMPTS_PER_BASE ||
		budgets.some((budget) => budget.remaining <= 0)
	) {
		return false;
	}
	search.attempts += 1;
	for (const budget of budgets) budget.remaining -= 1;
	return true;
}

/**
 * Folds the outcome of `deltaCrl` into `search`. A delta CRL that the one
 * settling the status as good supersedes only adds what
 * {@linkcode olderDeltaRevocation} finds. Any other settles like the first,
 * so two delta CRLs ranked alike that disagree yield the stricter result.
 */
function recordDeltaCrlOutcome(
	search: DeltaCrlSearch,
	certificate: ParsedCertificate,
	deltaCrl: ParsedCertificateRevocationList,
	outcome: AuthenticatedCrlCheckOutcome,
	at: Date,
): void {
	if (outcome.kind === 'delta_rejected') return;
	search.newest ??= deltaCrl;
	if (search.good !== undefined && supersedesDeltaCrl(search.good.deltaCrl, deltaCrl)) {
		search.result = olderDeltaRevocation(certificate, deltaCrl, outcome, at);
		return;
	}
	if (outcome.kind === 'checked') {
		if (!isGoodResult(outcome.result)) {
			search.result = { kind: 'checked', result: outcome.result, deltaCrl };
		} else {
			search.good ??= { kind: 'checked', result: outcome.result, deltaCrl };
		}
	} else if (outcome.kind === 'delta_unresolved') {
		search.result = settledOrUnsettled(
			irremovableCrlRevocation(certificate, outcome.complete, at),
			'delta_unusable',
		);
	}
}

function isGoodResult(result: CheckCertificateRevocationAgainstCrlResult): boolean {
	return result.ok && result.value.status === 'good';
}

/**
 * What an older delta CRL changes after a newer one settled the status as
 * good: a revocation no later CRL may drop (RFC 5280 §5.3.1, §3.3), a
 * failure such as an entry `unrecognizedReasonCode: 'reject'` refuses, or
 * entries that cannot settle the status. A newer delta CRL that omits such an
 * entry contradicts its issuer.
 */
function olderDeltaRevocation(
	certificate: ParsedCertificate,
	deltaCrl: ParsedCertificateRevocationList,
	outcome: AuthenticatedCrlCheckOutcome,
	at: Date,
): CrlsCheckOutcome | undefined {
	if (outcome.kind === 'delta_unresolved') {
		return settledOrUnsettled(
			irremovableCrlRevocation(certificate, outcome.complete, at),
			'delta_unusable',
		);
	}
	if (outcome.kind !== 'checked') return undefined;
	if (!outcome.result.ok) return { kind: 'checked', result: outcome.result, deltaCrl };
	const revoked = irremovableCrlRevocation(certificate, outcome.result, at);
	return revoked === undefined ? undefined : { kind: 'checked', result: revoked, deltaCrl };
}

function settledOrUnsettled(
	result: CheckCertificateRevocationAgainstCrlResult | undefined,
	reason: Extract<CrlsCheckOutcome, { readonly kind: 'unsettled' }>['reason'],
): CrlsCheckOutcome {
	return result === undefined ? { kind: 'unsettled', reason } : { kind: 'checked', result };
}
