/**
 * Resolve a certificate's status from a complete CRL and an optional delta CRL.
 *
 * @module
 */

import { toHex } from '#micro509/internal/asn1/asn1';
import { DECODE_REFUSAL_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
import type { CallerVerification } from '#micro509/internal/crypto/sig-verify';
import { callerVerification } from '#micro509/internal/crypto/sig-verify';
import type { ErrorResult } from '#micro509/result/result';
import {
	authenticateCrl,
	crlFreshnessFailure,
	deltaCrlFreshnessFailure,
	isIssuedCrl,
} from '#micro509/revocation/crl/authenticate';
import type {
	CheckCertificateRevocationAgainstCrlErrorCode,
	CheckCertificateRevocationAgainstCrlFailure,
	CheckCertificateRevocationAgainstCrlFailureDetails,
	CheckCertificateRevocationAgainstCrlInput,
	CheckCertificateRevocationAgainstCrlResult,
	CheckCertificateRevocationAgainstCrlValue,
	CrlAuthority,
	CrlCheckOptions,
	CrlSource,
	ParsedCertificateRevocationList,
	ParsedRevokedCertificate,
	UnrecognizedReasonCodePolicy,
} from '#micro509/revocation/crl/model';
import type { CrlApplicabilityFailure } from '#micro509/revocation/crl/scope';
import {
	checkCertificateRevocationAgainstCrlFailureResult,
	checkCrlApplicability,
	checkDeltaCrlCompatibility,
	crlNameRefusalFailure,
	directoryNameDerHexMatchesParsedName,
	nonApplicable,
} from '#micro509/revocation/crl/scope';
import { assertClockSkew, assertCrlMaxAge } from '#micro509/revocation/options';
import { normalizeCertificate } from '#micro509/revocation/source';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import type { DistributionPointReason } from '#micro509/x509/extensions/model';
import { compareDistinguishedNames } from '#micro509/x509/names/compare';
import type { GeneralName } from '#micro509/x509/names/model';

/** Internal result of looking up a serial number in a CRL's revoked entries. */
type RevokedCertificateLookupResult =
	| {
			readonly ok: true;
			/** Matching revoked entry, if found. */
			readonly entry?: ParsedRevokedCertificate;
	  }
	| ErrorResult<
			CheckCertificateRevocationAgainstCrlErrorCode,
			CheckCertificateRevocationAgainstCrlFailureDetails,
			CheckCertificateRevocationAgainstCrlFailure
	  >;

/**
 * End-to-end revocation check: validates the CRL (and optional delta CRL),
 * verifies applicability via distribution-point and scope matching, then
 * resolves the certificate's revocation status.
 *
 * Returns `good` if the serial is absent, `revoked` with date/reason if present,
 * or an error if the CRL cannot be validated or is non-applicable.
 *
 * @example
 * ```ts
 * import { checkCertificateRevocationAgainstCrl } from 'micro509';
 *
 * const result = await checkCertificateRevocationAgainstCrl({
 *   certificate: leafPem,
 *   issuerCertificate: caPem,
 *   crl: crlPem,
 * });
 * if (result.ok && result.value.status === 'revoked') {
 *   console.log('revoked on', result.value.revocationDate);
 * }
 * ```
 */
export async function checkCertificateRevocationAgainstCrl(
	input: CheckCertificateRevocationAgainstCrlInput,
): Promise<CheckCertificateRevocationAgainstCrlResult> {
	return await checkCertificateRevocationAgainstCrlWith(
		input,
		callerVerification(input.signatureVerifiers),
	);
}

/**
 * {@linkcode checkCertificateRevocationAgainstCrl} with resolved caller
 * verification, which can carry the issuer's inherited key parameters.
 *
 * @internal
 */
async function checkCertificateRevocationAgainstCrlWith(
	input: CheckCertificateRevocationAgainstCrlInput,
	verification: CallerVerification,
): Promise<CheckCertificateRevocationAgainstCrlResult> {
	assertCrlMaxAge(input.maxAgeMs);
	assertClockSkew(input.clockSkewMs);
	let certificate: ParsedCertificate;
	try {
		certificate = normalizeCertificate(input.certificate);
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? checkCertificateRevocationAgainstCrlFailureResult(
					'malformed',
					'certificate input is malformed',
				)
			: checkCertificateRevocationAgainstCrlFailureResult(refusal.code, refusal.message);
	}
	return await checkCertificateRevocationAgainstCrlBy(
		certificate,
		input.crl,
		{ kind: 'certificate', certificate: input.issuerCertificate },
		input,
		verification,
	);
}

/**
 * {@linkcode checkCertificateRevocationAgainstCrl} for a CRL that `authority`
 * signs, which may be a bare trust anchor.
 *
 * @internal
 */
async function checkCertificateRevocationAgainstCrlBy(
	certificate: ParsedCertificate,
	crl: CrlSource,
	authority: CrlAuthority,
	options: CrlCheckOptions,
	verification: CallerVerification,
): Promise<CheckCertificateRevocationAgainstCrlResult> {
	const authenticated = await authenticateCrl(crl, authority, verification);
	if (!authenticated.ok) {
		return checkCertificateRevocationAgainstCrlFailureResult(
			authenticated.code,
			authenticated.message,
		);
	}
	const outcome = await checkRevocationAgainstAuthenticatedCrl(
		certificate,
		authenticated.value,
		authority,
		options,
		verification,
	);
	if (outcome.kind === 'checked') return outcome.result;
	const complete =
		outcome.kind === 'delta_unresolved'
			? outcome.complete
			: await checkCompleteCrlAlone(
					certificate,
					authenticated.value,
					authority,
					options,
					verification,
				);
	if (outcome.kind === 'delta_stale') return complete;
	return (
		irremovableCrlRevocation(certificate, complete, options.at ?? new Date()) ?? outcome.failure
	);
}

/** {@linkcode checkRevocationAgainstAuthenticatedCrl} on `completeCrl` without its delta CRL. */
async function checkCompleteCrlAlone(
	certificate: ParsedCertificate,
	completeCrl: ParsedCertificateRevocationList,
	authority: CrlAuthority,
	options: CrlCheckOptions,
	verification: CallerVerification,
): Promise<CheckCertificateRevocationAgainstCrlResult> {
	const { deltaCrl: _deltaCrl, ...completeOnly } = options;
	const alone = await checkRevocationAgainstAuthenticatedCrl(
		certificate,
		completeCrl,
		authority,
		completeOnly,
		verification,
	);
	return alone.kind === 'checked' ? alone.result : alone.failure;
}

/**
 * Result of {@linkcode checkRevocationAgainstAuthenticatedCrl}, keyed by the
 * stage that settled it. `delta_rejected` means the delta CRL failed
 * authentication, freshness, compatibility or applicability;
 * `delta_stale` means it passed them except freshness and records no
 * revocation that stands, so it settles nothing;
 * `delta_unresolved` means it passed them and its revoked entries could not
 * settle the certificate's status; `complete` is then the complete CRL's own
 * result, without its freshness check.
 */
export type AuthenticatedCrlCheckOutcome =
	| { readonly kind: 'checked'; readonly result: CheckCertificateRevocationAgainstCrlResult }
	| { readonly kind: 'delta_rejected'; readonly failure: CrlApplicabilityFailure }
	| { readonly kind: 'delta_stale'; readonly failure: CrlApplicabilityFailure }
	| {
			readonly kind: 'delta_unresolved';
			readonly failure: CrlApplicabilityFailure;
			readonly complete: CheckCertificateRevocationAgainstCrlResult;
	  };

/**
 * Checks `certificate` against a complete CRL that {@linkcode authenticateCrl}
 * accepted for `authority`, updated by `input.deltaCrl` when given.
 */
export async function checkRevocationAgainstAuthenticatedCrl(
	certificate: ParsedCertificate,
	completeCrl: ParsedCertificateRevocationList,
	authority: CrlAuthority,
	input: CrlCheckOptions,
	verification: CallerVerification = callerVerification(input.signatureVerifiers),
): Promise<AuthenticatedCrlCheckOutcome> {
	if (input.deltaCrl === undefined) {
		const freshnessFailure = crlFreshnessFailure(
			completeCrl,
			input.at ?? new Date(),
			input.clockSkewMs ?? 0,
			input.maxAgeMs,
		);
		if (freshnessFailure !== undefined) {
			return {
				kind: 'checked',
				result: staleCompleteCrlResult(
					certificate,
					completeCrl,
					checkCertificateRevocationAgainstCrlFailureResult('stale_crl', freshnessFailure),
					input,
				),
			};
		}
	}
	const deltaResult = await validateOptionalDeltaCrl(input, completeCrl, authority, verification);
	if (!deltaResult.ok) return { kind: 'delta_rejected', failure: deltaResult };
	if (deltaResult.value !== undefined && deltaResult.stale !== undefined) {
		return staleDeltaCrlOutcome(
			certificate,
			completeCrl,
			deltaResult.value,
			deltaResult.stale,
			input,
		);
	}
	const deltaCrl = deltaResult.value;
	const applicability = checkCrlApplicability(certificate, completeCrl);
	if (!applicability.ok) return { kind: 'checked', result: applicability.failure };
	if (deltaCrl !== undefined) {
		const deltaApplicability = checkCrlApplicability(certificate, deltaCrl, true);
		if (!deltaApplicability.ok) {
			return { kind: 'delta_rejected', failure: deltaApplicability.failure };
		}
	}
	const completeRevoked = findRevokedCertificateEntry(certificate, completeCrl);
	if (!completeRevoked.ok) return { kind: 'checked', result: completeRevoked };
	let deltaRevoked: ParsedRevokedCertificate | undefined;
	if (deltaCrl !== undefined) {
		const deltaLookup = findRevokedCertificateEntry(certificate, deltaCrl);
		if (!deltaLookup.ok) {
			return {
				kind: 'delta_unresolved',
				failure: deltaLookup,
				complete: resolveCertificateRevocationStatus(
					certificate,
					undefined,
					completeCrl,
					completeRevoked.entry,
					undefined,
					applicability.coveredReasons,
					input.unrecognizedReasonCode ?? 'revoked',
				),
			};
		}
		deltaRevoked = deltaLookup.entry;
	}
	return {
		kind: 'checked',
		result: resolveCertificateRevocationStatus(
			certificate,
			deltaCrl?.thisUpdate,
			completeCrl,
			completeRevoked.entry,
			deltaRevoked,
			applicability.coveredReasons,
			input.unrecognizedReasonCode ?? 'revoked',
		),
	};
}

/**
 * `result` when it revokes `certificate` in a way no delta CRL could undo at
 * `at`. RFC 5280 §5.3.1 lets removeFromCRL clear only a certificateHold entry
 * or a certificate that has expired.
 */
export function irremovableCrlRevocation(
	certificate: ParsedCertificate,
	result: CheckCertificateRevocationAgainstCrlResult,
	at: Date,
): Extract<CheckCertificateRevocationAgainstCrlResult, { readonly ok: true }> | undefined {
	return certificate.notAfter.getTime() >= at.getTime() &&
		result.ok &&
		result.value.status === 'revoked' &&
		result.value.reasonCode !== 'certificateHold'
		? result
		: undefined;
}

/**
 * Authenticates an optional delta CRL and checks compatibility with its
 * complete CRL. A delta CRL issued by `input.at` but not current there comes
 * back with the freshness failure as `stale`.
 */
async function validateOptionalDeltaCrl(
	input: CrlCheckOptions,
	completeCrl: ParsedCertificateRevocationList,
	authority: CrlAuthority,
	verification: CallerVerification,
): Promise<
	| {
			readonly ok: true;
			readonly value?: ParsedCertificateRevocationList;
			readonly stale?: CrlApplicabilityFailure;
	  }
	| CrlApplicabilityFailure
> {
	if (input.deltaCrl === undefined) return { ok: true };
	assertCrlMaxAge(input.maxAgeMs);
	assertClockSkew(input.clockSkewMs);
	const authenticated = await authenticateCrl(input.deltaCrl, authority, verification);
	if (!authenticated.ok) {
		return checkCertificateRevocationAgainstCrlFailureResult(
			authenticated.code,
			authenticated.message,
		);
	}
	const at = input.at ?? new Date();
	const skew = input.clockSkewMs ?? 0;
	const freshnessFailure = deltaCrlFreshnessFailure(authenticated.value, at, skew, input.maxAgeMs);
	if (freshnessFailure !== undefined && !isIssuedCrl(authenticated.value, at, skew)) {
		return checkCertificateRevocationAgainstCrlFailureResult('stale_crl', freshnessFailure);
	}
	let compatibilityFailure: CrlApplicabilityFailure | undefined;
	try {
		compatibilityFailure = checkDeltaCrlCompatibility(completeCrl, authenticated.value);
	} catch (error) {
		return crlNameRefusalFailure(error);
	}
	if (compatibilityFailure !== undefined) {
		return freshnessFailure === undefined
			? compatibilityFailure
			: checkCertificateRevocationAgainstCrlFailureResult('stale_crl', freshnessFailure);
	}
	return {
		ok: true,
		value: authenticated.value,
		...(freshnessFailure === undefined
			? {}
			: {
					stale: checkCertificateRevocationAgainstCrlFailureResult('stale_crl', freshnessFailure),
				}),
	};
}

/**
 * The result of `completeCrl`, which is not current at `input.at`: its
 * revocation of `certificate` when no later CRL could remove it (RFC 5280
 * §5.3.1, §3.3), otherwise `stale`. A CRL issued after `input.at` yields
 * `stale`.
 */
function staleCompleteCrlResult(
	certificate: ParsedCertificate,
	completeCrl: ParsedCertificateRevocationList,
	stale: CheckCertificateRevocationAgainstCrlResult,
	input: CrlCheckOptions,
): CheckCertificateRevocationAgainstCrlResult {
	const at = input.at ?? new Date();
	if (
		!isIssuedCrl(completeCrl, at, input.clockSkewMs ?? 0) ||
		!checkCrlApplicability(certificate, completeCrl).ok
	) {
		return stale;
	}
	const lookup = findRevokedCertificateEntry(certificate, completeCrl);
	if (!lookup.ok || lookup.entry === undefined) return stale;
	const result = revokedEntryResult(
		completeCrl,
		lookup.entry,
		input.unrecognizedReasonCode ?? 'revoked',
	);
	if (!result.ok) return result;
	return irremovableCrlRevocation(certificate, result, at) ?? stale;
}

/**
 * The outcome of `deltaCrl`, which updates `completeCrl` but is not current at
 * `input.at`. Its revocation of `certificate` settles the status when no later
 * CRL could remove it (RFC 5280 §5.3.1). Otherwise it is `delta_stale` when it
 * applies to `certificate`, and settles nothing. A delta CRL that does not
 * apply is rejected with `stale`.
 */
function staleDeltaCrlOutcome(
	certificate: ParsedCertificate,
	completeCrl: ParsedCertificateRevocationList,
	deltaCrl: ParsedCertificateRevocationList,
	stale: CrlApplicabilityFailure,
	input: CrlCheckOptions,
): AuthenticatedCrlCheckOutcome {
	const rejected = { kind: 'delta_rejected', failure: stale } as const;
	if (
		!checkCrlApplicability(certificate, completeCrl).ok ||
		!checkCrlApplicability(certificate, deltaCrl, true).ok
	) {
		return rejected;
	}
	const lookup = findRevokedCertificateEntry(certificate, deltaCrl);
	if (!lookup.ok) return rejected;
	const settled = { kind: 'delta_stale', failure: stale } as const;
	if (lookup.entry === undefined || lookup.entry.reasonCode === 'removeFromCRL') return settled;
	const result = revokedEntryResult(
		completeCrl,
		lookup.entry,
		input.unrecognizedReasonCode ?? 'revoked',
	);
	if (!result.ok) return { kind: 'checked', result };
	return irremovableCrlRevocation(certificate, result, input.at ?? new Date()) === undefined
		? settled
		: { kind: 'checked', result };
}

/** Wraps a success value into a `CheckCertificateRevocationAgainstCrlResult`. */
function checkCertificateRevocationAgainstCrlSuccess(
	value: CheckCertificateRevocationAgainstCrlValue,
): CheckCertificateRevocationAgainstCrlResult {
	return { ok: true, value };
}

/**
 * Quick serial-number lookup — returns `true` if the serial appears in the
 * CRL's revoked entries. Does **not** validate the CRL or check applicability.
 */
export function isCertificateRevoked(
	certificateSerialNumber: Uint8Array | string,
	crl: ParsedCertificateRevocationList,
): boolean {
	const serialNumberHex =
		typeof certificateSerialNumber === 'string'
			? certificateSerialNumber.toLowerCase()
			: toHex(certificateSerialNumber);
	return crl.revokedCertificates.some(
		(entry) => entry.serialNumberHex.toLowerCase() === serialNumberHex,
	);
}

/** Searches CRL entries for the certificate's serial, respecting indirect-CRL issuer overrides. */
function findRevokedCertificateEntry(
	certificate: ParsedCertificate,
	crl: ParsedCertificateRevocationList,
): RevokedCertificateLookupResult {
	try {
		return lookupRevokedCertificateEntry(certificate, crl);
	} catch (error) {
		return crlNameRefusalFailure(error);
	}
}

function lookupRevokedCertificateEntry(
	certificate: ParsedCertificate,
	crl: ParsedCertificateRevocationList,
): RevokedCertificateLookupResult {
	const serialNumberHex = certificate.serialNumberHex.toLowerCase();
	let effectiveIssuer: readonly GeneralName[] | undefined;
	let sawUnsupportedIssuer = false;
	let matchedEntry: ParsedRevokedCertificate | undefined;
	for (const entry of crl.revokedCertificates) {
		if (entry.certificateIssuer !== undefined) {
			effectiveIssuer = entry.certificateIssuer;
		}
		if (entry.serialNumberHex.toLowerCase() !== serialNumberHex) {
			continue;
		}
		const issuerMatch = matchesRevokedEntryIssuer(certificate, crl, effectiveIssuer);
		if (issuerMatch === 'match') {
			if (matchedEntry !== undefined) {
				return checkCertificateRevocationAgainstCrlFailureResult(
					'signature_invalid',
					'CRL contains multiple revoked entries for certificate',
				);
			}
			matchedEntry = entry;
			continue;
		}
		if (issuerMatch === 'unsupported') {
			sawUnsupportedIssuer = true;
		}
	}
	if (matchedEntry !== undefined) {
		return { ok: true, entry: matchedEntry };
	}
	if (sawUnsupportedIssuer) {
		return nonApplicable(
			'unsupported_indirect_crl',
			'indirect CRL entry certificateIssuer must include a directoryName',
		);
	}
	return { ok: true };
}

/** Determines whether a revoked entry's effective issuer matches the certificate's issuer. */
function matchesRevokedEntryIssuer(
	certificate: ParsedCertificate,
	crl: ParsedCertificateRevocationList,
	effectiveIssuer: readonly GeneralName[] | undefined,
): 'match' | 'mismatch' | 'unsupported' {
	if (effectiveIssuer === undefined) {
		return compareDistinguishedNames(certificate.issuer, crl.issuer) ? 'match' : 'mismatch';
	}
	let sawUnsupportedName = false;
	for (const generalName of effectiveIssuer) {
		if (generalName.type === 'directoryName') {
			if (directoryNameDerHexMatchesParsedName(generalName.derHex, certificate.issuer)) {
				return 'match';
			}
			continue;
		}
		sawUnsupportedName = true;
	}
	return sawUnsupportedName ? 'unsupported' : 'mismatch';
}

/**
 * Merges complete and delta CRL entries into a final `good`/`revoked` status
 * per the RFC 5280 §6.3.3 (i)-(k) relying-party algorithm.
 *
 * Deliberately harder than (i)-(k) on `removeFromCRL`: the entry clears a
 * revocation only in the two situations §5.2.4(b)/§5.3.1 permit an issuer to
 * emit it, a complete-CRL `certificateHold` entry or a certificate that
 * expired before the delta CRL's thisUpdate.
 */
function resolveCertificateRevocationStatus(
	certificate: ParsedCertificate,
	deltaThisUpdate: Date | undefined,
	completeCrl: ParsedCertificateRevocationList,
	completeEntry: ParsedRevokedCertificate | undefined,
	deltaEntry: ParsedRevokedCertificate | undefined,
	coveredReasons: readonly DistributionPointReason[],
	unrecognizedReasonCode: UnrecognizedReasonCodePolicy,
): CheckCertificateRevocationAgainstCrlResult {
	if (deltaEntry !== undefined) {
		if (deltaEntry.reasonCode === 'removeFromCRL') {
			if (
				completeEntry?.reasonCode === 'certificateHold' ||
				(deltaThisUpdate !== undefined &&
					certificate.notAfter.getTime() < deltaThisUpdate.getTime())
			) {
				return checkCertificateRevocationAgainstCrlSuccess({
					status: 'good',
					crl: completeCrl,
					coveredReasons,
				});
			}
		} else {
			return revokedEntryResult(completeCrl, deltaEntry, unrecognizedReasonCode);
		}
	}
	if (completeEntry === undefined) {
		return checkCertificateRevocationAgainstCrlSuccess({
			status: 'good',
			crl: completeCrl,
			coveredReasons,
		});
	}
	return revokedEntryResult(completeCrl, completeEntry, unrecognizedReasonCode);
}

function revokedEntryResult(
	completeCrl: ParsedCertificateRevocationList,
	entry: ParsedRevokedCertificate,
	unrecognizedReasonCode: UnrecognizedReasonCodePolicy,
): CheckCertificateRevocationAgainstCrlResult {
	if (unrecognizedReasonCode === 'reject' && typeof entry.reasonCode === 'object') {
		return checkCertificateRevocationAgainstCrlFailureResult(
			'reason_code_unrecognized',
			`CRL entry carries unrecognized reason code ${String(entry.reasonCode.code)}`,
		);
	}
	return checkCertificateRevocationAgainstCrlSuccess({
		status: 'revoked',
		crl: completeCrl,
		revocationDate: entry.revocationDate,
		...(entry.reasonCode === undefined ? {} : { reasonCode: entry.reasonCode }),
	});
}
