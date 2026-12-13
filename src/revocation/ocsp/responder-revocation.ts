/**
 * Apply delegated responder revocation policy and evaluate the supplied CRLs.
 *
 * @module
 */

import { OIDS } from '#micro509/internal/asn1/oids';
import {
	checkCertificateRevocationAgainstCrlsBy,
	distinctSignedCrls,
} from '#micro509/revocation/crl/delta';
import type {
	CrlCheckOptions,
	CrlSource,
	ParsedCertificateRevocationList,
} from '#micro509/revocation/crl/model';
import { normalizeCrl } from '#micro509/revocation/crl/read';
import { coversAllDistributionPointReasons } from '#micro509/revocation/crl/scope';
import { revocationSkipReasonOf } from '#micro509/revocation/exemptions';
import { validateOcspResponseFailureResult } from '#micro509/revocation/ocsp/errors';
import type {
	OcspResponderRevocationPolicy,
	OcspValidationOptions,
	ResolvedOcspCallerVerification,
	ResolvedOcspKey,
} from '#micro509/revocation/ocsp/model';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';

/** The CRLs among `sources` that parse, split into complete and delta CRLs. */
function partitionResponderCrls(sources: readonly CrlSource[]): {
	readonly complete: readonly ParsedCertificateRevocationList[];
	readonly delta: readonly ParsedCertificateRevocationList[];
} {
	const complete: ParsedCertificateRevocationList[] = [];
	const delta: ParsedCertificateRevocationList[] = [];
	for (const source of sources) {
		let crl: ParsedCertificateRevocationList;
		try {
			crl = normalizeCrl(source);
		} catch {
			continue; // Unusable evidence — try remaining CRLs
		}
		(crl.baseCrlNumber === undefined ? complete : delta).push(crl);
	}
	return { complete: distinctSignedCrls(complete), delta: distinctSignedCrls(delta) };
}

function responderCrlCheck(input: OcspValidationOptions): CrlCheckOptions {
	return {
		at: input.at ?? new Date(),
		...(input.responderRevocationCrlMaxAgeMs === undefined
			? {}
			: { maxAgeMs: input.responderRevocationCrlMaxAgeMs }),
		...(input.clockSkewMs === undefined ? {} : { clockSkewMs: input.clockSkewMs }),
		...(input.responderRevocationUnrecognizedReasonCode === undefined
			? {}
			: { unrecognizedReasonCode: input.responderRevocationUnrecognizedReasonCode }),
		...(input.responderRevocationUnreadSupersededDeltaCrls === undefined
			? {}
			: { unreadSupersededDeltaCrls: input.responderRevocationUnreadSupersededDeltaCrls }),
	};
}

/** The responder revocation outcome that `policy` and the responder's own extensions settle before any CRL is read. */
function responderRevocationSettledWithoutCrls(
	signer: ParsedCertificate,
	policy: OcspResponderRevocationPolicy,
): { readonly ok: true } | ReturnType<typeof validateOcspResponseFailureResult> | undefined {
	if (policy === 'skip') {
		return { ok: true };
	}
	const skipReason = revocationSkipReasonOf(signer);
	if (skipReason === 'no_rev_avail') {
		return policy === 'require-evidence'
			? validateOcspResponseFailureResult(
					'responder_revocation_unknown',
					'Delegated OCSP responder carries noRevAvail, which no CRL lists',
				)
			: { ok: true };
	}
	return skipReason === 'ocsp_nocheck' && policy !== 'require-evidence' ? { ok: true } : undefined;
}

/**
 * Applies the delegated-responder revocation policy (RFC 6960 §4.2.2.2.1).
 * See {@linkcode OcspResponderRevocationPolicy} for the policy semantics.
 */
export async function checkDelegatedResponderRevocation(
	signer: ParsedCertificate,
	issuer: ResolvedOcspKey,
	input: OcspValidationOptions,
	context: ResolvedOcspCallerVerification,
): Promise<{ readonly ok: true } | ReturnType<typeof validateOcspResponseFailureResult>> {
	const policy = input.responderRevocationPolicy ?? 'nocheck-or-evidence';
	const settled = responderRevocationSettledWithoutCrls(signer, policy);
	if (settled !== undefined) {
		return settled;
	}
	const crlCheck = responderCrlCheck(input);
	const verification = {
		verifiers: context.verifiers,
		workingParameters: { parametersDer: context.issuerWorkingKey.parametersDer },
	};
	const crls = partitionResponderCrls(input.responderRevocationCrls ?? []);
	const coveredReasons = new Set<string>();
	let sawUnrecognizedReason = false;
	let sawUnsettledDelta = false;
	for (const crl of crls.complete) {
		const outcome = await checkCertificateRevocationAgainstCrlsBy(
			signer,
			crl,
			crls.delta,
			issuer,
			crlCheck,
			verification,
			[context.deltaBudget],
		);
		if (outcome.kind === 'unsettled') {
			sawUnsettledDelta = true;
			continue;
		}
		const result = outcome.result;
		if (!result.ok) {
			sawUnrecognizedReason ||= result.code === 'reason_code_unrecognized';
			continue; // CRL does not apply to the responder certificate
		}
		if (result.value.status === 'revoked') {
			return validateOcspResponseFailureResult(
				'responder_revoked',
				'Delegated OCSP responder certificate is revoked',
			);
		}
		for (const reason of result.value.coveredReasons) {
			coveredReasons.add(reason);
		}
	}
	if (sawUnrecognizedReason) {
		return validateOcspResponseFailureResult(
			'responder_revocation_unknown',
			'Delegated OCSP responder carries an unrecognized CRL reason code',
		);
	}
	if (sawUnsettledDelta) {
		return validateOcspResponseFailureResult(
			'responder_revocation_unknown',
			'A delta CRL for the delegated OCSP responder could not settle its status',
		);
	}
	// A definitive good requires every revocation reason to be covered; a single
	// reason-scoped CRL does not prove the responder unrevoked.
	if (
		coversAllDistributionPointReasons(coveredReasons) ||
		(policy === 'honor-nocheck' && !hasCriticalCrlDistributionPoints(signer))
	) {
		return { ok: true };
	}
	return validateOcspResponseFailureResult(
		'responder_revocation_unknown',
		'Delegated OCSP responder revocation status could not be established',
	);
}

function hasCriticalCrlDistributionPoints(certificate: ParsedCertificate): boolean {
	return certificate.extensions.some(
		(extension) => extension.oid === OIDS.cRLDistributionPoints && extension.critical,
	);
}
