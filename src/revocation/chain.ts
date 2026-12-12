/**
 * Walk a validated chain, combine CRL and OCSP findings, and apply the caller's revocation policy.
 *
 * @module
 */

import { resolveSignatureVerifiers } from '#micro509/internal/crypto/sig-verify';
import type {
	EvidenceEvaluation,
	RevocationIssuer,
	SignerValidationContext,
} from '#micro509/revocation/evidence/context';
import { signerValidationContext } from '#micro509/revocation/evidence/context';
import { evaluateCrlEvidence } from '#micro509/revocation/evidence/crl';
import { evaluateOcspEvidence } from '#micro509/revocation/evidence/ocsp';
import { revocationSkipReason } from '#micro509/revocation/exemptions';
import type {
	CertificateRevocationStatus,
	CheckChainRevocationInput,
	CheckChainRevocationResult,
	RevocationExecutionError,
	RevocationIndeterminateReason,
} from '#micro509/revocation/model';
import { assertClockSkew, assertCrlMaxAge } from '#micro509/revocation/options';
import type { TrustAnchor } from '#micro509/verify/anchors';
import { carriesTrustAnchorKey } from '#micro509/verify/anchors';
import { createSpkiDistrustCheck } from '#micro509/verify/path/distrust';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import { compareDistinguishedNames } from '#micro509/x509/names/compare';

/** Indeterminate reasons that keep other evidence from settling the status as `good`. */
const GOOD_BLOCKING_REASONS: ReadonlySet<RevocationIndeterminateReason> = new Set([
	'delta_crl_unusable',
	'delta_crl_retry_limit_exceeded',
	'crl_reason_code_unrecognized',
	'ocsp_reason_code_unrecognized',
]);

/**
 * Evaluates revocation status for a single certificate by combining OCSP and
 * CRL evidence.
 *
 * Both evidence kinds are always evaluated: a validated `revoked` verdict from
 * either source wins regardless of {@linkcode RevocationPolicy.prefer}
 * (fail-closed). Otherwise the preferred source's `good` verdict is reported —
 * for `'best-available'` the source with the later evidence `thisUpdate` wins,
 * ties favoring OCSP. An indeterminate reason in
 * {@linkcode GOOD_BLOCKING_REASONS} from either source outranks a `good`
 * verdict. If neither source is definitive, indeterminate reasons from both
 * are merged.
 */
async function evaluateCertificateRevocation(
	cert: ParsedCertificate,
	issuer: RevocationIssuer,
	input: CheckChainRevocationInput,
	signerCtx: SignerValidationContext,
): Promise<EvidenceEvaluation> {
	const prefer = input.policy?.prefer ?? 'best-available';
	const ocsp = await evaluateOcspEvidence(cert, issuer, input, signerCtx);
	const crl = await evaluateCrlEvidence(cert, issuer, input, signerCtx);
	const executionErrors = [...ocsp.executionErrors, ...crl.executionErrors];

	// 'best-available' ranks by evidence freshness; the sort is stable, so
	// equal (or absent) thisUpdate keeps OCSP first.
	const ordered =
		prefer === 'crl'
			? [crl, ocsp]
			: prefer === 'ocsp'
				? [ocsp, crl]
				: [ocsp, crl].sort(
						(a, b) =>
							(b.status.source?.thisUpdate?.getTime() ?? 0) -
							(a.status.source?.thisUpdate?.getTime() ?? 0),
					);
	const revoked = ordered.find((evaluation) => evaluation.status.status === 'revoked');
	if (revoked !== undefined) {
		return { status: revoked.status, executionErrors };
	}
	const good = ordered.find((evaluation) => evaluation.status.status === 'good');
	const blocked = [crl, ocsp].some((evaluation) =>
		evaluation.status.indeterminateReasons?.some((reason) => GOOD_BLOCKING_REASONS.has(reason)),
	);
	if (good !== undefined && !blocked) {
		return { status: good.status, executionErrors };
	}

	const reasons = new Set<RevocationIndeterminateReason>();
	for (const evaluation of ordered) {
		for (const reason of evaluation.status.indeterminateReasons ?? []) {
			reasons.add(reason);
		}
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

/**
 * @throws RangeError when `trustAnchor` did not issue the last certificate of
 * `chain`, or that certificate is the anchor's own.
 */
function assertIssuedByTrustAnchor(
	chain: readonly ParsedCertificate[],
	trustAnchor: TrustAnchor | undefined,
): void {
	const top = chain[chain.length - 1];
	if (trustAnchor === undefined || top === undefined) return;
	if (carriesTrustAnchorKey(top, trustAnchor)) {
		throw new RangeError('chain ends with the trust anchor certificate; omit it or trustAnchor');
	}
	if (!compareDistinguishedNames(top.issuer, trustAnchor.subject)) {
		throw new RangeError('trustAnchor does not name the issuer of the last chain certificate');
	}
}

/** The issuer of `chain[index]`: the next chain certificate, or the bare anchor above the last. */
function issuerAt(
	chain: readonly ParsedCertificate[],
	index: number,
	trustAnchor: TrustAnchor | undefined,
): RevocationIssuer | undefined {
	const next = chain[index + 1];
	if (next !== undefined) return { kind: 'certificate', certificate: next };
	return trustAnchor === undefined ? undefined : { kind: 'trust_anchor', trustAnchor };
}

/**
 * Each certificate of `chain` that has an issuer, with that issuer. Without
 * `trustAnchor` the last certificate is the anchor and has none.
 */
function certificatesWithIssuers(
	chain: readonly ParsedCertificate[],
	trustAnchor: TrustAnchor | undefined,
): readonly { readonly cert: ParsedCertificate; readonly issuer: RevocationIssuer }[] {
	return chain.flatMap((cert, index) => {
		const issuer = issuerAt(chain, index, trustAnchor);
		return issuer === undefined ? [] : [{ cert, issuer }];
	});
}

/**
 * Checks revocation status for all certificates in a validated chain.
 *
 * Evaluates CRL and OCSP evidence against each certificate (except the trust
 * anchor at the end of `chain`; with `trustAnchor`, every certificate), applies
 * the revocation policy, and returns a unified decision. A
 * certificate carrying noRevAvail or id-pkix-ocsp-nocheck is reported as
 * `skipped` without consulting evidence (RFC 9608 §4).
 *
 * @example
 * ```ts
 * const result = await checkChainRevocation({
 *   chain: validatedChain,
 *   crls: [crl1, crl2],
 *   ocspResponses: [ocspResponseDer],
 *   policy: { mode: 'hard-fail' },
 * });
 * if (result.value.decision === 'deny') {
 *   console.log('Revocation check failed');
 * }
 * ```
 */
export async function checkChainRevocation(
	input: CheckChainRevocationInput,
): Promise<CheckChainRevocationResult> {
	return await checkChainRevocationAt({ ...input, at: input.at ?? new Date() });
}

/** {@linkcode checkChainRevocation} with its evaluation time resolved once for every check. */
async function checkChainRevocationAt(
	input: CheckChainRevocationInput & { readonly at: Date },
): Promise<CheckChainRevocationResult> {
	const { chain, policy } = input;
	assertCrlMaxAge(policy?.crlMaxAgeMs);
	assertClockSkew(policy?.clockSkewMs);
	const verifiers = resolveSignatureVerifiers(input.signatureVerifiers);
	createSpkiDistrustCheck(input.distrustedSpkiSha256);
	assertIssuedByTrustAnchor(chain, input.trustAnchor);
	const mode = policy?.mode ?? 'hard-fail';

	// Empty chain → allow
	if (chain.length === 0) {
		return {
			ok: true,
			value: {
				decision: 'allow',
				summary: { revokedCertificates: [], indeterminateCertificates: [] },
				certificates: [],
			},
		};
	}

	const signerCtx = signerValidationContext(input, verifiers);

	const certificates: CertificateRevocationStatus[] = [];
	const revokedCertificates: ParsedCertificate[] = [];
	const indeterminateCertificates: ParsedCertificate[] = [];
	const allExecutionErrors: RevocationExecutionError[] = [];

	for (const { cert, issuer } of certificatesWithIssuers(chain, input.trustAnchor)) {
		const skipReason = revocationSkipReason(cert);
		if (skipReason !== undefined) {
			certificates.push({ certificate: cert, status: 'skipped', skipReason });
			continue;
		}

		const { status, executionErrors } = await evaluateCertificateRevocation(
			cert,
			issuer,
			input,
			signerCtx,
		);
		certificates.push(status);
		allExecutionErrors.push(...executionErrors);

		if (status.status === 'revoked') {
			revokedCertificates.push(cert);
		} else if (status.status === 'indeterminate') {
			indeterminateCertificates.push(cert);
		}
	}

	// Apply policy
	const hasRevoked = revokedCertificates.length > 0;
	const hasIndeterminate = indeterminateCertificates.length > 0;
	const decision: 'allow' | 'deny' = hasRevoked
		? 'deny'
		: hasIndeterminate && mode === 'hard-fail'
			? 'deny'
			: 'allow';

	return {
		ok: true,
		value: {
			decision,
			summary: { revokedCertificates, indeterminateCertificates },
			certificates,
			...(allExecutionErrors.length > 0 ? { executionErrors: allExecutionErrors } : {}),
		},
	};
}
