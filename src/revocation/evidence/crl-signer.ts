/**
 * Find indirect CRL signers and check their paths and revocation evidence under the chain's anchor.
 *
 * @module
 */

import type { SignatureVerifiers } from '#micro509/internal/crypto/sig-verify';
import {
	checkCertificateRevocationAgainstCrlsBy,
	distinctSignedCrls,
} from '#micro509/revocation/crl/delta';
import type { ParsedCertificateRevocationList } from '#micro509/revocation/crl/model';
import { normalizeCrl } from '#micro509/revocation/crl/read';
import { coversAllDistributionPointReasons } from '#micro509/revocation/crl/scope';
import type {
	RevocationIssuer,
	SignerValidationContext,
	SignerValidationState,
} from '#micro509/revocation/evidence/context';
import {
	certCacheKey,
	parseCertificateSafe,
	sameCertificate,
	signerVerification,
} from '#micro509/revocation/evidence/context';
import { revocationSkipReason } from '#micro509/revocation/exemptions';
import type { RevocationCertificateSource } from '#micro509/revocation/model';
import type { TrustAnchor } from '#micro509/verify/anchors';
import { carriesTrustAnchorKey } from '#micro509/verify/anchors';
import type { CandidatePath } from '#micro509/verify/model';
import { verifyPath } from '#micro509/verify/path';
import { pathWorkingKey } from '#micro509/verify/path/working-key';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import type { DistributionPointReason } from '#micro509/x509/extensions/model';
import { compareDistinguishedNames } from '#micro509/x509/names/compare';

function sameIssuer(a: RevocationIssuer, b: RevocationIssuer): boolean {
	if (a.kind === 'certificate' && b.kind === 'certificate') {
		return sameCertificate(a.certificate, b.certificate);
	}
	return a.kind === 'trust_anchor' && b.kind === 'trust_anchor' && a.trustAnchor === b.trustAnchor;
}

/** `certificate` as an issuer: the bare trust anchor when it carries the anchor's name and key. */
function issuerOf(
	certificate: ParsedCertificate,
	trustAnchor: TrustAnchor | undefined,
): RevocationIssuer {
	return trustAnchor !== undefined && carriesTrustAnchorKey(certificate, trustAnchor)
		? { kind: 'trust_anchor', trustAnchor }
		: { kind: 'certificate', certificate };
}

/**
 * Yields every certificate that could have signed the given CRL, AKI/SKI
 * matches before DN matches. All candidates are returned so a certificate whose
 * subject DN collides with the genuine CRL issuer cannot shadow it: each is
 * tried against the CRL signature and its own path to the trust anchor.
 */
function findIndirectCrlIssuers(
	crl: ParsedCertificateRevocationList,
	extraCertificates: readonly RevocationCertificateSource[],
	chain: readonly ParsedCertificate[],
): readonly ParsedCertificate[] {
	const parsedExtras: ParsedCertificate[] = [];
	for (const source of extraCertificates) {
		const parsed = parseCertificateSafe(source);
		if (parsed !== undefined) {
			parsedExtras.push(parsed);
		}
	}

	const candidates = [...parsedExtras, ...chain];
	const matches: ParsedCertificate[] = [];
	const push = (candidate: ParsedCertificate): void => {
		if (!matches.some((existing) => sameCertificate(existing, candidate))) {
			matches.push(candidate);
		}
	};

	if (crl.authorityKeyIdentifier !== undefined) {
		for (const candidate of candidates) {
			if (
				candidate.subjectKeyIdentifier !== undefined &&
				crl.authorityKeyIdentifier.toLowerCase() === candidate.subjectKeyIdentifier.toLowerCase()
			) {
				push(candidate);
			}
		}
	}
	for (const candidate of candidates) {
		if (crl.issuer.derHex === candidate.subject.derHex) {
			push(candidate);
		}
	}

	return matches;
}

/**
 * RFC 5280 §6.3.3(f): confirms the CRL issuer certificate has a valid
 * certification path to the same trust anchor as the certificate under test. A
 * signer already inside the validated chain is authorized by construction. The
 * path check runs without revocation to avoid unbounded recursion.
 */
export async function crlSignerChainsToAnchor(
	candidate: RevocationIssuer,
	chain: readonly ParsedCertificate[],
	extraCertificates: readonly RevocationCertificateSource[],
	at: Date,
	ctx: SignerValidationContext,
): Promise<boolean> {
	if (candidate.kind === 'trust_anchor') {
		return true;
	}
	const signer = candidate.certificate;
	if (chain.some((c) => sameCertificate(c, signer))) {
		return true;
	}
	if (ctx.trustAnchor !== undefined) {
		return await chainsToBareAnchor(signer, chain, extraCertificates, at, ctx.trustAnchor, ctx);
	}
	const trustAnchor = chain[chain.length - 1];
	if (trustAnchor === undefined) {
		return false;
	}
	// The signer's issuer may be a validated chain certificate (a delegated
	// signer issued by an intermediate), so pool the non-anchor chain members
	// with the extras. Exclude the signer and the anchor.
	const pool: ParsedCertificate[] = [];
	const addCandidate = (parsed: ParsedCertificate): void => {
		if (sameCertificate(parsed, signer) || sameCertificate(parsed, trustAnchor)) {
			return;
		}
		if (!pool.some((existing) => sameCertificate(existing, parsed))) {
			pool.push(parsed);
		}
	};
	for (let index = 0; index < chain.length - 1; index += 1) {
		const certificate = chain[index];
		if (certificate !== undefined) {
			addCandidate(certificate);
		}
	}
	for (const source of extraCertificates) {
		const parsed = parseCertificateSafe(source);
		if (parsed !== undefined) {
			addCandidate(parsed);
		}
	}
	const result = await verifyPath({
		leaf: signer.der,
		intermediates: pool.map((certificate) => certificate.der),
		roots: [trustAnchor.der],
		at,
		...signerPathOptions(ctx),
	});
	if (result.ok) recordPathKeys(result.value, ctx);
	return result.ok;
}

/**
 * Remembers the working key (RFC 5280 §6.1.4 (e)) and the issuer that a
 * signer's validated path gives each of its certificates outside the checked
 * chain.
 */
function recordPathKeys(path: CandidatePath, ctx: SignerValidationContext): void {
	path.chain.forEach((certificate, index) => {
		if (ctx.chain.some((member) => sameCertificate(member, certificate))) return;
		const key = certCacheKey(certificate);
		ctx.pathKeys.set(key, pathWorkingKey(path, index));
		const issuer = path.chain[index + 1];
		if (issuer !== undefined) {
			ctx.pathIssuers.set(key, issuerOf(issuer, ctx.trustAnchor));
		} else if (!path.anchorCertificateInChain) {
			ctx.pathIssuers.set(key, { kind: 'trust_anchor', trustAnchor: path.trustAnchor });
		}
	});
}

/**
 * {@linkcode crlSignerChainsToAnchor} below a bare trust anchor: every chain
 * certificate is a candidate intermediate, and the anchor ends the path.
 */
async function chainsToBareAnchor(
	signer: ParsedCertificate,
	chain: readonly ParsedCertificate[],
	extraCertificates: readonly RevocationCertificateSource[],
	at: Date,
	trustAnchor: TrustAnchor,
	ctx: SignerValidationContext,
): Promise<boolean> {
	const pool: ParsedCertificate[] = [];
	for (const parsed of [...chain, ...extraCertificates.flatMap(parsedOrEmpty)]) {
		if (!sameCertificate(parsed, signer) && !pool.some((known) => sameCertificate(known, parsed))) {
			pool.push(parsed);
		}
	}
	const result = await verifyPath({
		leaf: signer.der,
		intermediates: pool.map((certificate) => certificate.der),
		roots: [],
		trustAnchors: [trustAnchor],
		at,
		...signerPathOptions(ctx),
	});
	if (result.ok) recordPathKeys(result.value, ctx);
	return result.ok;
}

/** The caller's verifiers and distrust for a signer's certification path. */
function signerPathOptions(ctx: SignerValidationContext): {
	readonly signatureVerifiers?: SignatureVerifiers;
	readonly distrustedSpkiSha256?: readonly string[];
} {
	return {
		...(ctx.signatureVerifiers !== undefined && { signatureVerifiers: ctx.signatureVerifiers }),
		...(ctx.distrustedSpkiSha256 !== undefined && {
			distrustedSpkiSha256: ctx.distrustedSpkiSha256,
		}),
	};
}

function parsedOrEmpty(source: RevocationCertificateSource): readonly ParsedCertificate[] {
	const parsed = parseCertificateSafe(source);
	return parsed === undefined ? [] : [parsed];
}

/**
 * Validates that a CRL signer certificate is not revoked.
 * Uses memoization to avoid redundant checks and detect cycles.
 */
export async function validateCrlSigner(
	candidate: RevocationIssuer,
	ctx: SignerValidationContext,
): Promise<SignerValidationState> {
	if (candidate.kind === 'trust_anchor') {
		return 'resolved-valid';
	}
	const signer = candidate.certificate;
	const key = certCacheKey(signer);
	const cached = ctx.cache.get(key);

	// Cycle detection: if we're already visiting this signer, it's indeterminate
	if (cached === 'visiting') {
		return 'resolved-indeterminate';
	}

	// Return cached result if already resolved
	if (cached !== undefined) {
		return cached;
	}

	// Mark as visiting before recursive checks
	ctx.cache.set(key, 'visiting');

	// If signer is in the validated chain, it's trusted
	// (Chain was already validated before revocation checking)
	const isInChain = ctx.chain.some((c) => sameCertificate(c, signer));
	if (isInChain) {
		ctx.cache.set(key, 'resolved-valid');
		return 'resolved-valid';
	}

	const signerIssuer = ctx.pathIssuers.get(key);
	if (signerIssuer === undefined) {
		ctx.cache.set(key, 'resolved-indeterminate');
		return 'resolved-indeterminate';
	}

	const signerRevocation =
		revocationSkipReason(signer) === undefined
			? await checkSignerRevocation(signer, signerIssuer, ctx)
			: 'resolved-valid';
	const status =
		signerRevocation === 'resolved-valid'
			? statusBelow(await validateCrlSigner(signerIssuer, ctx))
			: signerRevocation;
	ctx.cache.set(key, status);
	return status;
}

/**
 * A good or exempt signer's status once its issuer's is known: RFC 5280
 * §6.3.3 (f) validates the whole path of a CRL issuer, so an issuer that is
 * not known good leaves the signer indeterminate. RFC 9608 §4 exempts only the
 * certificate carrying noRevAvail or id-pkix-ocsp-nocheck.
 */
function statusBelow(issuerStatus: SignerValidationState): SignerValidationState {
	return issuerStatus === 'resolved-valid' ? 'resolved-valid' : 'resolved-indeterminate';
}

/**
 * Checks if a CRL signer certificate is revoked by examining available CRLs.
 * Recursively validates the CRL signer of any CRL used to check revocation.
 */
async function checkSignerRevocation(
	signer: ParsedCertificate,
	issuer: RevocationIssuer,
	ctx: SignerValidationContext,
): Promise<SignerValidationState> {
	// A `good` from one CRL does not end the search: a later CRL may report the
	// signer revoked, and a revoked verdict from any CRL wins.
	const coveredReasons = new Set<string>();
	let sawUnsettledEvidence = false;
	const crls = distinctSignedCrls(
		ctx.crls.flatMap((source) => {
			try {
				return [normalizeCrl(source)];
			} catch {
				return [];
			}
		}),
	);
	const deltaCrls = crls.filter((crl) => crl.baseCrlNumber !== undefined);
	for (const crl of crls) {
		if (crl.baseCrlNumber !== undefined) continue;
		const outcome = await checkSignerAgainstCrlAuthorities(signer, issuer, crl, deltaCrls, ctx);
		if (outcome.kind === 'revoked') {
			return 'resolved-revoked';
		}
		if (outcome.kind === 'unrecognized_reason' || outcome.kind === 'unsettled_delta') {
			sawUnsettledEvidence = true;
			continue;
		}
		for (const reason of outcome.reasons) {
			coveredReasons.add(reason);
		}
	}
	if (sawUnsettledEvidence) {
		return 'resolved-indeterminate';
	}
	return coversAllDistributionPointReasons(coveredReasons)
		? 'resolved-valid'
		: 'resolved-indeterminate';
}

/**
 * What one CRL settles about a signer: a revoked verdict, an entry
 * `unrecognizedReasonCode: 'reject'` refuses, a delta CRL that cannot settle
 * the status, or the reasons it covers.
 */
type SignerCrlOutcome =
	| { readonly kind: 'revoked' }
	| { readonly kind: 'unrecognized_reason' }
	| { readonly kind: 'unsettled_delta' }
	| { readonly kind: 'reasons'; readonly reasons: readonly DistributionPointReason[] };

const SIGNER_CRL_NO_EVIDENCE = {
	kind: 'reasons',
	reasons: [],
} as const satisfies SignerCrlOutcome;

/**
 * Evaluates one CRL against a signer with each key that may have signed it:
 * the signer's issuer, then an indirect CRL issuer whose path validates, the
 * signer itself included. The first key whose check yields evidence settles
 * the CRL.
 */
async function checkSignerAgainstCrlAuthorities(
	signer: ParsedCertificate,
	issuer: RevocationIssuer,
	crl: ParsedCertificateRevocationList,
	deltaCrls: readonly ParsedCertificateRevocationList[],
	ctx: SignerValidationContext,
): Promise<SignerCrlOutcome> {
	for (const authority of collectCrlSignerCandidates(
		crl,
		issuer,
		ctx.extraCertificates,
		ctx.chain,
		ctx.trustAnchor,
	)) {
		if (
			!sameIssuer(authority, issuer) &&
			!(await crlSignerChainsToAnchor(authority, ctx.chain, ctx.extraCertificates, ctx.at, ctx))
		) {
			continue;
		}
		const outcome = await checkSignerAgainstCrl(signer, authority, crl, deltaCrls, ctx);
		if (outcome.kind !== 'reasons' || outcome.reasons.length > 0) return outcome;
	}
	return SIGNER_CRL_NO_EVIDENCE;
}

/**
 * Evaluates one CRL against a signer. A CRL that does not parse or does not
 * apply yields no evidence. Its `good` needs a CRL signer known good, and its
 * revocation one not known revoked. A CRL the signer itself signed vouches
 * for it as `crlSignerSelfEvidence` allows.
 */
async function checkSignerAgainstCrl(
	signer: ParsedCertificate,
	issuer: RevocationIssuer,
	crl: ParsedCertificateRevocationList,
	deltaCrls: readonly ParsedCertificateRevocationList[],
	ctx: SignerValidationContext,
): Promise<SignerCrlOutcome> {
	const outcome = await checkCertificateRevocationAgainstCrlsBy(
		signer,
		crl,
		deltaCrls,
		issuer,
		{
			at: ctx.at,
			...(ctx.crlMaxAgeMs === undefined ? {} : { maxAgeMs: ctx.crlMaxAgeMs }),
			...(ctx.clockSkewMs === undefined ? {} : { clockSkewMs: ctx.clockSkewMs }),
			unrecognizedReasonCode: ctx.unrecognizedReasonCode,
			unreadSupersededDeltaCrls: ctx.unreadSupersededDeltaCrls,
		},
		signerVerification(ctx, issuer),
		[ctx.deltaBudget],
	);
	if (outcome.kind === 'unsettled') {
		return { kind: 'unsettled_delta' };
	}
	const result = outcome.result;
	if (!result.ok) {
		return result.code === 'reason_code_unrecognized'
			? { kind: 'unrecognized_reason' }
			: SIGNER_CRL_NO_EVIDENCE;
	}
	const selfSigned = issuer.kind === 'certificate' && sameCertificate(issuer.certificate, signer);
	if (selfSigned && ctx.crlSignerSelfEvidence === 'delegated' && !delegatesOwnStatus(signer)) {
		return result.value.status === 'revoked' ? { kind: 'revoked' } : SIGNER_CRL_NO_EVIDENCE;
	}
	const issuerStatus = selfSigned ? 'resolved-valid' : await validateCrlSigner(issuer, ctx);
	if (result.value.status === 'revoked') {
		return issuerStatus === 'resolved-revoked' ? SIGNER_CRL_NO_EVIDENCE : { kind: 'revoked' };
	}
	return issuerStatus === 'resolved-valid'
		? { kind: 'reasons', reasons: result.value.coveredReasons }
		: SIGNER_CRL_NO_EVIDENCE;
}

/** Whether `signer`'s cRLDistributionPoints names `signer` itself as cRLIssuer. */
function delegatesOwnStatus(signer: ParsedCertificate): boolean {
	const subject = signer.subject.derHex.toLowerCase();
	return (signer.crlDistributionPoints ?? []).some(
		(point) =>
			point.crlIssuer?.some(
				(name) => name.type === 'directoryName' && name.derHex.toLowerCase() === subject,
			) === true,
	);
}

/** The direct issuer first, then deduplicated indirect CRL-issuer candidates. */
export function collectCrlSignerCandidates(
	baseCrl: ParsedCertificateRevocationList,
	issuer: RevocationIssuer,
	extraCertificates: readonly RevocationCertificateSource[],
	chain: readonly ParsedCertificate[],
	trustAnchor: TrustAnchor | undefined,
): readonly RevocationIssuer[] {
	const candidates: RevocationIssuer[] = [issuer];
	const push = (candidate: RevocationIssuer): void => {
		if (!candidates.some((existing) => sameIssuer(existing, candidate))) {
			candidates.push(candidate);
		}
	};
	for (const indirect of findIndirectCrlIssuers(baseCrl, extraCertificates, chain)) {
		push(issuerOf(indirect, trustAnchor));
	}
	if (trustAnchor !== undefined && compareDistinguishedNames(baseCrl.issuer, trustAnchor.subject)) {
		push({ kind: 'trust_anchor', trustAnchor });
	}
	return candidates;
}
