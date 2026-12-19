/**
 * Depth-first path search with ranked issuers, bounded retries and diagnostic rebasing.
 *
 * @module
 */

import { toHex } from '#micro509/internal/asn1/asn1';
import type { TrustAnchor } from '#micro509/verify/anchors';
import type { detail, failure } from '#micro509/verify/errors';
import type { CandidatePathPolicy, VerifyChainFailure } from '#micro509/verify/model';
import { checkCandidatePolicy } from '#micro509/verify/path/candidate-policy';
import type {
	VerifyCertificateSignatureResult,
	VerifyPathSignatureChecks,
	verifyCertificateSignature,
	verifyTrustAnchorSignature,
} from '#micro509/verify/path/issuer';
import {
	authorityKeyIdentifierMismatch,
	describeDateTime,
	isWithinValidity,
	signatureChecksWith,
} from '#micro509/verify/path/issuer';
import {
	DEFAULT_MAX_PATH_BUILDING_CHECKS,
	isNonNegativeInteger,
} from '#micro509/verify/path/limits';
import type { WorkingPublicKey } from '#micro509/verify/path/working-key';
import {
	anchorWorkingKey,
	certificateWorkingKey,
	workingParametersAt,
} from '#micro509/verify/path/working-key';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import {
	canonicalDnKey,
	compareDistinguishedNames,
	isSelfIssued,
} from '#micro509/x509/names/compare';

/** Result of the internal chain-building search. */
export interface InternalBuildResult {
	/** Deepest chain found (leaf-to-root order), may be partial if no root was reached. */
	readonly chain: readonly ParsedCertificate[];
	/** `true` when the chain terminates at a trusted root or anchor. */
	readonly foundTrustedRoot: boolean;
	/**
	 * `true` when the terminal certificate in `chain` is a trusted root cert (and
	 * so is excluded from policy/name processing); `false` when a bare trust
	 * anchor verified the terminal certificate, which then stays a path cert.
	 */
	readonly anchorCertificateInChain?: boolean;
	/** Bare trust anchor that completed the path. */
	readonly trustAnchor?: TrustAnchor;
	/** Chain index where no issuer candidate existed, when the search dead-ended. */
	readonly missingIssuerAt?: number;
	/** Best failure encountered during the search, for diagnostic reporting. */
	readonly failure?: VerifyChainFailure;
}

/**
 * Result of attempting to match a certificate against bare trust anchors: the
 * anchor that verified its signature, or the failure to report when matching
 * was attempted and no anchor verified it.
 */
type TrustAnchorMatchResult =
	| { readonly matched: true; readonly anchor: TrustAnchor }
	| { readonly matched: false; readonly failure?: VerifyChainFailure };

type IssuerCandidateEvaluation =
	| { readonly ok: true; readonly nextCaBelowCount: number }
	| { readonly ok: false; readonly failure: VerifyChainFailure };

/** The diagnostic constructors for one search. */
export interface VerifyPathCallbacks {
	readonly failure: typeof failure;
	readonly detail: typeof detail;
}

/** The real signature checks, used unless a caller injects its own. */
const DEFAULT_SIGNATURE_CHECKS: VerifyPathSignatureChecks = signatureChecksWith(new Map());

export type PathDiagnostic =
	| { readonly kind: 'none'; readonly path: readonly ParsedCertificate[] }
	| { readonly kind: 'untrusted-anchor'; readonly path: readonly ParsedCertificate[] }
	| {
			readonly kind: 'missing-issuer';
			readonly path: readonly ParsedCertificate[];
			readonly missingIssuerAt: number;
	  }
	| {
			readonly kind: 'specific-failure';
			readonly path: readonly ParsedCertificate[];
			readonly failure: VerifyChainFailure;
	  };

const DIAGNOSTIC_TIER = {
	'specific-failure': 3,
	'untrusted-anchor': 2,
	'missing-issuer': 1,
	none: 0,
} as const satisfies Record<PathDiagnostic['kind'], number>;

function isMoreSignificant(candidate: PathDiagnostic, incumbent: PathDiagnostic): boolean {
	const candidateTier = DIAGNOSTIC_TIER[candidate.kind];
	const incumbentTier = DIAGNOSTIC_TIER[incumbent.kind];
	return candidateTier === incumbentTier
		? candidate.path.length > incumbent.path.length
		: candidateTier > incumbentTier;
}

interface DeadEnd {
	readonly diagnostic: PathDiagnostic;
	readonly nodeIndex: number;
}

/**
 * Moves a diagnostic recorded below the certificate at `nodeIndex` onto a new
 * prefix ending at that same certificate. A suffix that repeats a certificate
 * of the new prefix cannot form a path, so only the prefix is reported.
 */
export function rebaseDiagnostic(
	diagnostic: PathDiagnostic,
	nodeIndex: number,
	prefix: readonly ParsedCertificate[],
): PathDiagnostic {
	const suffix = diagnostic.path.slice(nodeIndex + 1);
	const spent = new Set(prefix.map((certificate) => fingerprint(certificate)));
	if (suffix.some((certificate) => spent.has(fingerprint(certificate)))) {
		return { kind: 'none', path: prefix };
	}
	const path = [...prefix, ...suffix];
	const shift = prefix.length - 1 - nodeIndex;
	switch (diagnostic.kind) {
		case 'none':
		case 'untrusted-anchor':
			return { kind: diagnostic.kind, path };
		case 'missing-issuer':
			return { kind: 'missing-issuer', path, missingIssuerAt: diagnostic.missingIssuerAt + shift };
		case 'specific-failure':
			return {
				kind: 'specific-failure',
				path,
				failure:
					diagnostic.failure.index === undefined
						? diagnostic.failure
						: { ...diagnostic.failure, index: diagnostic.failure.index + shift },
			};
		default: {
			const _exhaustive: never = diagnostic;
			throw new Error(`unreachable diagnostic ${String(_exhaustive)}`);
		}
	}
}

/**
 * Depth-first chain search from leaf to root. Tries all issuer candidates,
 * checking validity, CA constraints, AKI, pathLength, and signatures at each
 * step. Returns the first fully anchored path or the deepest partial path
 * with the best failure encountered.
 */
export async function buildChainInternal(
	leaf: ParsedCertificate,
	intermediates: readonly ParsedCertificate[],
	roots: readonly ParsedCertificate[],
	trustAnchors: readonly TrustAnchor[],
	at: Date,
	callbacks: VerifyPathCallbacks,
	signatureChecks: VerifyPathSignatureChecks = DEFAULT_SIGNATURE_CHECKS,
	maxIssuerChecks: number = DEFAULT_MAX_PATH_BUILDING_CHECKS,
	distrust: (spki: Uint8Array) => Promise<string | undefined> = () => Promise.resolve(undefined),
	pathPolicy?: CandidatePathPolicy,
): Promise<InternalBuildResult> {
	let rejected: InternalBuildResult | undefined;
	let selectedAnchor: TrustAnchor | undefined;
	const candidates = [...intermediates, ...roots];
	const subjectIndex = new Map<string, ParsedCertificate[]>();
	const order = new Map<string, number>();
	const rootFingerprints = new Set(roots.map((candidate) => fingerprint(candidate)));
	const anchorIndex = new Map<string, TrustAnchor[]>();
	for (const anchor of trustAnchors) {
		const key = canonicalDnKey(anchor.subject);
		const existing = anchorIndex.get(key);
		if (existing === undefined) {
			anchorIndex.set(key, [anchor]);
		} else {
			existing.push(anchor);
		}
	}
	const best: { current: PathDiagnostic } = { current: { kind: 'none', path: [leaf] } };
	const deadEnds = new Map<string, DeadEnd>();
	const subtrees: { best: PathDiagnostic }[] = [];
	const signatureResults = new Map<string, Promise<VerifyCertificateSignatureResult>>();
	const budget = { remaining: maxIssuerChecks, exhausted: false };
	const rankedBuckets = new Map<string, RankedBucket>();

	candidates.forEach((candidate, index) => {
		const key = canonicalDnKey(candidate.subject);
		const existing = subjectIndex.get(key);
		if (existing === undefined) {
			subjectIndex.set(key, [candidate]);
		} else {
			existing.push(candidate);
		}
		order.set(fingerprint(candidate), index);
	});

	const startFingerprint = fingerprint(leaf);
	const success = await search(leaf, [leaf], new Set([startFingerprint]), 0, []);
	if (success !== undefined) {
		return {
			chain: success,
			foundTrustedRoot: true,
			...(selectedAnchor === undefined
				? { anchorCertificateInChain: true }
				: { anchorCertificateInChain: false, trustAnchor: selectedAnchor }),
		};
	}
	const owner = best.current;
	if (budget.exhausted) {
		return {
			chain: owner.path,
			foundTrustedRoot: false,
			failure: callbacks.failure(
				'path_building_limit_exceeded',
				'path building stopped at its work limit',
				undefined,
				callbacks.detail({
					expected: `at most ${maxIssuerChecks} issuer and trust-anchor checks`,
					actual: 'limit reached before a trusted path was found',
				}),
			),
		};
	}
	// A rejected anchored route is more useful than diagnostics from unrelated dead ends.
	if (rejected !== undefined) return rejected;
	switch (owner.kind) {
		case 'specific-failure':
			return { chain: owner.path, foundTrustedRoot: false, failure: owner.failure };
		case 'missing-issuer':
			return {
				chain: owner.path,
				foundTrustedRoot: false,
				missingIssuerAt: owner.missingIssuerAt,
			};
		case 'untrusted-anchor':
		case 'none':
			return { chain: owner.path, foundTrustedRoot: false };
		default: {
			const _exhaustive: never = owner;
			throw new Error(`unreachable diagnostic ${String(_exhaustive)}`);
		}
	}

	async function search(
		current: ParsedCertificate,
		path: readonly ParsedCertificate[],
		visited: ReadonlySet<string>,
		caBelowCount: number,
		pending: readonly number[],
	): Promise<readonly ParsedCertificate[] | undefined> {
		if (budget.exhausted) return undefined;
		const blockedHash = await distrust(current.subjectPublicKeyInfoDer);
		if (blockedHash !== undefined) {
			recordFailure(
				callbacks.failure(
					'public_key_distrusted',
					'certificate public key is explicitly distrusted',
					path.length - 1,
					callbacks.detail({
						subjectCommonName: current.subject.values.commonName,
						actual: blockedHash,
					}),
				),
				path,
			);
			return undefined;
		}
		const terminal = await terminateAtAnchor(current, path, pending);
		if (terminal !== 'open') return terminal;
		return await searchIssuers(current, path, visited, caBelowCount, pending);
	}

	async function acceptsPath(
		path: readonly ParsedCertificate[],
		anchor?: TrustAnchor,
	): Promise<boolean> {
		if (pathPolicy === undefined) return true;
		const failure = await checkCandidatePolicy(pathPolicy, path, at, anchor);
		if (failure === undefined) return true;
		rejected ??= { chain: path, foundTrustedRoot: false, failure };
		return false;
	}

	/** Ends the path at a root or a bare trust anchor, or reports `'open'` to keep searching. */
	async function terminateAtAnchor(
		current: ParsedCertificate,
		path: readonly ParsedCertificate[],
		pending: readonly number[],
	): Promise<readonly ParsedCertificate[] | undefined | 'open'> {
		if (
			rootFingerprints.has(fingerprint(current)) &&
			(await verifyInheritedLinks(
				path,
				pending,
				certificateWorkingKey(current),
				path.length - 2,
			)) &&
			(await acceptsPath(path))
		) {
			return path;
		}
		const matchedAnchor = await matchTrustAnchor(current, anchorIndex, callbacks, path.length - 1, {
			verifyAnchor: verifyAnchorOnce,
			charge: chargeBudget,
			distrust,
			completesPath: async (anchor) =>
				(await verifyInheritedLinks(path, pending, anchorWorkingKey(anchor), path.length - 1)) &&
				(await acceptsPath(path, anchor)),
		});
		if (budget.exhausted) return undefined;
		if (!matchedAnchor.matched) {
			if (matchedAnchor.failure !== undefined) recordFailure(matchedAnchor.failure, path);
			return 'open';
		}
		selectedAnchor = matchedAnchor.anchor;
		return path;
	}

	/**
	 * Searches the issuers of `current`. A subtree with deferred links or a caller policy
	 * depends on the path below it, so it skips the dead-end memo.
	 */
	async function searchIssuers(
		current: ParsedCertificate,
		path: readonly ParsedCertificate[],
		visited: ReadonlySet<string>,
		caBelowCount: number,
		pending: readonly number[],
	): Promise<readonly ParsedCertificate[] | undefined> {
		const memoKey =
			pathPolicy === undefined && pending.length === 0
				? `${fingerprint(current)}:${caBelowCount}`
				: undefined;
		const memoized = memoKey === undefined ? undefined : deadEnds.get(memoKey);
		if (memoized !== undefined) {
			consider(rebaseDiagnostic(memoized.diagnostic, memoized.nodeIndex, path));
			return undefined;
		}
		const subtree: { best: PathDiagnostic } = { best: { kind: 'none', path } };
		subtrees.push(subtree);
		try {
			const issuerPath = await searchBelow(current, path, visited, caBelowCount, pending);
			if (issuerPath !== undefined) return issuerPath;
		} finally {
			subtrees.pop();
		}
		if (memoKey !== undefined) {
			deadEnds.set(memoKey, { diagnostic: subtree.best, nodeIndex: path.length - 1 });
		}
		return undefined;
	}

	/**
	 * Verifies the deferred links of a completed path once its trust anchor fixes
	 * the working key. `pending` holds the index of each certificate whose issuer
	 * key inherits its parameters.
	 */
	async function verifyInheritedLinks(
		path: readonly ParsedCertificate[],
		pending: readonly number[],
		start: WorkingPublicKey,
		firstProcessed: number,
	): Promise<boolean> {
		for (const index of pending) {
			const certificate = path[index];
			const issuer = path[index + 1];
			if (certificate === undefined || issuer === undefined) return false;
			const parametersDer = workingParametersAt(path, index + 1, firstProcessed, start);
			const result = await verifyOnce(
				`c:${fingerprint(certificate)}:${toHex(issuer.subjectPublicKeyInfoDer)}:${
					parametersDer === undefined ? '-' : toHex(parametersDer)
				}`,
				() => signatureChecks.certificate(certificate, issuer, { parametersDer }),
			);
			const signatureFailure = signatureResultFailure(
				result,
				certificate,
				issuer,
				index,
				callbacks,
			);
			if (signatureFailure !== undefined) {
				recordFailure(signatureFailure, path);
				return false;
			}
		}
		return true;
	}

	async function searchBelow(
		current: ParsedCertificate,
		path: readonly ParsedCertificate[],
		visited: ReadonlySet<string>,
		caBelowCount: number,
		pending: readonly number[],
	): Promise<readonly ParsedCertificate[] | undefined> {
		let sawIssuer = false;
		for (const issuer of issuerCandidates(current)) {
			if (!chargeBudget()) return undefined;
			if (!isIssuerOf(issuer, current)) continue;
			sawIssuer = true;
			const issuerFingerprint = fingerprint(issuer);
			if (visited.has(issuerFingerprint)) continue;
			const result = await searchIssuerCandidate(
				current,
				issuer,
				issuerFingerprint,
				path,
				visited,
				caBelowCount,
				pending,
			);
			if (result !== undefined) return result;
			if (budget.exhausted) return undefined;
		}
		if (!sawIssuer) {
			recordMissingIssuers(current, path);
			return undefined;
		}
		consider({ kind: 'none', path });
		return undefined;
	}

	/** Yields the issuer bucket for `current`: AKI matches first, then roots, then input order. */
	function* issuerCandidates(current: ParsedCertificate): Generator<ParsedCertificate> {
		const key = canonicalDnKey(current.issuer);
		let bucket = rankedBuckets.get(key);
		if (bucket === undefined) {
			bucket = rankBucket(subjectIndex.get(key) ?? [], order, rootFingerprints);
			rankedBuckets.set(key, bucket);
		}
		const aki = current.authorityKeyIdentifier;
		if (aki === undefined) {
			yield* bucket.ordered;
			return;
		}
		yield* bucket.bySubjectKeyIdentifier.get(aki) ?? [];
		for (const candidate of bucket.ordered) {
			if (candidate.subjectKeyIdentifier !== aki) yield candidate;
		}
	}

	function recordMissingIssuers(
		current: ParsedCertificate,
		path: readonly ParsedCertificate[],
	): void {
		if (isSelfIssued(current)) {
			consider({ kind: 'untrusted-anchor', path });
			return;
		}
		if (path.length > 1) {
			consider({ kind: 'missing-issuer', path, missingIssuerAt: path.length - 1 });
		}
	}

	async function searchIssuerCandidate(
		current: ParsedCertificate,
		issuer: ParsedCertificate,
		issuerFingerprint: string,
		path: readonly ParsedCertificate[],
		visited: ReadonlySet<string>,
		caBelowCount: number,
		pending: readonly number[],
	): Promise<readonly ParsedCertificate[] | undefined> {
		const inherits = signatureChecks.inheritsParameters(current, issuer);
		const candidate = await evaluateIssuerCandidate(
			current,
			issuer,
			path,
			caBelowCount,
			at,
			callbacks,
			inherits ? deferSignature : verifySignatureOnce,
		);
		if (!candidate.ok) {
			recordFailure(candidate.failure, path);
			return undefined;
		}
		const nextVisited = new Set(visited);
		nextVisited.add(issuerFingerprint);
		return await search(
			issuer,
			[...path, issuer],
			nextVisited,
			candidate.nextCaBelowCount,
			inherits ? [...pending, path.length - 1] : pending,
		);
	}

	function deferSignature(): Promise<VerifyCertificateSignatureResult> {
		return Promise.resolve({ ok: true, valid: true });
	}

	function chargeBudget(): boolean {
		if (budget.remaining === 0) {
			budget.exhausted = true;
			return false;
		}
		budget.remaining -= 1;
		return true;
	}

	function verifySignatureOnce(
		certificate: ParsedCertificate,
		issuer: ParsedCertificate,
	): Promise<VerifyCertificateSignatureResult> {
		return verifyOnce(
			`c:${fingerprint(certificate)}:${toHex(issuer.subjectPublicKeyInfoDer)}`,
			() => signatureChecks.certificate(certificate, issuer),
		);
	}

	function verifyAnchorOnce(
		certificate: ParsedCertificate,
		anchor: TrustAnchor,
	): Promise<VerifyCertificateSignatureResult> {
		const anchorKey = `${anchor.publicKeyAlgorithmOid}:${anchor.publicKeyParametersOid ?? ''}:${toHex(
			anchor.subjectPublicKeyInfoDer,
		)}`;
		return verifyOnce(`a:${fingerprint(certificate)}:${anchorKey}`, () =>
			signatureChecks.trustAnchor(certificate, anchor),
		);
	}

	/** One signature check per distinct certificate-and-key pair for the whole search. */
	function verifyOnce(
		key: string,
		run: () => Promise<VerifyCertificateSignatureResult>,
	): Promise<VerifyCertificateSignatureResult> {
		let pending = signatureResults.get(key);
		if (pending === undefined) {
			pending = run();
			signatureResults.set(key, pending);
		}
		return pending;
	}

	function consider(candidate: PathDiagnostic): void {
		if (isMoreSignificant(candidate, best.current)) {
			best.current = candidate;
		}
		for (const subtree of subtrees) {
			if (isMoreSignificant(candidate, subtree.best)) {
				subtree.best = candidate;
			}
		}
	}

	function recordFailure(
		candidateFailure: VerifyChainFailure,
		path: readonly ParsedCertificate[],
	): void {
		consider({ kind: 'specific-failure', path, failure: candidateFailure });
	}
}

/** Applies issuer constraints and signature verification to one path candidate. */
async function evaluateIssuerCandidate(
	current: ParsedCertificate,
	issuer: ParsedCertificate,
	path: readonly ParsedCertificate[],
	caBelowCount: number,
	at: Date,
	callbacks: VerifyPathCallbacks,
	verifySignature: typeof verifyCertificateSignature,
): Promise<IssuerCandidateEvaluation> {
	const issuerConstraints = evaluateIssuerConstraints(
		current,
		issuer,
		path,
		caBelowCount,
		at,
		callbacks,
	);
	if (!issuerConstraints.ok) {
		return issuerConstraints;
	}
	const signatureResult = await verifySignature(current, issuer);
	const signatureFailure = signatureResultFailure(
		signatureResult,
		current,
		issuer,
		path.length - 1,
		callbacks,
	);
	return signatureFailure === undefined
		? issuerConstraints
		: { ok: false, failure: signatureFailure };
}

/** The path failure for a signature check of `current` under `issuer`, if it did not pass. */
function signatureResultFailure(
	signatureResult: VerifyCertificateSignatureResult,
	current: ParsedCertificate,
	issuer: ParsedCertificate,
	index: number,
	callbacks: VerifyPathCallbacks,
): VerifyChainFailure | undefined {
	if (!signatureResult.ok) {
		return callbacks.failure(
			signatureResult.code,
			signatureResult.reason,
			index,
			callbacks.detail({
				subjectCommonName: current.subject.values.commonName,
				issuerCommonName: issuer.subject.values.commonName,
				actual: signatureResult.reason,
			}),
		);
	}
	if (!signatureResult.valid) {
		return callbacks.failure(
			'signature_invalid',
			'certificate signature does not verify',
			index,
			callbacks.detail({
				subjectCommonName: current.subject.values.commonName,
				issuerCommonName: issuer.subject.values.commonName,
			}),
		);
	}
	return undefined;
}

function evaluateIssuerConstraints(
	current: ParsedCertificate,
	issuer: ParsedCertificate,
	path: readonly ParsedCertificate[],
	caBelowCount: number,
	at: Date,
	callbacks: VerifyPathCallbacks,
): IssuerCandidateEvaluation {
	if (!isWithinValidity(issuer, at)) {
		return {
			ok: false,
			failure: callbacks.failure(
				'certificate_expired',
				'certificate not valid at requested time',
				path.length,
				callbacks.detail({
					subjectCommonName: issuer.subject.values.commonName,
					expected: describeDateTime(at),
					actual: `${describeDateTime(issuer.notBefore)}..${describeDateTime(issuer.notAfter)}`,
				}),
			),
		};
	}
	if (issuer.basicConstraints?.ca !== true) {
		return {
			ok: false,
			failure: callbacks.failure(
				'ca_required',
				'issuer must be a CA certificate',
				path.length,
				callbacks.detail({ subjectCommonName: issuer.subject.values.commonName }),
			),
		};
	}
	return evaluateIssuerKeyConstraints(current, issuer, path, caBelowCount, callbacks);
}

function evaluateIssuerKeyConstraints(
	current: ParsedCertificate,
	issuer: ParsedCertificate,
	path: readonly ParsedCertificate[],
	caBelowCount: number,
	callbacks: VerifyPathCallbacks,
): IssuerCandidateEvaluation {
	if (issuer.keyUsage !== undefined && !issuer.keyUsage.flags.includes('keyCertSign')) {
		return {
			ok: false,
			failure: callbacks.failure(
				'key_cert_sign_required',
				'issuer missing keyCertSign',
				path.length,
				callbacks.detail({ subjectCommonName: issuer.subject.values.commonName }),
			),
		};
	}
	if (authorityKeyIdentifierMismatch(current, issuer)) {
		return {
			ok: false,
			failure: callbacks.failure(
				'authority_key_identifier_mismatch',
				'authorityKeyIdentifier does not match issuer subjectKeyIdentifier',
				path.length - 1,
				callbacks.detail({
					subjectCommonName: current.subject.values.commonName,
					issuerCommonName: issuer.subject.values.commonName,
					expected: issuer.subjectKeyIdentifier,
					actual: current.authorityKeyIdentifier,
				}),
			),
		};
	}
	const nextCaBelowCount =
		caBelowCount +
		(current.basicConstraints?.ca === true && !isSelfIssued(current) && path.length > 1 ? 1 : 0);
	const pathLength = issuer.basicConstraints?.pathLength;
	if (isNonNegativeInteger(pathLength) && nextCaBelowCount > pathLength) {
		return {
			ok: false,
			failure: callbacks.failure(
				'path_length_exceeded',
				'path length constraint exceeded',
				path.length,
				callbacks.detail({
					subjectCommonName: issuer.subject.values.commonName,
					expected: String(pathLength),
					actual: String(nextCaBelowCount),
				}),
			),
		};
	}
	return { ok: true, nextCaBelowCount };
}

interface RankedBucket {
	readonly ordered: readonly ParsedCertificate[];
	readonly bySubjectKeyIdentifier: ReadonlyMap<string, readonly ParsedCertificate[]>;
}

/** Orders one subject bucket once, roots first and then input order, and indexes it by SKI. */
function rankBucket(
	members: readonly ParsedCertificate[],
	order: ReadonlyMap<string, number>,
	rootFingerprints: ReadonlySet<string>,
): RankedBucket {
	const ordered = [...members].sort((left, right) => {
		const leftFp = fingerprint(left);
		const rightFp = fingerprint(right);
		const rootScore = compareBooleans(rootFingerprints.has(leftFp), rootFingerprints.has(rightFp));
		if (rootScore !== 0) {
			return rootScore;
		}
		return (
			(order.get(leftFp) ?? Number.MAX_SAFE_INTEGER) -
			(order.get(rightFp) ?? Number.MAX_SAFE_INTEGER)
		);
	});
	const bySubjectKeyIdentifier = new Map<string, ParsedCertificate[]>();
	for (const candidate of ordered) {
		const ski = candidate.subjectKeyIdentifier;
		if (ski === undefined) continue;
		const existing = bySubjectKeyIdentifier.get(ski);
		if (existing === undefined) {
			bySubjectKeyIdentifier.set(ski, [candidate]);
		} else {
			existing.push(candidate);
		}
	}
	return { ordered, bySubjectKeyIdentifier };
}

/** Sort comparator: `true` sorts before `false`. Returns -1, 0, or 1. */
function compareBooleans(left: boolean, right: boolean): number {
	if (left === right) {
		return 0;
	}
	return left ? -1 : 1;
}

/** Returns `true` if `issuer`'s subject DN semantically matches `child`'s issuer DN (RFC 5280 §7.1). */
function isIssuerOf(issuer: ParsedCertificate, child: ParsedCertificate): boolean {
	return compareDistinguishedNames(child.issuer, issuer.subject);
}

/**
 * What {@linkcode matchTrustAnchor} runs for each candidate anchor:
 * `completesPath` verifies the links below that wait on the parameters the
 * anchor passes down (RFC 5280 §6.1.4 (e)).
 */
interface TrustAnchorChecks {
	readonly verifyAnchor: typeof verifyTrustAnchorSignature;
	readonly charge: () => boolean;
	readonly distrust: (spki: Uint8Array) => Promise<string | undefined>;
	readonly completesPath: (anchor: TrustAnchor) => Promise<boolean>;
}

async function matchTrustAnchor(
	certificate: ParsedCertificate,
	anchorIndex: ReadonlyMap<string, readonly TrustAnchor[]>,
	callbacks: VerifyPathCallbacks,
	index: number,
	{ verifyAnchor, charge, distrust, completesPath }: TrustAnchorChecks,
): Promise<TrustAnchorMatchResult> {
	const anchors = anchorIndex.get(canonicalDnKey(certificate.issuer));
	if (anchors === undefined) {
		return { matched: false };
	}
	let firstFailure: VerifyChainFailure | undefined;
	for (const anchor of anchors) {
		if (!charge()) return { matched: false };
		if (authorityKeyIdentifierMismatch(certificate, anchor)) continue;
		// The canonicalDnKey bucket is not proof of DN equality (prohibited values
		// are non-reflexive and prepared/tagged namespaces can collide), so confirm
		// the anchor's subject actually equals the certificate's issuer.
		if (!compareDistinguishedNames(certificate.issuer, anchor.subject)) continue;
		const blockedHash = await distrust(anchor.subjectPublicKeyInfoDer);
		if (blockedHash !== undefined) {
			firstFailure = callbacks.failure(
				'public_key_distrusted',
				'bare trust anchor public key is explicitly distrusted',
				undefined,
				callbacks.detail({ actual: blockedHash }),
			);
			continue;
		}
		const verified = await verifyAnchor(certificate, anchor);
		if (!verified.ok) {
			// Capture the first failure but continue trying other anchors
			firstFailure ??= callbacks.failure(
				verified.code,
				verified.reason,
				index,
				callbacks.detail({
					subjectCommonName: certificate.subject.values.commonName,
					actual: verified.reason,
				}),
			);
			continue;
		}
		if (!verified.valid) {
			if (firstFailure === undefined) {
				firstFailure = callbacks.failure(
					'signature_invalid',
					'certificate signature does not verify',
					index,
					callbacks.detail({
						subjectCommonName: certificate.subject.values.commonName,
						actual: 'certificate signature does not verify',
					}),
				);
			}
			continue;
		}
		if (!(await completesPath(anchor))) continue;
		return { matched: true, anchor };
	}
	return firstFailure !== undefined
		? { matched: false, failure: firstFailure }
		: { matched: false };
}

/** Cache for computed fingerprints to avoid repeated toHex() calls. */
const fingerprintCache = new WeakMap<ParsedCertificate, string>();

/** Returns a hex fingerprint of the certificate's raw DER, used for cycle detection and dedup. */
function fingerprint(certificate: ParsedCertificate): string {
	let cached = fingerprintCache.get(certificate);
	if (cached === undefined) {
		cached = toHex(certificate.der);
		fingerprintCache.set(certificate, cached);
	}
	return cached;
}
