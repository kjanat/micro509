/**
 * Track issuer working keys, signer status and evidence limits for one validated chain.
 *
 * @module
 */

import { toHex } from '#micro509/internal/asn1/asn1';
import { DECODE_REFUSAL_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
import type {
	CallerVerification,
	SignatureVerifier,
	SignatureVerifiers,
} from '#micro509/internal/crypto/sig-verify';
import { DELTA_CRL_ATTEMPTS_PER_CALL } from '#micro509/revocation/crl/delta';
import type {
	CrlSource,
	DeltaCrlBudget,
	SupersededDeltaCrlPolicy,
	UnrecognizedReasonCodePolicy,
} from '#micro509/revocation/crl/model';
import type {
	CertificateRevocationStatus,
	CheckChainRevocationInput,
	RevocationCertificateSource,
	RevocationExecutionError,
	RevocationParseError,
	RevocationPolicy,
} from '#micro509/revocation/model';
import type { TrustAnchor } from '#micro509/verify/anchors';
import type { WorkingPublicKey } from '#micro509/verify/path/working-key';
import {
	anchorWorkingKey,
	certificateWorkingKey,
	workingParametersAt,
} from '#micro509/verify/path/working-key';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import { parseCertificateFromSource } from '#micro509/x509/source';

/**
 * The issuer of a certificate under check: the next certificate of the chain,
 * or the bare trust anchor above it.
 */
export type RevocationIssuer =
	| { readonly kind: 'certificate'; readonly certificate: ParsedCertificate }
	| { readonly kind: 'trust_anchor'; readonly trustAnchor: TrustAnchor };

/**
 * Parses a certificate from various source formats, returning undefined on failure.
 */
export function parseCertificateSafe(
	source: RevocationCertificateSource,
): ParsedCertificate | undefined {
	try {
		return parseCertificateFromSource(source);
	} catch {
		return undefined;
	}
}

/**
 * Compares two certificates by DER bytes for identity.
 * Reference equality fails when same cert is parsed from different sources.
 */
export function sameCertificate(a: ParsedCertificate, b: ParsedCertificate): boolean {
	if (a.der.length !== b.der.length) return false;
	for (let i = 0; i < a.der.length; i++) {
		if (a.der[i] !== b.der[i]) return false;
	}
	return true;
}

/**
 * State machine for CRL signer validation with memoization.
 * - `visiting`: Currently being checked (cycle detection)
 * - `resolved-valid`: Signer is not revoked
 * - `resolved-revoked`: Signer is revoked
 * - `resolved-indeterminate`: Can't determine signer status
 */
export type SignerValidationState =
	| 'visiting'
	| 'resolved-valid'
	| 'resolved-revoked'
	| 'resolved-indeterminate';

/** Context for CRL signer validation with memoization cache. */
export interface SignerValidationContext {
	readonly cache: Map<string, SignerValidationState>;
	readonly chain: readonly ParsedCertificate[];
	readonly crls: readonly CrlSource[];
	readonly extraCertificates: readonly RevocationCertificateSource[];
	readonly at: Date;
	readonly crlMaxAgeMs: number | undefined;
	readonly clockSkewMs: number | undefined;
	readonly unrecognizedReasonCode: UnrecognizedReasonCodePolicy;
	readonly crlSignerSelfEvidence: NonNullable<RevocationPolicy['crlSignerSelfEvidence']>;
	readonly unreadSupersededDeltaCrls: SupersededDeltaCrlPolicy;
	readonly signatureVerifiers: SignatureVerifiers | undefined;
	readonly distrustedSpkiSha256: readonly string[] | undefined;
	readonly verifiers: ReadonlyMap<string, SignatureVerifier>;
	/** Delta CRL checks left for the whole chain. */
	readonly deltaBudget: DeltaCrlBudget;
	/** The RFC 5280 §6.1 working key of a CRL or OCSP signer. */
	readonly workingKeyOf: (certificate: ParsedCertificate) => WorkingPublicKey;
	/** Working keys of signers outside the chain, from their validated paths. */
	readonly pathKeys: Map<string, WorkingPublicKey>;
	/** Issuers of signers outside the chain, from their validated paths. */
	readonly pathIssuers: Map<string, RevocationIssuer>;
	/** The bare trust anchor above the chain, when it ends below one. */
	readonly trustAnchor: TrustAnchor | undefined;
}

/** Caller verification for a signature by `signer`, with its working key parameters. */
export function signerVerification(
	ctx: SignerValidationContext,
	signer: RevocationIssuer,
): CallerVerification {
	return {
		verifiers: ctx.verifiers,
		workingParameters: {
			parametersDer:
				signer.kind === 'trust_anchor'
					? anchorWorkingKey(signer.trustAnchor).parametersDer
					: ctx.workingKeyOf(signer.certificate).parametersDer,
		},
	};
}

/**
 * Working keys along `chain`: a member inherits key parameters from the members
 * above it (RFC 5280 §6.1.4 (e)); any other certificate keeps its own.
 */
function chainWorkingKeys(
	chain: readonly ParsedCertificate[],
	anchorKey: WorkingPublicKey | undefined,
): (certificate: ParsedCertificate) => WorkingPublicKey {
	const top = chain[chain.length - 1];
	return (certificate) => {
		const index = chain.findIndex((member) => sameCertificate(member, certificate));
		if (top === undefined || index < 0) return certificateWorkingKey(certificate);
		return {
			algorithmOid: certificate.publicKeyAlgorithmOid,
			parametersDer:
				anchorKey === undefined
					? workingParametersAt(chain, index, chain.length - 2, certificateWorkingKey(top))
					: workingParametersAt(chain, index, chain.length - 1, anchorKey),
		};
	};
}

/** A cache key for a certificate: its DER, so two certificates never share one. */
export function certCacheKey(cert: ParsedCertificate): string {
	return toHex(cert.der);
}

/** Per-certificate evidence evaluation outcome shared by the CRL and OCSP evaluators. */
export interface EvidenceEvaluation {
	readonly status: CertificateRevocationStatus;
	readonly executionErrors: readonly RevocationExecutionError[];
}

export function evidenceParseError(error: unknown, fallbackMessage: string): RevocationParseError {
	return {
		kind: 'parse_error',
		code: decodeRefusalOf(error, DECODE_REFUSAL_CODES)?.code ?? 'malformed',
		message: error instanceof Error ? error.message : fallbackMessage,
	};
}

/** Returns the later of two evidence timestamps, tolerating an empty accumulator. */
export function laterEvidenceDate(current: Date | undefined, candidate: Date): Date {
	return current === undefined || candidate.getTime() > current.getTime() ? candidate : current;
}

/**
 * The signer validation state shared by every certificate check of one
 * {@linkcode checkChainRevocation} call, with its delta CRL budget and the
 * caller's distrust list as it stood when the call began.
 */
export function signerValidationContext(
	input: CheckChainRevocationInput & { readonly at: Date },
	verifiers: ReadonlyMap<string, SignatureVerifier>,
): SignerValidationContext {
	const { chain, policy } = input;
	const pathKeys = new Map<string, WorkingPublicKey>();
	const chainKeys = chainWorkingKeys(
		chain,
		input.trustAnchor === undefined ? undefined : anchorWorkingKey(input.trustAnchor),
	);
	return {
		cache: new Map(),
		chain,
		crls: input.crls ?? [],
		extraCertificates: input.extraCertificates ?? [],
		at: input.at,
		crlMaxAgeMs: policy?.crlMaxAgeMs,
		clockSkewMs: policy?.clockSkewMs,
		unrecognizedReasonCode: policy?.unrecognizedReasonCode ?? 'revoked',
		crlSignerSelfEvidence: policy?.crlSignerSelfEvidence ?? 'delegated',
		unreadSupersededDeltaCrls: policy?.unreadSupersededDeltaCrls ?? 'indeterminate',
		signatureVerifiers: input.signatureVerifiers,
		distrustedSpkiSha256:
			input.distrustedSpkiSha256 === undefined ? undefined : [...input.distrustedSpkiSha256],
		verifiers,
		deltaBudget: { remaining: DELTA_CRL_ATTEMPTS_PER_CALL },
		workingKeyOf: (certificate) =>
			pathKeys.get(certCacheKey(certificate)) ?? chainKeys(certificate),
		pathKeys,
		pathIssuers: new Map(),
		trustAnchor: input.trustAnchor,
	};
}
