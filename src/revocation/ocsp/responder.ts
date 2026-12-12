/**
 * Resolve an OCSP signer, validate any delegated path and enforce responder authorization.
 *
 * @module
 */

import { toHex } from '#micro509/internal/asn1/asn1';
import { DECODE_REFUSAL_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
import { bytesEqual } from '#micro509/internal/shared/bytes';
import { hashOcspPublicKey } from '#micro509/revocation/ocsp/cert-id';
import { validateOcspResponseFailureResult } from '#micro509/revocation/ocsp/errors';
import type {
	OcspCertificateSource,
	OcspIssuer,
	OcspIssuerKey,
	OcspValidationOptions,
	ParsedOcspResponderId,
	ParsedOcspResponse,
	ResolvedOcspCallerVerification,
	ResolvedOcspKey,
	ValidateOcspResponseFailureBranch,
	ValidateOcspResponseResult,
} from '#micro509/revocation/ocsp/model';
import { checkDelegatedResponderRevocation } from '#micro509/revocation/ocsp/responder-revocation';
import { normalizeCertificate } from '#micro509/revocation/source';
import type { TrustAnchor } from '#micro509/verify/anchors';
import {
	carriesTrustAnchorKey,
	trustAnchorFromCertificate,
	withWorkingParameters,
} from '#micro509/verify/anchors';
import type { CandidatePath } from '#micro509/verify/model';
import { verifyPath } from '#micro509/verify/path';
import type { WorkingPublicKey } from '#micro509/verify/path/working-key';
import {
	certificateWorkingKey,
	pathWorkingKey,
	workingParametersAt,
} from '#micro509/verify/path/working-key';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import { compareDistinguishedNames } from '#micro509/x509/names/compare';
import type {
	ParsedName,
	ParsedNameAttribute,
	ParsedRelativeDistinguishedName,
} from '#micro509/x509/names/model';

export function ocspKeyOf(resolved: ResolvedOcspKey): OcspIssuerKey {
	return resolved.kind === 'certificate' ? resolved.certificate : resolved.trustAnchor;
}

function ocspCertificateOf(resolved: ResolvedOcspKey): ParsedCertificate | undefined {
	return resolved.kind === 'certificate' ? resolved.certificate : undefined;
}

interface NormalizedOcspValidationInput {
	readonly ok: true;
	readonly parsedResponse: ParsedOcspResponse;
	readonly issuer: ResolvedOcspKey;
	readonly trustedResponders: readonly ParsedCertificate[];
	readonly signer: ResolvedOcspKey;
}

/** Re-parses OCSP validation certificates and resolves the response signer. */
export async function normalizeOcspValidationInput(
	input: OcspValidationOptions,
	issuerInput: OcspIssuer,
	parsedResponse: ParsedOcspResponse,
): Promise<NormalizedOcspValidationInput | ValidateOcspResponseFailureBranch> {
	let issuer: ResolvedOcspKey;
	try {
		issuer =
			issuerInput.kind === 'certificate'
				? { kind: 'certificate', certificate: normalizeCertificate(issuerInput.certificate) }
				: issuerInput;
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? validateOcspResponseFailureResult('malformed', 'issuer certificate input is malformed')
			: validateOcspResponseFailureResult(refusal.code, refusal.message);
	}
	try {
		const trustedResponders = (input.trustedOcspResponders ?? []).map(normalizeCertificate);
		const resolvedResponder = await resolveOcspResponderCertificate(
			input,
			issuerInput,
			parsedResponse,
			trustedResponders,
		);
		return {
			ok: true,
			parsedResponse,
			issuer,
			trustedResponders,
			signer:
				resolvedResponder === undefined
					? issuer
					: { kind: 'certificate', certificate: normalizeCertificate(resolvedResponder) },
		};
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? validateOcspResponseFailureResult(
					'malformed',
					'OCSP responder certificate input is malformed',
				)
			: validateOcspResponseFailureResult(refusal.code, refusal.message);
	}
}

/**
 * Selects the responder certificate from explicit, embedded, trusted, or issuer
 * inputs. `undefined` means the bare trust anchor issuer signed the response
 * with its own key.
 */
async function resolveOcspResponderCertificate(
	input: OcspValidationOptions,
	issuer: OcspIssuer,
	parsedResponse: ParsedOcspResponse,
	trustedResponders: readonly ParsedCertificate[],
): Promise<OcspCertificateSource | undefined> {
	const matched =
		input.responderCertificate ??
		(await findMatchingOcspResponderCertificate(
			parsedResponse.certificates,
			parsedResponse.responderId,
		)) ??
		(await findMatchingOcspResponderCertificate(trustedResponders, parsedResponse.responderId));
	if (matched !== undefined) return matched;
	if (issuer.kind === 'certificate') {
		return parsedResponse.certificates?.[0] ?? issuer.certificate;
	}
	const responderId = parsedResponse.responderId;
	return responderId === undefined ||
		(await matchesOcspResponderId(responderId, issuer.trustAnchor))
		? undefined
		: parsedResponse.certificates?.[0];
}

/**
 * Who signed an OCSP response: the issuer itself, a locally trusted responder,
 * or a delegated responder with the outcome of validating its path.
 */
type OcspResponder =
	| { readonly kind: 'issuer'; readonly signer: ResolvedOcspKey }
	| { readonly kind: 'trusted'; readonly certificate: ParsedCertificate }
	| {
			readonly kind: 'delegated';
			readonly certificate: ParsedCertificate;
			readonly path: DelegatedResponderPath;
	  };

/** A certificate of a delegated responder's path with the issuer whose CRLs cover it. */
interface ResponderPathLink {
	readonly certificate: ParsedCertificate;
	readonly issuer: ResolvedOcspKey;
	readonly issuerWorkingKey: WorkingPublicKey;
}

/**
 * A delegated responder's validated path: the parameters it gives the
 * responder's key, the responder's immediate issuer with its working key,
 * whose CRLs cover the responder, and each CA certificate between that issuer
 * and the OCSP issuer. Otherwise why the path does not validate.
 */
type DelegatedResponderPath =
	| {
			readonly ok: true;
			readonly parametersDer: Uint8Array | undefined;
			readonly issuer: ResolvedOcspKey;
			readonly issuerWorkingKey: WorkingPublicKey;
			readonly caCertificates: readonly ResponderPathLink[];
	  }
	| ValidateOcspResponseFailureBranch;

export async function classifyOcspResponder(
	input: OcspValidationOptions,
	parsedResponse: ParsedOcspResponse,
	issuer: ResolvedOcspKey,
	signer: ResolvedOcspKey,
	trustedResponders: readonly ParsedCertificate[],
	context: ResolvedOcspCallerVerification,
): Promise<OcspResponder> {
	if (signer.kind === 'trust_anchor' || isOcspIssuer(signer.certificate, issuer)) {
		return { kind: 'issuer', signer };
	}
	const certificate = signer.certificate;
	if (trustedResponders.some((trusted) => isSameOcspCertificate(certificate, trusted))) {
		return { kind: 'trusted', certificate };
	}
	return {
		kind: 'delegated',
		certificate,
		path: await validateDelegatedResponderPath(input, parsedResponse, issuer, certificate, context),
	};
}

/**
 * The key parameters a responder's signature verifies with: the issuer's
 * working key, a trusted responder's own or inherited parameters, or those its
 * delegated path gives it.
 */
export function responderWorkingParameters(
	responder: OcspResponder,
	issuerWorkingKey: WorkingPublicKey,
): Uint8Array | undefined {
	if (responder.kind === 'issuer') return issuerWorkingKey.parametersDer;
	if (responder.kind === 'delegated' && responder.path.ok) return responder.path.parametersDer;
	return workingParametersAt([responder.certificate], 0, 0, issuerWorkingKey);
}

export async function validateOcspResponderAuthorization(
	input: OcspValidationOptions,
	parsedResponse: ParsedOcspResponse,
	responder: OcspResponder,
	context: ResolvedOcspCallerVerification,
): Promise<ValidateOcspResponseFailureBranch | undefined> {
	const responderBinding = await validateOcspResponderIdBinding(
		parsedResponse.responderId,
		responder.kind === 'issuer' ? ocspKeyOf(responder.signer) : responder.certificate,
	);
	if (!responderBinding.ok) {
		return responderBinding;
	}
	if (responder.kind !== 'delegated') {
		return undefined;
	}
	if (!responder.path.ok) {
		return responder.path;
	}
	const responderFailure = await validateDelegatedOcspResponder(
		input,
		responder.path.issuer,
		responder.certificate,
		{ ...context, issuerWorkingKey: responder.path.issuerWorkingKey },
	);
	if (responderFailure !== undefined) return responderFailure;
	for (const link of responder.path.caCertificates) {
		const revocation = await checkDelegatedResponderRevocation(
			link.certificate,
			link.issuer,
			input,
			{
				...context,
				issuerWorkingKey: link.issuerWorkingKey,
			},
		);
		if (!revocation.ok) return revocation;
	}
	return undefined;
}

/**
 * Whether `signer` is the issuer itself: the issuer certificate, or a
 * certificate carrying the bare trust anchor's name and key.
 */
function isOcspIssuer(signer: ParsedCertificate, issuer: ResolvedOcspKey): boolean {
	if (issuer.kind === 'certificate') {
		return isSameOcspCertificate(signer, issuer.certificate);
	}
	return carriesTrustAnchorKey(signer, issuer.trustAnchor);
}

/**
 * Validates a delegated responder's certification path below `issuer`, which
 * starts from the issuer's working key (RFC 5280 §6.1.4 (e)), and returns the
 * parameters that path gives the responder's key.
 */
async function validateDelegatedResponderPath(
	input: OcspValidationOptions,
	parsedResponse: ParsedOcspResponse,
	issuer: ResolvedOcspKey,
	signer: ParsedCertificate,
	context: ResolvedOcspCallerVerification,
): Promise<DelegatedResponderPath> {
	const issuerWorkingKey = context.issuerWorkingKey;
	const allowChainedResponderCertificate = input.allowChainedResponderCertificate === true;
	if (
		!allowChainedResponderCertificate &&
		!isDirectlyIssuedByOcspIssuer(signer, ocspKeyOf(issuer))
	) {
		return validateOcspResponseFailureResult(
			'responder_chain_invalid',
			'Delegated OCSP responder must be directly issued by issuer certificate',
		);
	}
	const chain = await verifyPath({
		leaf: signer.der,
		intermediates: allowChainedResponderCertificate
			? buildOcspResponderIntermediates(
					parsedResponse.certificates,
					signer,
					ocspCertificateOf(issuer),
				)
			: [],
		...delegatedPathStart(issuer, issuerWorkingKey),
		...(input.at !== undefined ? { at: input.at } : {}),
		...(input.signatureVerifiers !== undefined && {
			signatureVerifiers: input.signatureVerifiers,
		}),
		...(context.distrustedSpkiSha256 !== undefined && {
			distrustedSpkiSha256: context.distrustedSpkiSha256,
		}),
	});
	if (!chain.ok) {
		return validateOcspResponseFailureResult(
			'responder_chain_invalid',
			'OCSP responder certificate chain does not validate',
		);
	}
	const [responderLink, ...caCertificates] = responderPathLinks(
		chain.value,
		issuer,
		issuerWorkingKey,
	);
	return {
		ok: true,
		parametersDer: pathWorkingKey(chain.value, 0).parametersDer,
		issuer: responderLink?.issuer ?? issuer,
		issuerWorkingKey: responderLink?.issuerWorkingKey ?? issuerWorkingKey,
		caCertificates,
	};
}

/**
 * Each certificate of a delegated responder's validated path below the OCSP
 * issuer, with the next certificate as its issuer and the OCSP issuer above
 * the last.
 */
function responderPathLinks(
	path: CandidatePath,
	issuer: ResolvedOcspKey,
	issuerWorkingKey: WorkingPublicKey,
): readonly ResponderPathLink[] {
	const below = path.anchorCertificateInChain ? path.chain.slice(0, -1) : path.chain;
	return below.map((certificate, index) => {
		const next = path.chain[index + 1];
		return next === undefined
			? { certificate, issuer, issuerWorkingKey }
			: {
					certificate,
					issuer: { kind: 'certificate', certificate: next },
					issuerWorkingKey: pathWorkingKey(path, index + 1),
				};
	});
}

/**
 * Where a delegated responder's path starts: the issuer certificate as root,
 * or trust anchor information carrying the issuer's working key when the
 * issuer inherits its parameters or is a bare anchor.
 */
function delegatedPathStart(
	issuer: ResolvedOcspKey,
	issuerWorkingKey: WorkingPublicKey,
):
	| { readonly roots: readonly Uint8Array[] }
	| { readonly roots: readonly Uint8Array[]; readonly trustAnchors: readonly TrustAnchor[] } {
	if (issuer.kind === 'trust_anchor') {
		return { roots: [], trustAnchors: [issuer.trustAnchor] };
	}
	const own = certificateWorkingKey(issuer.certificate).parametersDer;
	const working = issuerWorkingKey.parametersDer;
	if (working === undefined || (own !== undefined && bytesEqual(own, working))) {
		return { roots: [issuer.certificate.der] };
	}
	return {
		roots: [],
		trustAnchors: [withWorkingParameters(trustAnchorFromCertificate(issuer.certificate), working)],
	};
}

/** The ocspSigning and revocation checks on a delegated responder whose path validated. */
async function validateDelegatedOcspResponder(
	input: OcspValidationOptions,
	issuer: ResolvedOcspKey,
	signer: ParsedCertificate,
	context: ResolvedOcspCallerVerification,
): Promise<ValidateOcspResponseFailureBranch | undefined> {
	if (signer.extendedKeyUsage === undefined || !signer.extendedKeyUsage.includes('ocspSigning')) {
		return validateOcspResponseFailureResult(
			'ocsp_signing_missing',
			'Delegated OCSP responder lacks ocspSigning EKU',
		);
	}
	const responderRevocation = await checkDelegatedResponderRevocation(
		signer,
		issuer,
		input,
		context,
	);
	return responderRevocation.ok ? undefined : responderRevocation;
}

/** Searches embedded certificates for one whose subject or key hash matches the responder ID. */
async function findMatchingOcspResponderCertificate(
	certificates: readonly ParsedCertificate[] | undefined,
	responderId: ParsedOcspResponderId | undefined,
): Promise<ParsedCertificate | undefined> {
	if (certificates === undefined || responderId === undefined) {
		return undefined;
	}
	for (const certificate of certificates) {
		if (await matchesOcspResponderId(responderId, certificate)) {
			return certificate;
		}
	}
	return undefined;
}

/** Verifies that the signer certificate matches the response's responder ID (byName or byKeyHash). */
async function validateOcspResponderIdBinding(
	responderId: ParsedOcspResponderId | undefined,
	signer: OcspIssuerKey,
): Promise<Extract<ValidateOcspResponseResult, { readonly ok: false }> | { readonly ok: true }> {
	if (responderId === undefined) {
		return { ok: true };
	}
	if (await matchesOcspResponderId(responderId, signer)) {
		return { ok: true };
	}
	return responderId.type === 'byName'
		? validateOcspResponseFailureResult(
				'responder_id_mismatch',
				'OCSP responder certificate subject does not match responderID byName',
			)
		: validateOcspResponseFailureResult(
				'responder_id_mismatch',
				'OCSP responder certificate public key does not match responderID byKeyHash',
			);
}

/** Returns `true` if the certificate matches the responder ID (subject name or key hash). */
async function matchesOcspResponderId(
	responderId: ParsedOcspResponderId,
	certificate: OcspIssuerKey,
): Promise<boolean> {
	if (responderId.type === 'byName') {
		return compareOcspResponderNames(responderId.name, certificate.subject);
	}
	const certificateKeyHashHex = toHex(
		await hashOcspPublicKey('SHA-1', certificate.subjectPublicKeyInfoDer),
	);
	return certificateKeyHashHex === responderId.keyHashHex;
}

/** Identity check — same serial, issuer, subject, and SPKI. */
function isSameOcspCertificate(left: ParsedCertificate, right: ParsedCertificate): boolean {
	return (
		left.serialNumberHex === right.serialNumberHex &&
		compareDistinguishedNames(left.issuer, right.issuer) &&
		compareDistinguishedNames(left.subject, right.subject) &&
		left.subjectPublicKeyInfoDer.length === right.subjectPublicKeyInfoDer.length &&
		left.subjectPublicKeyInfoDer.every(
			(byte, index) => byte === right.subjectPublicKeyInfoDer[index],
		)
	);
}

/** Returns `true` if `signer` was directly issued by `issuer` (name + AKI match). */
function isDirectlyIssuedByOcspIssuer(signer: ParsedCertificate, issuer: OcspIssuerKey): boolean {
	if (!compareDistinguishedNames(signer.issuer, issuer.subject)) {
		return false;
	}
	if (
		signer.authorityKeyIdentifier !== undefined &&
		issuer.subjectKeyIdentifier !== undefined &&
		signer.authorityKeyIdentifier !== issuer.subjectKeyIdentifier
	) {
		return false;
	}
	return true;
}

/** Filters embedded certificates to produce an intermediate chain (excluding signer and issuer). */
function buildOcspResponderIntermediates(
	certificates: readonly ParsedCertificate[] | undefined,
	signer: ParsedCertificate,
	issuer: ParsedCertificate | undefined,
): readonly Uint8Array[] {
	if (certificates === undefined) {
		return [];
	}
	const intermediates: Uint8Array[] = [];
	for (const certificate of certificates) {
		if (
			isSameOcspCertificate(certificate, signer) ||
			(issuer !== undefined && isSameOcspCertificate(certificate, issuer))
		) {
			continue;
		}
		intermediates.push(certificate.der);
	}
	return intermediates;
}

/** RDN-by-RDN responder name comparison with RFC 4518 string prep. */
function compareOcspResponderNames(left: ParsedName, right: ParsedName): boolean {
	if (left.rdns.length !== right.rdns.length) {
		return false;
	}
	for (let index = 0; index < left.rdns.length; index += 1) {
		const leftRdn = left.rdns[index];
		const rightRdn = right.rdns[index];
		if (leftRdn === undefined || rightRdn === undefined) {
			return false;
		}
		if (!compareOcspRelativeDistinguishedNames(leftRdn, rightRdn)) {
			return false;
		}
	}
	return true;
}

/** Set-equality comparison for RDN attribute sets (order-independent). */
function compareOcspRelativeDistinguishedNames(
	left: ParsedRelativeDistinguishedName,
	right: ParsedRelativeDistinguishedName,
): boolean {
	if (left.attributes.length !== right.attributes.length) {
		return false;
	}
	const matched = Array.from({ length: right.attributes.length }, () => false);
	for (const leftAttribute of left.attributes) {
		let found = false;
		for (let index = 0; index < right.attributes.length; index += 1) {
			const rightAttribute = right.attributes[index];
			if (rightAttribute === undefined || matched[index]) {
				continue;
			}
			if (!compareOcspNameAttributeValue(leftAttribute, rightAttribute)) {
				continue;
			}
			matched[index] = true;
			found = true;
			break;
		}
		if (!found) {
			return false;
		}
	}
	return true;
}

/** Compares two name attributes with RFC 4518 string prep for directory-string types. */
function compareOcspNameAttributeValue(
	left: ParsedNameAttribute,
	right: ParsedNameAttribute,
): boolean {
	if (left.oid !== right.oid) {
		return false;
	}
	if (isOcspDirectoryStringTag(left.valueTag) && isOcspDirectoryStringTag(right.valueTag)) {
		const preparedLeft = prepareOcspNameCompareString(left.value);
		const preparedRight = prepareOcspNameCompareString(right.value);
		if (preparedLeft === undefined || preparedRight === undefined) {
			return false;
		}
		return preparedLeft === preparedRight;
	}
	return left.valueTag === right.valueTag && left.value === right.value;
}

/** Returns `true` for UTF8String (0x0c) and PrintableString (0x13). */
function isOcspDirectoryStringTag(tag: number): boolean {
	return tag === 0x0c || tag === 0x13;
}

/** NFKC-normalises, lowercases, trims, and collapses whitespace for RFC 4518 name comparison. */
function prepareOcspNameCompareString(value: string): string | undefined {
	const normalized = value.normalize('NFKC');
	if (/[^\P{Cc}\t\n\r]/u.test(normalized)) {
		return undefined;
	}
	return normalized.toLowerCase().trim().replace(/\s+/gu, ' ');
}
