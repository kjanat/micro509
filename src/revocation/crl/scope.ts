/**
 * Match CRLs to distribution points, compute reason coverage and check delta compatibility.
 *
 * @module
 */

import { hexToBytes, toHex } from '#micro509/internal/asn1/asn1';
import {
	DECODE_REFUSAL_CODES,
	decodeRefusalOf,
	rethrowDecodeRefusal,
} from '#micro509/internal/asn1/decode-refusal';
import { DEFAULT_MAX_DER_DEPTH, readRootElement, sequence, tlv } from '#micro509/internal/asn1/der';
import { bytesEqual } from '#micro509/internal/shared/bytes';
import type { ErrorResult } from '#micro509/result/result';
import { failureResult } from '#micro509/result/result';
import type {
	CheckCertificateRevocationAgainstCrlErrorCode,
	CheckCertificateRevocationAgainstCrlFailure,
	CheckCertificateRevocationAgainstCrlFailureDetails,
	CrlApplicabilityFailureReason,
	ParsedCertificateRevocationList,
} from '#micro509/revocation/crl/model';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import type {
	DistributionPointReason,
	ParsedBitFlags,
	ParsedDistributionPoint,
	ParsedDistributionPointName,
	ParsedIssuingDistributionPoint,
} from '#micro509/x509/extensions/model';
import {
	compareDistinguishedNames,
	compareRelativeDistinguishedNames,
} from '#micro509/x509/names/compare';
import { unwrapDirectoryNameElement } from '#micro509/x509/names/directory';
import type {
	GeneralName,
	ParsedName,
	ParsedRelativeDistinguishedName,
} from '#micro509/x509/names/model';
import { parsePresentedSrvName } from '#micro509/x509/names/profile';
import { readIssuerAttribute, readName } from '#micro509/x509/names/read';

export type CrlApplicabilityFailure = ErrorResult<
	CheckCertificateRevocationAgainstCrlErrorCode,
	CheckCertificateRevocationAgainstCrlFailureDetails,
	CheckCertificateRevocationAgainstCrlFailure
>;

type CrlDistributionPointScanResult =
	| 'matched'
	| 'reasons_mismatch'
	| 'unsupported_indirect_crl_issuer'
	| 'indirect_issuer_mismatch'
	| 'distribution_point_mismatch'
	| 'indirect_distribution_point'
	| 'scope_mismatch';

type CrlDistributionPointScanFailure = Exclude<CrlDistributionPointScanResult, 'matched'>;

type CrlApplicabilityOutcome =
	| { readonly ok: true; readonly coveredReasons: readonly DistributionPointReason[] }
	| { readonly ok: false; readonly failure: CrlApplicabilityFailure };

/**
 * RFC 5280 §4.2.1.13 ReasonFlags, excluding the reserved `unused` bit.
 *
 * Frozen so a `coveredReasons` result that aliases it cannot corrupt later completeness checks.
 */
export const ALL_DISTRIBUTION_POINT_REASONS: readonly DistributionPointReason[] = Object.freeze([
	'keyCompromise',
	'cACompromise',
	'affiliationChanged',
	'superseded',
	'cessationOfOperation',
	'certificateHold',
	'privilegeWithdrawn',
	'aACompromise',
] as const);

/** True when `reasons` covers every RFC 5280 §4.2.1.13 reason — a complete-scope CRL verdict. */
export function coversAllDistributionPointReasons(reasons: Iterable<string>): boolean {
	const set = reasons instanceof Set ? reasons : new Set(reasons);
	return ALL_DISTRIBUTION_POINT_REASONS.every((reason) => set.has(reason));
}

/** RFC 5280 §6.3.3 (d): interim_reasons_mask from the matched DP and the CRL's IDP. */
function interimReasonsMask(
	distributionPoint: ParsedDistributionPoint | undefined,
	issuingDistributionPoint: ParsedIssuingDistributionPoint | undefined,
): readonly DistributionPointReason[] {
	const distributionPointReasons = distributionPoint?.reasons?.flags;
	const crlReasons = issuingDistributionPoint?.onlySomeReasons?.flags;
	if (distributionPointReasons !== undefined && crlReasons !== undefined) {
		return distributionPointReasons.filter((reason) => crlReasons.includes(reason));
	}
	if (distributionPointReasons !== undefined) {
		return [...distributionPointReasons];
	}
	if (crlReasons !== undefined) {
		return [...crlReasons];
	}
	return ALL_DISTRIBUTION_POINT_REASONS;
}

/** Builds a `CheckCertificateRevocationAgainstCrlFailureResult`. */
export function checkCertificateRevocationAgainstCrlFailureResult(
	code: CheckCertificateRevocationAgainstCrlErrorCode,
	message: string,
	details?: CheckCertificateRevocationAgainstCrlFailureDetails,
): ErrorResult<
	CheckCertificateRevocationAgainstCrlErrorCode,
	CheckCertificateRevocationAgainstCrlFailureDetails,
	CheckCertificateRevocationAgainstCrlFailure
> {
	return failureResult(code, message, details);
}

/**
 * Whether `crl` covers `certificate` under {@linkcode checkCrlApplicability}.
 *
 * @internal
 */
export function isCrlApplicableTo(
	certificate: ParsedCertificate,
	crl: ParsedCertificateRevocationList,
): boolean {
	return checkCrlApplicability(certificate, crl).ok;
}

/** RFC 5280 §6.3 CRL applicability: scope, distribution-point, reason, and indirect-CRL checks. */
export function checkCrlApplicability(
	certificate: ParsedCertificate,
	crl: ParsedCertificateRevocationList,
	allowDeltaCrl = false,
): CrlApplicabilityOutcome {
	try {
		return evaluateCrlApplicability(certificate, crl, allowDeltaCrl);
	} catch (error) {
		return { ok: false, failure: crlNameRefusalFailure(error) };
	}
}

function evaluateCrlApplicability(
	certificate: ParsedCertificate,
	crl: ParsedCertificateRevocationList,
	allowDeltaCrl: boolean,
): CrlApplicabilityOutcome {
	if (!allowDeltaCrl && crl.baseCrlNumber !== undefined) {
		return notApplicableOutcome(
			'unsupported_delta_crl',
			'a delta CRL cannot be used as the primary complete CRL input',
		);
	}
	const issuingDistributionPoint = crl.issuingDistributionPoint;
	const isIndirectCrl = issuingDistributionPoint?.indirectCrl === true;
	if (!isIndirectCrl && !compareDistinguishedNames(certificate.issuer, crl.issuer)) {
		return notApplicableOutcome(
			'issuer_mismatch',
			'CRL issuer does not match certificate issuer for direct CRL processing',
		);
	}
	if (issuingDistributionPoint?.onlyContainsAttributeCerts === true) {
		return notApplicableOutcome(
			'certificate_scope_mismatch',
			'attribute-certificate-only CRLs are not applicable to public-key certificates',
		);
	}
	const isCaCertificate = certificate.basicConstraints?.ca === true;
	if (issuingDistributionPoint?.onlyContainsUserCerts === true && isCaCertificate) {
		return notApplicableOutcome(
			'certificate_scope_mismatch',
			'CRL only applies to end-entity certificates',
		);
	}
	if (issuingDistributionPoint?.onlyContainsCACerts === true && !isCaCertificate) {
		return notApplicableOutcome(
			'certificate_scope_mismatch',
			'CRL only applies to CA certificates',
		);
	}
	const distributionPoints = certificate.crlDistributionPoints ?? [];
	if (distributionPoints.length === 0) {
		if (
			issuingDistributionPoint?.distributionPoint !== undefined &&
			!matchesDistributionPointName(
				issuerFallbackDistributionPointName(certificate),
				issuingDistributionPoint.distributionPoint,
				crl.issuer,
				undefined,
			)
		) {
			return notApplicableOutcome(
				'distribution_point_mismatch',
				'CRL issuing distribution point does not name the certificate issuer',
			);
		}
		if (isIndirectCrl && !compareDistinguishedNames(certificate.issuer, crl.issuer)) {
			return notApplicableOutcome(
				'issuer_mismatch',
				'indirect CRLs for alternate certificate issuers require matching CRLIssuer distribution points',
			);
		}
		return { ok: true, coveredReasons: interimReasonsMask(undefined, issuingDistributionPoint) };
	}
	const scanResult = scanCrlDistributionPoints(
		distributionPoints,
		certificate,
		crl,
		issuingDistributionPoint,
		isIndirectCrl,
	);
	if (typeof scanResult === 'string') {
		return { ok: false, failure: crlDistributionPointScanFailure(scanResult) };
	}
	return { ok: true, coveredReasons: scanResult.coveredReasons };
}

/** Wraps a non-applicability failure into a {@linkcode CrlApplicabilityOutcome}. */
function notApplicableOutcome(
	reason: CrlApplicabilityFailureReason,
	message: string,
): CrlApplicabilityOutcome {
	return { ok: false, failure: nonApplicable(reason, message) };
}

/**
 * RFC 5280 §6.3.3 final paragraph: for a certificate without a CRLDP extension,
 * assume a distribution point named by the certificate issuer and its
 * issuerAltName entries, with reasons and cRLIssuer omitted.
 */
function issuerFallbackDistributionPointName(
	certificate: ParsedCertificate,
): ParsedDistributionPointName {
	return {
		type: 'fullName',
		fullName: [
			{ type: 'directoryName', derHex: certificate.issuer.derHex },
			...(certificate.issuerAltNames ?? []),
		],
	};
}

/**
 * Aggregates distribution-point matching across a certificate.
 *
 * RFC 5280 §6.3.3 processes every corresponding DP, so when several match the same CRL their
 * interim reason masks (d) are unioned rather than stopping at the first.
 */
function scanCrlDistributionPoints(
	distributionPoints: readonly ParsedDistributionPoint[],
	certificate: ParsedCertificate,
	crl: ParsedCertificateRevocationList,
	issuingDistributionPoint: ParsedIssuingDistributionPoint | undefined,
	isIndirectCrl: boolean,
):
	| { readonly coveredReasons: readonly DistributionPointReason[] }
	| CrlDistributionPointScanFailure {
	const coveredReasons = new Set<DistributionPointReason>();
	const failures = new Set<CrlDistributionPointScanFailure>();
	let sawMatch = false;
	for (const distributionPoint of distributionPoints) {
		const result = scanCrlDistributionPoint(
			distributionPoint,
			certificate,
			crl,
			issuingDistributionPoint,
			isIndirectCrl,
		);
		if (result === 'matched') {
			sawMatch = true;
			for (const reason of interimReasonsMask(distributionPoint, issuingDistributionPoint)) {
				coveredReasons.add(reason);
			}
			continue;
		}
		failures.add(result);
	}
	return sawMatch ? { coveredReasons: [...coveredReasons] } : resolveScanFailure(failures);
}

/** Reports the highest-precedence distribution-point scan failure. */
function resolveScanFailure(
	failures: ReadonlySet<CrlDistributionPointScanFailure>,
): CrlDistributionPointScanFailure {
	const precedence: readonly CrlDistributionPointScanFailure[] = [
		'reasons_mismatch',
		'unsupported_indirect_crl_issuer',
		'indirect_issuer_mismatch',
		'distribution_point_mismatch',
		'indirect_distribution_point',
	];
	return precedence.find((failure) => failures.has(failure)) ?? 'scope_mismatch';
}

function scanCrlDistributionPoint(
	distributionPoint: ParsedDistributionPoint,
	certificate: ParsedCertificate,
	crl: ParsedCertificateRevocationList,
	issuingDistributionPoint: ParsedIssuingDistributionPoint | undefined,
	isIndirectCrl: boolean,
): CrlDistributionPointScanResult {
	const issuerResult = scanCrlDistributionPointIssuer(
		distributionPoint,
		certificate,
		crl,
		isIndirectCrl,
	);
	if (issuerResult !== undefined) return issuerResult;
	if (
		!matchesDistributionPointName(
			distributionPoint.distributionPoint,
			issuingDistributionPoint?.distributionPoint,
			crl.issuer,
			distributionPoint.crlIssuer,
		)
	) {
		return 'distribution_point_mismatch';
	}
	return hasOverlappingReasons(distributionPoint.reasons, issuingDistributionPoint?.onlySomeReasons)
		? 'matched'
		: 'reasons_mismatch';
}

function scanCrlDistributionPointIssuer(
	distributionPoint: ParsedDistributionPoint,
	certificate: ParsedCertificate,
	crl: ParsedCertificateRevocationList,
	isIndirectCrl: boolean,
): CrlDistributionPointScanResult | undefined {
	if (!isIndirectCrl) {
		return distributionPoint.crlIssuer === undefined ? undefined : 'indirect_distribution_point';
	}
	if (
		compareDistinguishedNames(certificate.issuer, crl.issuer) &&
		distributionPoint.crlIssuer === undefined
	) {
		return undefined;
	}
	const issuerMatch = matchesIndirectCrlIssuer(distributionPoint.crlIssuer, crl);
	if (issuerMatch === 'unsupported') return 'unsupported_indirect_crl_issuer';
	return issuerMatch ? undefined : 'indirect_issuer_mismatch';
}

function crlDistributionPointScanFailure(
	result: CrlDistributionPointScanFailure,
): CrlApplicabilityFailure {
	if (result === 'reasons_mismatch') {
		return nonApplicable(
			'reasons_mismatch',
			'certificate distribution point reasons do not overlap the CRL reason scope',
		);
	}
	if (result === 'unsupported_indirect_crl_issuer') {
		return nonApplicable(
			'unsupported_indirect_crl',
			'indirect CRL distribution points must identify the CRL issuer with directoryName',
		);
	}
	if (result === 'indirect_issuer_mismatch') {
		return nonApplicable(
			'issuer_mismatch',
			'certificate distribution points do not authorize this indirect CRL issuer',
		);
	}
	if (result === 'distribution_point_mismatch') {
		return nonApplicable(
			'distribution_point_mismatch',
			'certificate distribution points do not match the CRL issuing distribution point',
		);
	}
	if (result === 'indirect_distribution_point') {
		return nonApplicable(
			'unsupported_indirect_crl',
			'certificate distribution points that name alternate CRL issuers are not supported yet',
		);
	}
	return nonApplicable(
		'distribution_point_mismatch',
		'certificate distribution points do not match the CRL scope',
	);
}

/** Verifies that a delta CRL is compatible with the given complete CRL (same issuer, AKI, IDP, and valid numbering). */
export function checkDeltaCrlCompatibility(
	completeCrl: ParsedCertificateRevocationList,
	deltaCrl: ParsedCertificateRevocationList,
):
	| ErrorResult<
			CheckCertificateRevocationAgainstCrlErrorCode,
			CheckCertificateRevocationAgainstCrlFailureDetails,
			CheckCertificateRevocationAgainstCrlFailure
	  >
	| undefined {
	if (completeCrl.baseCrlNumber !== undefined) {
		return nonApplicable(
			'delta_crl_incompatible',
			'complete CRL input must not itself be a delta CRL',
		);
	}
	if (deltaCrl.baseCrlNumber === undefined) {
		return nonApplicable(
			'delta_crl_incompatible',
			'delta CRL input must include a delta CRL indicator',
		);
	}
	if (!compareDistinguishedNames(completeCrl.issuer, deltaCrl.issuer)) {
		return nonApplicable(
			'delta_crl_incompatible',
			'complete and delta CRLs must share the same issuer',
		);
	}
	if (completeCrl.authorityKeyIdentifier !== deltaCrl.authorityKeyIdentifier) {
		return nonApplicable(
			'delta_crl_incompatible',
			'complete and delta CRLs must share the same authority key identifier',
		);
	}
	if (
		!sameIssuingDistributionPoint(
			completeCrl.issuingDistributionPoint,
			deltaCrl.issuingDistributionPoint,
		)
	) {
		return nonApplicable(
			'delta_crl_incompatible',
			'complete and delta CRLs must share the same issuing distribution point scope',
		);
	}
	if (completeCrl.crlNumber === undefined || deltaCrl.crlNumber === undefined) {
		return nonApplicable(
			'delta_crl_incompatible',
			'complete and delta CRLs must both carry CRL numbers for delta processing',
		);
	}
	if (completeCrl.crlNumber < deltaCrl.baseCrlNumber) {
		return nonApplicable(
			'delta_crl_incompatible',
			'delta CRL base number must not exceed the complete CRL number',
		);
	}
	if (completeCrl.crlNumber >= deltaCrl.crlNumber) {
		return nonApplicable(
			'delta_crl_incompatible',
			'delta CRL number must be newer than the complete CRL number',
		);
	}
	if (completeCrl.thisUpdate.getTime() > deltaCrl.thisUpdate.getTime()) {
		return nonApplicable(
			'delta_crl_incompatible',
			'delta CRL thisUpdate must not precede the complete CRL thisUpdate',
		);
	}
	return undefined;
}

/** RFC 5280 §4.2.1.13 requires only the CRL issuer DN, with identical DER encoding. */
function matchesIndirectCrlIssuer(
	crlIssuerNames: readonly GeneralName[] | undefined,
	crl: ParsedCertificateRevocationList,
): boolean | 'unsupported' {
	if (crlIssuerNames === undefined || crlIssuerNames.length === 0) return false;
	if (crlIssuerNames.some((name) => name.type !== 'directoryName')) return 'unsupported';
	return crlIssuerNames.every(
		(name) =>
			name.type === 'directoryName' &&
			name.derHex.toLowerCase() === crl.issuer.derHex.toLowerCase(),
	);
}

/** Shorthand for building a `non_applicable` failure result with the given reason. */
export function nonApplicable(
	reason: CrlApplicabilityFailureReason,
	message: string,
): ErrorResult<
	CheckCertificateRevocationAgainstCrlErrorCode,
	CheckCertificateRevocationAgainstCrlFailureDetails,
	CheckCertificateRevocationAgainstCrlFailure
> {
	return checkCertificateRevocationAgainstCrlFailureResult('non_applicable', message, { reason });
}

/**
 * Returns `true` if the certificate's distribution-point name matches the CRL's IDP name.
 *
 * Per RFC 5280 §4.2.1.13, when the certificate uses `nameRelativeToCRLIssuer` (relativeName),
 * the full distribution point name is formed by appending that RDN to the CRL issuer's DN.
 * This resolved name is then compared against the CRL's IDP fullName directoryName entries.
 */
function matchesDistributionPointName(
	certificatePoint: ParsedDistributionPointName | undefined,
	crlPoint: ParsedDistributionPointName | undefined,
	crlIssuer: ParsedName,
	certificateCrlIssuer: readonly GeneralName[] | undefined,
): boolean {
	if (crlPoint === undefined) {
		return true;
	}
	if (certificatePoint === undefined) {
		return matchesIdpNameAgainstCrlIssuer(crlPoint, certificateCrlIssuer, crlIssuer);
	}
	if (certificatePoint.type === 'fullName' && crlPoint.type === 'fullName') {
		return certificatePoint.fullName.some((leftName) =>
			crlPoint.fullName.some((rightName) => compareGeneralNames(leftName, rightName)),
		);
	}
	if (certificatePoint.type === 'relativeName' && crlPoint.type === 'fullName') {
		const resolvedDnHex = resolveRelativeNameToDnHex(crlIssuer, certificatePoint.relativeName);
		return crlPoint.fullName.some(
			(name) => name.type === 'directoryName' && name.derHex === resolvedDnHex,
		);
	}
	if (certificatePoint.type === 'relativeName' && crlPoint.type === 'relativeName') {
		return compareRelativeDistinguishedNames(certificatePoint.relativeName, crlPoint.relativeName);
	}
	if (certificatePoint.type === 'fullName' && crlPoint.type === 'relativeName') {
		const resolvedDnHex = resolveRelativeNameToDnHex(crlIssuer, crlPoint.relativeName);
		return certificatePoint.fullName.some(
			(name) => name.type === 'directoryName' && name.derHex === resolvedDnHex,
		);
	}
	return false;
}

/**
 * RFC 5280 §6.3.3 (b)(2)(i): when the certificate's distribution point omits the
 * distributionPoint field, match the CRL IDP's distributionPoint names against
 * the distribution point's `cRLIssuer` names.
 */
function matchesIdpNameAgainstCrlIssuer(
	crlPoint: ParsedDistributionPointName,
	certificateCrlIssuer: readonly GeneralName[] | undefined,
	crlIssuer: ParsedName,
): boolean {
	if (certificateCrlIssuer === undefined) {
		return false;
	}
	if (crlPoint.type === 'fullName') {
		return certificateCrlIssuer.some((issuerName) =>
			crlPoint.fullName.some((name) => compareGeneralNames(issuerName, name)),
		);
	}
	const resolvedDnHex = resolveRelativeNameToDnHex(crlIssuer, crlPoint.relativeName);
	return certificateCrlIssuer.some(
		(issuerName) => issuerName.type === 'directoryName' && issuerName.derHex === resolvedDnHex,
	);
}

/** Constructs a full DN by appending an RDN to an existing Name, returning hex-encoded DER. */
function resolveRelativeNameToDnHex(
	issuer: ParsedName,
	relativeName: ParsedRelativeDistinguishedName,
): string {
	// Collect existing RDN DER bytes from issuer
	const rdnDerParts = issuer.rdns.map((rdn) => hexToBytes(rdn.derHex));
	// The relativeName.derHex has implicit tag [1] (0xa1) from the CHOICE encoding.
	// Extract the content and re-wrap as a proper RDN SET (tag 0x31).
	const relativeNameDer = hexToBytes(relativeName.derHex);
	const relativeNameRdnDer = rebuildRelativeNameAsSet(relativeNameDer);
	rdnDerParts.push(relativeNameRdnDer);
	// Wrap in a Name SEQUENCE
	return toHex(sequence(rdnDerParts));
}

/** Converts an implicit-tagged [1] relativeName to a proper SET-tagged RDN. */
function rebuildRelativeNameAsSet(implicitTaggedDer: Uint8Array): Uint8Array {
	// The implicit tag [1] is 0xa1 (context-specific constructed).
	// Parse the element to get content, then re-wrap with SET tag 0x31.
	const element = readRootElement(implicitTaggedDer, { maxDepth: DEFAULT_MAX_DER_DEPTH });
	return tlv(0x31, element.value);
}

/** Deep-compares two issuing distribution point extensions for delta-CRL compatibility. */
function sameIssuingDistributionPoint(
	left: ParsedIssuingDistributionPoint | undefined,
	right: ParsedIssuingDistributionPoint | undefined,
): boolean {
	if (left === undefined || right === undefined) {
		return left === right;
	}
	return (
		sameDistributionPointName(left.distributionPoint, right.distributionPoint) &&
		(left.onlyContainsUserCerts === true) === (right.onlyContainsUserCerts === true) &&
		(left.onlyContainsCACerts === true) === (right.onlyContainsCACerts === true) &&
		(left.indirectCrl === true) === (right.indirectCrl === true) &&
		(left.onlyContainsAttributeCerts === true) === (right.onlyContainsAttributeCerts === true) &&
		sameReasonSet(left.onlySomeReasons, right.onlySomeReasons)
	);
}

/** Compares two DistributionPointName values (fullName set or relativeName). */
function sameDistributionPointName(
	left: ParsedDistributionPointName | undefined,
	right: ParsedDistributionPointName | undefined,
): boolean {
	if (left === undefined || right === undefined) {
		return left === right;
	}
	if (left.type === 'fullName' && right.type === 'fullName') {
		return sameGeneralNameSet(left.fullName, right.fullName);
	}
	if (left.type === 'relativeName' && right.type === 'relativeName') {
		return compareRelativeDistinguishedNames(left.relativeName, right.relativeName);
	}
	return false;
}

/** Set-equality comparison for GeneralName arrays (order-independent). */
function sameGeneralNameSet(left: readonly GeneralName[], right: readonly GeneralName[]): boolean {
	if (left.length !== right.length) {
		return false;
	}
	const matched = Array.from({ length: right.length }, () => false);
	for (const leftName of left) {
		let found = false;
		for (let index = 0; index < right.length; index += 1) {
			const rightName = right[index];
			if (rightName === undefined || matched[index]) {
				continue;
			}
			if (!compareGeneralNames(leftName, rightName)) {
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

/** Set-equality comparison for DistributionPointReason arrays. */
function sameReasonSet(
	left: ParsedBitFlags<DistributionPointReason> | undefined,
	right: ParsedBitFlags<DistributionPointReason> | undefined,
): boolean {
	if (left === undefined || right === undefined) {
		return left === right;
	}
	if (left.flags.length !== right.flags.length) {
		return false;
	}
	return left.flags.every((reason) => right.flags.includes(reason));
}

/** Returns `true` if the certificate's DP reasons overlap the CRL's `onlySomeReasons`, or if either is absent (= all reasons). */
function hasOverlappingReasons(
	certificateReasons: ParsedBitFlags<DistributionPointReason> | undefined,
	crlReasons: ParsedBitFlags<DistributionPointReason> | undefined,
): boolean {
	if (certificateReasons === undefined || crlReasons === undefined) {
		return true;
	}
	return certificateReasons.flags.some((reason) => crlReasons.flags.includes(reason));
}

/** Value-equality for two GeneralName entries, using DER comparison for directoryName. */
function compareGeneralNames(left: GeneralName, right: GeneralName): boolean {
	if (left.type === 'dns' && right.type === 'dns') {
		// RFC 5280 §7.2: dNSName comparison is case-insensitive.
		return left.value.toLowerCase() === right.value.toLowerCase();
	}
	if (left.type === 'srv' && right.type === 'srv') {
		// RFC 4985 §2: the SRVName Service and the DNS Name both compare case-insensitively.
		return compareSrvNames(left.value.toLowerCase(), right.value.toLowerCase());
	}
	if (left.type === 'email' && right.type === 'email') {
		return compareRfc822Names(left.value, right.value);
	}
	if (left.type === 'smtpUtf8Mailbox' && right.type === 'smtpUtf8Mailbox') {
		// RFC 9598 §5: two SmtpUTF8Mailboxes are equivalent on an exact octet-for-octet match.
		return left.value === right.value;
	}
	if (left.type === 'ip' && right.type === 'ip') {
		return left.value === right.value;
	}
	if (left.type === 'uri' && right.type === 'uri') {
		return compareUniformResourceIdentifiers(left.value, right.value);
	}
	if (left.type === 'directoryName' && right.type === 'directoryName') {
		const leftName = parseDerHexName(left.derHex);
		const rightName = parseDerHexName(right.derHex);
		if (leftName === undefined || rightName === undefined) {
			return false;
		}
		return compareDistinguishedNames(leftName, rightName);
	}
	return compareOpaqueGeneralNames(left, right);
}

function compareSrvNames(left: string, right: string): boolean {
	const leftParts = parsePresentedSrvName(left);
	const rightParts = parsePresentedSrvName(right);
	if (leftParts === undefined || rightParts === undefined) {
		return left === right;
	}
	return leftParts.service === rightParts.service && leftParts.name === rightParts.name;
}

/** Encoding equality for the GeneralName alternatives carried as DER or an OID. */
function compareOpaqueGeneralNames(left: GeneralName, right: GeneralName): boolean {
	if (left.type === 'otherName' && right.type === 'otherName') {
		return left.typeId === right.typeId && bytesEqual(left.value, right.value);
	}
	if (left.type === 'upn' && right.type === 'upn') {
		return left.value === right.value;
	}
	if (left.type === 'krb5PrincipalName' && right.type === 'krb5PrincipalName') {
		return (
			left.realm === right.realm &&
			left.nameType === right.nameType &&
			left.nameString.length === right.nameString.length &&
			left.nameString.every((component, index) => component === right.nameString[index])
		);
	}
	if (
		(left.type === 'x400Address' && right.type === 'x400Address') ||
		(left.type === 'ediPartyName' && right.type === 'ediPartyName')
	) {
		return bytesEqual(left.value, right.value);
	}
	if (left.type === 'registeredID' && right.type === 'registeredID') {
		return left.value === right.value;
	}
	if (left.type === 'unknown' && right.type === 'unknown') {
		return left.tag === right.tag && bytesEqual(left.value, right.value);
	}
	return false;
}

/** RFC 5280 §7.5: rfc822Name local-part is case-sensitive, the host-part case-insensitive. */
function compareRfc822Names(left: string, right: string): boolean {
	const leftAt = left.lastIndexOf('@');
	const rightAt = right.lastIndexOf('@');
	if (leftAt < 0 || rightAt < 0) {
		return left.toLowerCase() === right.toLowerCase();
	}
	return (
		left.slice(0, leftAt) === right.slice(0, rightAt) &&
		left.slice(leftAt + 1).toLowerCase() === right.slice(rightAt + 1).toLowerCase()
	);
}

/** RFC 5280 §7.4: URIs compare only after syntax-based and scheme-based normalization. */
function compareUniformResourceIdentifiers(left: string, right: string): boolean {
	if (left === right) {
		return true;
	}
	const normalizedLeft = normalizeUriForComparison(left);
	if (normalizedLeft === undefined) {
		return false;
	}
	return normalizedLeft === normalizeUriForComparison(right);
}

/**
 * The schemes RFC 5280 §7.4 step 5 requires implementations to recognise, with
 * the default port that scheme-based normalization elides. `ldaps` is included
 * as the TLS form of the mandatory `ldap` scheme.
 */
const URI_DEFAULT_PORT_BY_SCHEME: ReadonlyMap<string, string> = new Map([
	['ftp', '21'],
	['http', '80'],
	['https', '443'],
	['ldap', '389'],
	['ldaps', '636'],
]);

/**
 * Applies the RFC 5280 §7.4 comparison preparation: IDN labels to ASCII
 * Compatible Encoding, lowercased scheme and host, percent-encoding and path
 * segment normalization, and scheme-based normalization. The URL parser covers
 * path segments for every scheme and the scheme case; the remaining steps are
 * applied here because it leaves the host of a non-special scheme such as
 * `ldap` untouched and never normalizes percent-encoding.
 *
 * @returns `undefined` when the value does not parse as an absolute URI.
 */
function normalizeUriForComparison(value: string): string | undefined {
	let url: URL;
	try {
		url = new URL(value);
	} catch {
		return undefined;
	}
	if (url.hostname !== '') {
		const host = normalizeUriHost(url.hostname);
		if (host === undefined) {
			return undefined;
		}
		url.hostname = host;
	}
	if (url.port === URI_DEFAULT_PORT_BY_SCHEME.get(url.protocol.slice(0, -1))) {
		url.port = '';
	}
	return normalizePercentEncoding(url.href);
}

/**
 * Reparses a host under a special scheme so the URL parser applies IDNA and
 * lowercasing to it, which it skips for opaque hosts.
 *
 * @returns `undefined` when the host does not survive the round trip intact.
 */
function normalizeUriHost(hostname: string): string | undefined {
	try {
		const probe = new URL(`https://${decodeHostPercentEncoding(hostname)}`);
		return probe.href === `https://${probe.hostname}/` ? probe.hostname : undefined;
	} catch {
		return undefined;
	}
}

/** Recovers the Unicode host an opaque-host URI carries as percent-encoded UTF-8. */
function decodeHostPercentEncoding(hostname: string): string {
	try {
		return decodeURIComponent(hostname);
	} catch {
		return hostname;
	}
}

const PERCENT_TRIPLET = /%[0-9A-Fa-f]{2}/g;

/** RFC 3986 §6.2.2.2: unreserved triplets decode, every other triplet uppercases. */
function normalizePercentEncoding(value: string): string {
	return value.replace(PERCENT_TRIPLET, (triplet) => {
		const code = Number.parseInt(triplet.slice(1), 16);
		return isUnreservedUriCharacter(code) ? String.fromCharCode(code) : triplet.toUpperCase();
	});
}

/** RFC 3986 §2.3 unreserved set: `ALPHA / DIGIT / "-" / "." / "_" / "~"`. */
function isUnreservedUriCharacter(code: number): boolean {
	return (
		(code >= 0x41 && code <= 0x5a) ||
		(code >= 0x61 && code <= 0x7a) ||
		(code >= 0x30 && code <= 0x39) ||
		code === 0x2d ||
		code === 0x2e ||
		code === 0x5f ||
		code === 0x7e
	);
}

/**
 * Re-parses a hex-encoded DER Name into a {@linkcode ParsedName}. Returns
 * `undefined` on malformed input and throws a decode refusal.
 */
function parseDerHexName(hex: string): ParsedName | undefined {
	try {
		const bytes = hexToBytes(hex);
		const root = readRootElement(bytes, { maxDepth: DEFAULT_MAX_DER_DEPTH });
		const element = unwrapDirectoryNameElement(bytes, root);
		if (element.tag !== 0x30) {
			return undefined;
		}
		return readName(bytes, element, readIssuerAttribute);
	} catch (error) {
		rethrowDecodeRefusal(error, DECODE_REFUSAL_CODES);
		return undefined;
	}
}

/** The failure for a decode refusal a directoryName comparison threw. */
export function crlNameRefusalFailure(error: unknown): CrlApplicabilityFailure {
	const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
	if (refusal === undefined) {
		throw error;
	}
	return checkCertificateRevocationAgainstCrlFailureResult(refusal.code, refusal.message);
}

/** Semantic comparison of a GeneralName directoryName `derHex` against a {@linkcode ParsedName}. */
export function directoryNameDerHexMatchesParsedName(derHex: string, name: ParsedName): boolean {
	const parsed = parseDerHexName(derHex);
	if (parsed === undefined) {
		return false;
	}
	return compareDistinguishedNames(parsed, name);
}
