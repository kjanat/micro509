import { i as explicitParameters, n as callerVerification, o as resolveSignatureVerifiers, t as _$1 } from "./sig-verify-6aac2613.js";
import { c as rethrowIfInvariant, i as indexedMicro509Error, l as successResult, n as failureResult, r as indexedErrorResult, s as n, u as throwMicro509Error } from "./result-7929c1dd.js";
import { B as octetString, G as readRootElement, H as readElement, I as integer, K as readSequenceChildren, Q as tlv, R as nullValue, _ as requireElement, a as decodeBoolean, at as decodeRefusalOf, b as toHex, c as decodeNonNegativeIntegerBigInt, g as parseTime, it as decodeFailureResult, l as decodeNonNegativeIntegerNumber, m as hexToBytes, o as decodeIntegerMagnitude, ot as i, p as extractBitStringValue, q as sequence, r as childrenOf, s as decodeIntegerNumber, st as rethrowDecodeRefusal, t as canonicalizeOid, u as decodeObjectIdentifier, v as signatureBits, y as toArrayBuffer, z as objectIdentifier } from "./asn1-af62fcb0.js";
import { o as decodeAlgorithmFields, r as spkiAlgorithmParametersDer, s as encodedAlgorithmIdentifier, t as publicKeyPayload } from "./spki-0efcb032.js";
import { n as parseCertificateFromSource, r as parseCertificatesFromSource, t as hasParsedCertificateShape } from "./source-2d555ec3.js";
import { n as verifySignedDataDetailed } from "./verify-b282fb19.js";
import { t as t$1 } from "./oids-f369440c.js";
import { $ as readName, $t as encodeExtension, At as parseGeneralNames, Dt as parseUriNameConstraint, Et as parseSrvNameRestriction, Ft as isMailboxDomain, Ht as asciiLowercase, It as isSmtpUtf8LocalPart, J as parseDistributionPoint, Lt as presentedSmtpUtf8MailboxDomain, Nt as generalNameTypeByWireTag, Pt as unwrapDirectoryNameElement, Q as readIssuerAttribute, Rt as allOnesMaskForIpAddress, Tt as parsePresentedSrvName, U as readAuthorityKeyIdentifierFields, Ut as domainToAscii, Vt as parseIpAddressToBytes, Y as parseDistributionPointName, Z as parseName, cn as describeHashAlgorithm, et as readRelativeDistinguishedName, i as parseCertificateDerOrThrow, kt as uriAuthorityHost, lt as parseDistributionPointReasonFlagsContent, r as parseCertificateDer, tn as readExtensionEnvelope, un as describeSignatureAlgorithm, wt as normalizeLabelSeparators, zt as decodeIpAddress } from "./read-853b1222.js";
import { n as optionalBytesEqual, t as bytesEqual } from "./bytes-ec139519.js";
import { o as pemDecodeOrThrow } from "./pem-e3dff8ac.js";
import { a as isSelfIssued, i as directoryNameSubtreeMatch, n as compareDistinguishedNames, r as compareRelativeDistinguishedNames, t as canonicalDnKey } from "./compare-606313b3.js";
import { i as i$1, t as digestByOid } from "./digests-a92bf516.js";
import { C as getCrypto } from "./import-717fc2cb.js";
// ../../dist/revocation/crl/scope.js
/**
* Match CRLs to distribution points, compute reason coverage and check delta compatibility.
*
* @module
*/
/**
* RFC 5280 §4.2.1.13 ReasonFlags, excluding the reserved `unused` bit.
*
* Frozen so a `coveredReasons` result that aliases it cannot corrupt later completeness checks.
*/
const g = Object.freeze([
	"keyCompromise",
	"cACompromise",
	"affiliationChanged",
	"superseded",
	"cessationOfOperation",
	"certificateHold",
	"privilegeWithdrawn",
	"aACompromise"
]);
/** True when `reasons` covers every RFC 5280 §4.2.1.13 reason — a complete-scope CRL verdict. */
function coversAllDistributionPointReasons(e) {
	let t = e instanceof Set ? e : new Set(e);
	return g.every((e) => t.has(e));
}
/** RFC 5280 §6.3.3 (d): interim_reasons_mask from the matched DP and the CRL's IDP. */
function interimReasonsMask(e, t) {
	let n = e?.reasons?.flags, r = t?.onlySomeReasons?.flags;
	return n !== void 0 && r !== void 0 ? n.filter((e) => r.includes(e)) : n === void 0 ? r === void 0 ? g : [...r] : [...n];
}
/** Builds a `CheckCertificateRevocationAgainstCrlFailureResult`. */
function checkCertificateRevocationAgainstCrlFailureResult(e, t, n) {
	return failureResult(e, t, n);
}
/**
* Whether `crl` covers `certificate` under {@linkcode checkCrlApplicability}.
*
* @internal
*/
function isCrlApplicableTo(e, t) {
	return checkCrlApplicability(e, t).ok;
}
/** RFC 5280 §6.3 CRL applicability: scope, distribution-point, reason, and indirect-CRL checks. */
function checkCrlApplicability(e, t, n = !1) {
	try {
		return evaluateCrlApplicability(e, t, n);
	} catch (e) {
		return {
			ok: !1,
			failure: crlNameRefusalFailure(e)
		};
	}
}
function evaluateCrlApplicability(e, t, n) {
	if (!n && t.baseCrlNumber !== void 0) return notApplicableOutcome("unsupported_delta_crl", "a delta CRL cannot be used as the primary complete CRL input");
	let r = t.issuingDistributionPoint, i = r?.indirectCrl === !0;
	if (!i && !compareDistinguishedNames(e.issuer, t.issuer)) return notApplicableOutcome("issuer_mismatch", "CRL issuer does not match certificate issuer for direct CRL processing");
	if (r?.onlyContainsAttributeCerts === !0) return notApplicableOutcome("certificate_scope_mismatch", "attribute-certificate-only CRLs are not applicable to public-key certificates");
	let a = e.basicConstraints?.ca === !0;
	if (r?.onlyContainsUserCerts === !0 && a) return notApplicableOutcome("certificate_scope_mismatch", "CRL only applies to end-entity certificates");
	if (r?.onlyContainsCACerts === !0 && !a) return notApplicableOutcome("certificate_scope_mismatch", "CRL only applies to CA certificates");
	let o = e.crlDistributionPoints ?? [];
	if (o.length === 0) return r?.distributionPoint !== void 0 && !matchesDistributionPointName(issuerFallbackDistributionPointName(e), r.distributionPoint, t.issuer, void 0) ? notApplicableOutcome("distribution_point_mismatch", "CRL issuing distribution point does not name the certificate issuer") : i && !compareDistinguishedNames(e.issuer, t.issuer) ? notApplicableOutcome("issuer_mismatch", "indirect CRLs for alternate certificate issuers require matching CRLIssuer distribution points") : {
		ok: !0,
		coveredReasons: interimReasonsMask(void 0, r)
	};
	let s = scanCrlDistributionPoints(o, e, t, r, i);
	return typeof s == "string" ? {
		ok: !1,
		failure: crlDistributionPointScanFailure(s)
	} : {
		ok: !0,
		coveredReasons: s.coveredReasons
	};
}
/** Wraps a non-applicability failure into a {@linkcode CrlApplicabilityOutcome}. */
function notApplicableOutcome(e, t) {
	return {
		ok: !1,
		failure: nonApplicable(e, t)
	};
}
/**
* RFC 5280 §6.3.3 final paragraph: for a certificate without a CRLDP extension,
* assume a distribution point named by the certificate issuer and its
* issuerAltName entries, with reasons and cRLIssuer omitted.
*/
function issuerFallbackDistributionPointName(e) {
	return {
		type: "fullName",
		fullName: [{
			type: "directoryName",
			derHex: e.issuer.derHex
		}, ...e.issuerAltNames ?? []]
	};
}
/**
* Aggregates distribution-point matching across a certificate.
*
* RFC 5280 §6.3.3 processes every corresponding DP, so when several match the same CRL their
* interim reason masks (d) are unioned rather than stopping at the first.
*/
function scanCrlDistributionPoints(e, t, n, r, i) {
	let a = /* @__PURE__ */ new Set(), o = /* @__PURE__ */ new Set(), s = !1;
	for (let c of e) {
		let e = scanCrlDistributionPoint(c, t, n, r, i);
		if (e === "matched") {
			s = !0;
			for (let e of interimReasonsMask(c, r)) a.add(e);
		} else o.add(e);
	}
	return s ? { coveredReasons: [...a] } : resolveScanFailure(o);
}
/** Reports the highest-precedence distribution-point scan failure. */
function resolveScanFailure(e) {
	return [
		"reasons_mismatch",
		"unsupported_indirect_crl_issuer",
		"indirect_issuer_mismatch",
		"distribution_point_mismatch",
		"indirect_distribution_point"
	].find((t) => e.has(t)) ?? "scope_mismatch";
}
function scanCrlDistributionPoint(e, t, n, r, i) {
	let a = scanCrlDistributionPointIssuer(e, t, n, i);
	return a === void 0 ? matchesDistributionPointName(e.distributionPoint, r?.distributionPoint, n.issuer, e.crlIssuer) ? hasOverlappingReasons(e.reasons, r?.onlySomeReasons) ? "matched" : "reasons_mismatch" : "distribution_point_mismatch" : a;
}
function scanCrlDistributionPointIssuer(e, t, n, r) {
	if (!r) return e.crlIssuer === void 0 ? void 0 : "indirect_distribution_point";
	if (compareDistinguishedNames(t.issuer, n.issuer) && e.crlIssuer === void 0) return;
	let i = matchesIndirectCrlIssuer(e.crlIssuer, n);
	return i === "unsupported" ? "unsupported_indirect_crl_issuer" : i ? void 0 : "indirect_issuer_mismatch";
}
function crlDistributionPointScanFailure(e) {
	return e === "reasons_mismatch" ? nonApplicable("reasons_mismatch", "certificate distribution point reasons do not overlap the CRL reason scope") : e === "unsupported_indirect_crl_issuer" ? nonApplicable("unsupported_indirect_crl", "indirect CRL distribution points must identify the CRL issuer with directoryName") : e === "indirect_issuer_mismatch" ? nonApplicable("issuer_mismatch", "certificate distribution points do not authorize this indirect CRL issuer") : e === "distribution_point_mismatch" ? nonApplicable("distribution_point_mismatch", "certificate distribution points do not match the CRL issuing distribution point") : e === "indirect_distribution_point" ? nonApplicable("unsupported_indirect_crl", "certificate distribution points that name alternate CRL issuers are not supported yet") : nonApplicable("distribution_point_mismatch", "certificate distribution points do not match the CRL scope");
}
/** Verifies that a delta CRL is compatible with the given complete CRL (same issuer, AKI, IDP, and valid numbering). */
function checkDeltaCrlCompatibility(e, t) {
	if (e.baseCrlNumber !== void 0) return nonApplicable("delta_crl_incompatible", "complete CRL input must not itself be a delta CRL");
	if (t.baseCrlNumber === void 0) return nonApplicable("delta_crl_incompatible", "delta CRL input must include a delta CRL indicator");
	if (!compareDistinguishedNames(e.issuer, t.issuer)) return nonApplicable("delta_crl_incompatible", "complete and delta CRLs must share the same issuer");
	if (e.authorityKeyIdentifier !== t.authorityKeyIdentifier) return nonApplicable("delta_crl_incompatible", "complete and delta CRLs must share the same authority key identifier");
	if (!sameIssuingDistributionPoint(e.issuingDistributionPoint, t.issuingDistributionPoint)) return nonApplicable("delta_crl_incompatible", "complete and delta CRLs must share the same issuing distribution point scope");
	if (e.crlNumber === void 0 || t.crlNumber === void 0) return nonApplicable("delta_crl_incompatible", "complete and delta CRLs must both carry CRL numbers for delta processing");
	if (e.crlNumber < t.baseCrlNumber) return nonApplicable("delta_crl_incompatible", "delta CRL base number must not exceed the complete CRL number");
	if (e.crlNumber >= t.crlNumber) return nonApplicable("delta_crl_incompatible", "delta CRL number must be newer than the complete CRL number");
	if (e.thisUpdate.getTime() > t.thisUpdate.getTime()) return nonApplicable("delta_crl_incompatible", "delta CRL thisUpdate must not precede the complete CRL thisUpdate");
}
/** RFC 5280 §4.2.1.13 requires only the CRL issuer DN, with identical DER encoding. */
function matchesIndirectCrlIssuer(e, t) {
	return e === void 0 || e.length === 0 ? !1 : e.some((e) => e.type !== "directoryName") ? "unsupported" : e.every((e) => e.type === "directoryName" && e.derHex.toLowerCase() === t.issuer.derHex.toLowerCase());
}
/** Shorthand for building a `non_applicable` failure result with the given reason. */
function nonApplicable(e, t) {
	return checkCertificateRevocationAgainstCrlFailureResult("non_applicable", t, { reason: e });
}
/**
* Returns `true` if the certificate's distribution-point name matches the CRL's IDP name.
*
* Per RFC 5280 §4.2.1.13, when the certificate uses `nameRelativeToCRLIssuer` (relativeName),
* the full distribution point name is formed by appending that RDN to the CRL issuer's DN.
* This resolved name is then compared against the CRL's IDP fullName directoryName entries.
*/
function matchesDistributionPointName(e, t, n, r) {
	if (t === void 0) return !0;
	if (e === void 0) return matchesIdpNameAgainstCrlIssuer(t, r, n);
	if (e.type === "fullName" && t.type === "fullName") return e.fullName.some((e) => t.fullName.some((t) => compareGeneralNames(e, t)));
	if (e.type === "relativeName" && t.type === "fullName") {
		let r = resolveRelativeNameToDnHex(n, e.relativeName);
		return t.fullName.some((e) => e.type === "directoryName" && e.derHex === r);
	}
	if (e.type === "relativeName" && t.type === "relativeName") return compareRelativeDistinguishedNames(e.relativeName, t.relativeName);
	if (e.type === "fullName" && t.type === "relativeName") {
		let r = resolveRelativeNameToDnHex(n, t.relativeName);
		return e.fullName.some((e) => e.type === "directoryName" && e.derHex === r);
	}
	return !1;
}
/**
* RFC 5280 §6.3.3 (b)(2)(i): when the certificate's distribution point omits the
* distributionPoint field, match the CRL IDP's distributionPoint names against
* the distribution point's `cRLIssuer` names.
*/
function matchesIdpNameAgainstCrlIssuer(e, t, n) {
	if (t === void 0) return !1;
	if (e.type === "fullName") return t.some((t) => e.fullName.some((e) => compareGeneralNames(t, e)));
	let r = resolveRelativeNameToDnHex(n, e.relativeName);
	return t.some((e) => e.type === "directoryName" && e.derHex === r);
}
/** Constructs a full DN by appending an RDN to an existing Name, returning hex-encoded DER. */
function resolveRelativeNameToDnHex(n, r) {
	let i = n.rdns.map((t) => hexToBytes(t.derHex)), o = rebuildRelativeNameAsSet(hexToBytes(r.derHex));
	return i.push(o), toHex(sequence(i));
}
/** Converts an implicit-tagged [1] relativeName to a proper SET-tagged RDN. */
function rebuildRelativeNameAsSet(e) {
	let t = readRootElement(e, { maxDepth: 64 });
	return tlv(49, t.value);
}
/** Deep-compares two issuing distribution point extensions for delta-CRL compatibility. */
function sameIssuingDistributionPoint(e, t) {
	return e === void 0 || t === void 0 ? e === t : sameDistributionPointName(e.distributionPoint, t.distributionPoint) && e.onlyContainsUserCerts === !0 == (t.onlyContainsUserCerts === !0) && e.onlyContainsCACerts === !0 == (t.onlyContainsCACerts === !0) && e.indirectCrl === !0 == (t.indirectCrl === !0) && e.onlyContainsAttributeCerts === !0 == (t.onlyContainsAttributeCerts === !0) && sameReasonSet(e.onlySomeReasons, t.onlySomeReasons);
}
/** Compares two DistributionPointName values (fullName set or relativeName). */
function sameDistributionPointName(e, t) {
	return e === void 0 || t === void 0 ? e === t : e.type === "fullName" && t.type === "fullName" ? sameGeneralNameSet(e.fullName, t.fullName) : e.type === "relativeName" && t.type === "relativeName" && compareRelativeDistinguishedNames(e.relativeName, t.relativeName);
}
/** Set-equality comparison for GeneralName arrays (order-independent). */
function sameGeneralNameSet(e, t) {
	if (e.length !== t.length) return !1;
	let n = Array.from({ length: t.length }, () => !1);
	for (let r of e) {
		let e = !1;
		for (let i = 0; i < t.length; i += 1) {
			let a = t[i];
			if (!(a === void 0 || n[i]) && compareGeneralNames(r, a)) {
				n[i] = !0, e = !0;
				break;
			}
		}
		if (!e) return !1;
	}
	return !0;
}
/** Set-equality comparison for DistributionPointReason arrays. */
function sameReasonSet(e, t) {
	return e === void 0 || t === void 0 ? e === t : e.flags.length === t.flags.length && e.flags.every((e) => t.flags.includes(e));
}
/** Returns `true` if the certificate's DP reasons overlap the CRL's `onlySomeReasons`, or if either is absent (= all reasons). */
function hasOverlappingReasons(e, t) {
	return e === void 0 || t === void 0 || e.flags.some((e) => t.flags.includes(e));
}
/** Value-equality for two GeneralName entries, using DER comparison for directoryName. */
function compareGeneralNames(e, t) {
	if (e.type === "dns" && t.type === "dns") return e.value.toLowerCase() === t.value.toLowerCase();
	if (e.type === "srv" && t.type === "srv") return compareSrvNames(e.value.toLowerCase(), t.value.toLowerCase());
	if (e.type === "email" && t.type === "email") return compareRfc822Names(e.value, t.value);
	if (e.type === "smtpUtf8Mailbox" && t.type === "smtpUtf8Mailbox" || e.type === "ip" && t.type === "ip") return e.value === t.value;
	if (e.type === "uri" && t.type === "uri") return compareUniformResourceIdentifiers(e.value, t.value);
	if (e.type === "directoryName" && t.type === "directoryName") {
		let n = parseDerHexName(e.derHex), r = parseDerHexName(t.derHex);
		return n === void 0 || r === void 0 ? !1 : compareDistinguishedNames(n, r);
	}
	return compareOpaqueGeneralNames(e, t);
}
function compareSrvNames(e, t) {
	let n = parsePresentedSrvName(e), r = parsePresentedSrvName(t);
	return n === void 0 || r === void 0 ? e === t : n.service === r.service && n.name === r.name;
}
/** Encoding equality for the GeneralName alternatives carried as DER or an OID. */
function compareOpaqueGeneralNames(e, t) {
	return e.type === "otherName" && t.type === "otherName" ? e.typeId === t.typeId && bytesEqual(e.value, t.value) : e.type === "upn" && t.type === "upn" ? e.value === t.value : e.type === "krb5PrincipalName" && t.type === "krb5PrincipalName" ? e.realm === t.realm && e.nameType === t.nameType && e.nameString.length === t.nameString.length && e.nameString.every((e, n) => e === t.nameString[n]) : e.type === "x400Address" && t.type === "x400Address" || e.type === "ediPartyName" && t.type === "ediPartyName" ? bytesEqual(e.value, t.value) : e.type === "registeredID" && t.type === "registeredID" ? e.value === t.value : e.type === "unknown" && t.type === "unknown" && e.tag === t.tag && bytesEqual(e.value, t.value);
}
/** RFC 5280 §7.5: rfc822Name local-part is case-sensitive, the host-part case-insensitive. */
function compareRfc822Names(e, t) {
	let n = e.lastIndexOf("@"), r = t.lastIndexOf("@");
	return n < 0 || r < 0 ? e.toLowerCase() === t.toLowerCase() : e.slice(0, n) === t.slice(0, r) && e.slice(n + 1).toLowerCase() === t.slice(r + 1).toLowerCase();
}
/** RFC 5280 §7.4: URIs compare only after syntax-based and scheme-based normalization. */
function compareUniformResourceIdentifiers(e, t) {
	if (e === t) return !0;
	let n = normalizeUriForComparison(e);
	return n !== void 0 && n === normalizeUriForComparison(t);
}
/**
* The schemes RFC 5280 §7.4 step 5 requires implementations to recognise, with
* the default port that scheme-based normalization elides. `ldaps` is included
* as the TLS form of the mandatory `ldap` scheme.
*/
const _ = /* @__PURE__ */ new Map([
	["ftp", "21"],
	["http", "80"],
	["https", "443"],
	["ldap", "389"],
	["ldaps", "636"]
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
function normalizeUriForComparison(e) {
	let t;
	try {
		t = new URL(e);
	} catch {
		return;
	}
	if (t.hostname !== "") {
		let e = normalizeUriHost(t.hostname);
		if (e === void 0) return;
		t.hostname = e;
	}
	return t.port === _.get(t.protocol.slice(0, -1)) && (t.port = ""), normalizePercentEncoding(t.href);
}
/**
* Reparses a host under a special scheme so the URL parser applies IDNA and
* lowercasing to it, which it skips for opaque hosts.
*
* @returns `undefined` when the host does not survive the round trip intact.
*/
function normalizeUriHost(e) {
	try {
		let t = new URL(`https://${decodeHostPercentEncoding(e)}`);
		return t.href === `https://${t.hostname}/` ? t.hostname : void 0;
	} catch {
		return;
	}
}
/** Recovers the Unicode host an opaque-host URI carries as percent-encoded UTF-8. */
function decodeHostPercentEncoding(e) {
	try {
		return decodeURIComponent(e);
	} catch {
		return e;
	}
}
const v = /%[0-9A-Fa-f]{2}/g;
/** RFC 3986 §6.2.2.2: unreserved triplets decode, every other triplet uppercases. */
function normalizePercentEncoding(e) {
	return e.replace(v, (e) => {
		let t = Number.parseInt(e.slice(1), 16);
		return isUnreservedUriCharacter(t) ? String.fromCharCode(t) : e.toUpperCase();
	});
}
/** RFC 3986 §2.3 unreserved set: `ALPHA / DIGIT / "-" / "." / "_" / "~"`. */
function isUnreservedUriCharacter(e) {
	return e >= 65 && e <= 90 || e >= 97 && e <= 122 || e >= 48 && e <= 57 || e === 45 || e === 46 || e === 95 || e === 126;
}
/**
* Re-parses a hex-encoded DER Name into a {@linkcode ParsedName}. Returns
* `undefined` on malformed input and throws a decode refusal.
*/
function parseDerHexName(t) {
	try {
		let n = hexToBytes(t), r = readRootElement(n, { maxDepth: 64 }), a = unwrapDirectoryNameElement(n, r);
		return a.tag === 48 ? readName(n, a, readIssuerAttribute) : void 0;
	} catch (e) {
		rethrowDecodeRefusal(e, n);
		return;
	}
}
/** The failure for a decode refusal a directoryName comparison threw. */
function crlNameRefusalFailure(e) {
	let t = decodeRefusalOf(e, n);
	if (t === void 0) throw e;
	return checkCertificateRevocationAgainstCrlFailureResult(t.code, t.message);
}
/** Semantic comparison of a GeneralName directoryName `derHex` against a {@linkcode ParsedName}. */
function directoryNameDerHexMatchesParsedName(e, t) {
	let n = parseDerHexName(e);
	return n !== void 0 && compareDistinguishedNames(n, t);
}
// ../../dist/revocation/crl/reasons.js
/** RFC 5280 §5.3.1 CRLReason integer codes, keyed by reason name. */
const e$1 = {
	unspecified: 0,
	keyCompromise: 1,
	cACompromise: 2,
	affiliationChanged: 3,
	superseded: 4,
	cessationOfOperation: 5,
	certificateHold: 6,
	removeFromCRL: 8,
	privilegeWithdrawn: 9,
	aACompromise: 10
};
/**
* Maps an integer CRLReason code to its {@linkcode RevocationReason} name, or to
* an {@linkcode UnrecognizedRevocationReason} carrying a code outside RFC 5280
* §5.3.1. Returns `undefined` only when `code` is `undefined`.
*/
function revocationReasonFromCode(e) {
	return e === void 0 ? void 0 : parsedRevocationReason(e);
}
function parsedRevocationReason(e) {
	switch (e) {
		case 0n: return "unspecified";
		case 1n: return "keyCompromise";
		case 2n: return "cACompromise";
		case 3n: return "affiliationChanged";
		case 4n: return "superseded";
		case 5n: return "cessationOfOperation";
		case 6n: return "certificateHold";
		case 8n: return "removeFromCRL";
		case 9n: return "privilegeWithdrawn";
		case 10n: return "aACompromise";
		default: return {
			type: "unrecognized",
			code: e
		};
	}
}
// ../../dist/revocation/crl/read.js
/**
* Read signed CRL fields, revoked entries and extensions while retaining their original DER.
*
* @module
*/
/**
* Throwing core for {@linkcode parseCertificateRevocationListDer}.
*
* Does not verify the signature — call {@linkcode verifyCertificateRevocationListSignature} or
* {@linkcode validateCertificateRevocationList} for that.
*/
function parseCertificateRevocationListDerOrThrow(e) {
	let t = readSequenceChildren(e, { maxDepth: 64 });
	if (t.length !== 3) throw Error("Malformed CRL");
	let n = requireElement(t[0], "TBSCertList"), r = requireElement(t[1], "signatureAlgorithm"), i = requireElement(t[2], "signatureValue"), a = parseSignedCrlFields(e.slice(n.start - n.headerLength, n.end)), o = parseAlgorithmIdentifier(e, r);
	return assertMatchingCrlSignatureAlgorithms(a.signature, o), {
		der: new Uint8Array(e),
		version: a.version,
		tbsCertListDer: e.slice(n.start - n.headerLength, n.end),
		...signatureBits(i),
		issuer: a.issuer,
		thisUpdate: a.thisUpdate,
		...a.nextUpdate === void 0 ? {} : { nextUpdate: a.nextUpdate },
		signatureAlgorithmOid: o.oid,
		signatureAlgorithmName: describeSignatureAlgorithm(o.oid, o.parametersDer),
		...o.parametersDer === void 0 ? {} : { signatureAlgorithmParametersDer: o.parametersDer },
		...a.authorityKeyIdentifier === void 0 ? {} : { authorityKeyIdentifier: a.authorityKeyIdentifier },
		...a.crlNumber === void 0 ? {} : { crlNumber: a.crlNumber },
		...a.baseCrlNumber === void 0 ? {} : { baseCrlNumber: a.baseCrlNumber },
		...a.issuingDistributionPoint === void 0 ? {} : { issuingDistributionPoint: a.issuingDistributionPoint },
		...a.freshestCrlDistributionPoints === void 0 ? {} : { freshestCrlDistributionPoints: a.freshestCrlDistributionPoints },
		revokedCertificates: a.revokedCertificates
	};
}
/**
* Decodes a PEM-encoded X.509 CRL (`-----BEGIN X509 CRL-----`).
*
* @example
* ```ts
* import { parseCertificateRevocationListPemOrThrow } from 'micro509';
*
* const crl = parseCertificateRevocationListPemOrThrow(pemString); // throws if malformed
* console.log(crl.issuer.values.commonName, crl.revokedCertificates.length);
* ```
*/
function parseCertificateRevocationListPemOrThrow(e) {
	return parseCertificateRevocationListDerOrThrow(pemDecodeOrThrow("X509 CRL", e));
}
/**
* Decodes a DER-encoded X.509 CRL into a structured {@linkcode ParsedCertificateRevocationList}.
*
* Returns a typed failure (`code: 'malformed'`) on malformed input. For the
* throwing form use {@linkcode parseCertificateRevocationListDerOrThrow}.
* Does not verify the signature — call {@linkcode verifyCertificateRevocationListSignature} or
* {@linkcode validateCertificateRevocationList} for that.
*/
function parseCertificateRevocationListDer(e) {
	try {
		return successResult(parseCertificateRevocationListDerOrThrow(e));
	} catch (e) {
		return rethrowIfInvariant(e), decodeFailureResult(e, n, "Malformed CRL");
	}
}
/**
* Decodes a PEM-encoded X.509 CRL (`-----BEGIN X509 CRL-----`).
*
* Returns a typed failure (`code: 'malformed'`) on malformed input. For the
* throwing form use {@linkcode parseCertificateRevocationListPemOrThrow}.
*/
function parseCertificateRevocationListPem(e) {
	try {
		return successResult(parseCertificateRevocationListPemOrThrow(e));
	} catch (e) {
		return rethrowIfInvariant(e), decodeFailureResult(e, n, "Malformed CRL");
	}
}
/** Decodes per-entry CRL extensions (reasonCode, invalidityDate, certificateIssuer). */
function parseRevokedCertificateExtensions(e, t) {
	if (e === void 0 || t === void 0) return {};
	let r = {}, i = /* @__PURE__ */ new Set();
	for (let a of childrenOf(e, t)) {
		let { oid: t, critical: n, value: o } = readCrlExtension(e, a, i, "revoked certificate extension");
		if (n && !isSupportedRevokedCertificateExtensionOid(t)) throw Error(`Unsupported critical revoked certificate extension OID: ${t}`);
		applyRevokedCertificateExtensionValue(t, o, n, r);
	}
	return {
		...r.reasonCode === void 0 ? {} : { reasonCode: r.reasonCode },
		...r.invalidityDate === void 0 ? {} : { invalidityDate: r.invalidityDate },
		...r.certificateIssuer === void 0 ? {} : { certificateIssuer: r.certificateIssuer }
	};
}
/** Both CRLs and their entries reject duplicate OIDs before decoding the critical flag. */
function readCrlExtension(e, t, n, i) {
	let { oid: a, flag: o, value: s } = readExtensionEnvelope(e, t, i);
	if (n.has(a)) throw Error(`Duplicate ${i} OID: ${a}`);
	n.add(a);
	let c = o !== void 0 && decodeBoolean(o.value);
	if (s.tag !== 4) throw Error(i === "CRL extension" ? "CRL extension value must use OCTET STRING" : "Revoked certificate extension value must use OCTET STRING");
	return {
		oid: a,
		critical: c,
		value: s.value
	};
}
function isSupportedRevokedCertificateExtensionOid(e) {
	return e === t$1.cRLReason || e === t$1.invalidityDate || e === t$1.certificateIssuer;
}
function applyRevokedCertificateExtensionValue(e, t, n, r) {
	if (e === t$1.cRLReason) {
		let e = readRootElement(t, { maxDepth: 64 });
		if (e.tag !== 10) throw Error("cRLReason must use ENUMERATED");
		let i = parsedRevocationReason(decodeNonNegativeIntegerBigInt(e.value, "cRLReason"));
		if (n && typeof i != "string") throw Error(`Critical cRLReason holds unrecognized reason code ${String(i.code)}`);
		r.reasonCode = i;
	}
	if (e === t$1.invalidityDate && (r.invalidityDate = parseTime(readRootElement(t, { maxDepth: 64 }))), e === t$1.certificateIssuer) {
		let e = readRootElement(t, { maxDepth: 64 });
		if (e.tag !== 48) throw Error("certificateIssuer must use SEQUENCE");
		r.certificateIssuer = parseGeneralNames(t, e);
	}
}
/** Decodes the IssuingDistributionPoint extension from its OCTET STRING content. */
function parseIssuingDistributionPoint(e) {
	let t = readRootElement(e, { maxDepth: 64 }), r = {};
	for (let i of childrenOf(e, t)) parseIssuingDistributionPointField(e, i, r);
	return {
		...r.distributionPoint === void 0 ? {} : { distributionPoint: r.distributionPoint },
		...r.onlySomeReasons === void 0 ? {} : { onlySomeReasons: r.onlySomeReasons },
		...r.indirectCrl === void 0 ? {} : { indirectCrl: r.indirectCrl },
		...parseIssuingDistributionPointScope(r)
	};
}
/** RFC 5280 §5.2.5: at most one `onlyContains*` flag may be TRUE. */
function parseIssuingDistributionPointScope(e) {
	let t = e.onlyContainsUserCerts, n = e.onlyContainsCACerts, r = e.onlyContainsAttributeCerts;
	if (t === !0) {
		if (n === !0 || r === !0) throw Error(j);
		return {
			onlyContainsUserCerts: !0,
			...unselectedScopeFlags({
				caCerts: n,
				attributeCerts: r
			})
		};
	}
	if (n === !0) {
		if (r === !0) throw Error(j);
		return {
			onlyContainsCACerts: !0,
			...unselectedScopeFlags({
				userCerts: t,
				attributeCerts: r
			})
		};
	}
	return r === !0 ? {
		onlyContainsAttributeCerts: !0,
		...unselectedScopeFlags({
			userCerts: t,
			caCerts: n
		})
	} : unselectedScopeFlags({
		userCerts: t,
		caCerts: n,
		attributeCerts: r
	});
}
/** Keeps the explicit-FALSE flags the encoding carried, omitting the ones it left out. */
function unselectedScopeFlags(e) {
	return {
		...e.userCerts === void 0 ? {} : { onlyContainsUserCerts: e.userCerts },
		...e.caCerts === void 0 ? {} : { onlyContainsCACerts: e.caCerts },
		...e.attributeCerts === void 0 ? {} : { onlyContainsAttributeCerts: e.attributeCerts }
	};
}
const j = "IssuingDistributionPoint scope booleans are mutually exclusive";
function parseIssuingDistributionPointField(e, t, n) {
	switch (t.tag) {
		case 160:
			if (n.distributionPoint !== void 0) throw Error("IssuingDistributionPoint distributionPoint must not repeat");
			n.distributionPoint = parseDistributionPointName(e, t, readRelativeDistinguishedName);
			return;
		case 129:
			n.onlyContainsUserCerts = parseUniqueIssuingDistributionPointBoolean(n.onlyContainsUserCerts, t, "onlyContainsUserCerts");
			return;
		case 130:
			n.onlyContainsCACerts = parseUniqueIssuingDistributionPointBoolean(n.onlyContainsCACerts, t, "onlyContainsCACerts");
			return;
		case 131:
			if (n.onlySomeReasons !== void 0) throw Error("IssuingDistributionPoint onlySomeReasons must not repeat");
			n.onlySomeReasons = parseDistributionPointReasonFlagsContent(t.value);
			return;
		case 132:
			n.indirectCrl = parseUniqueIssuingDistributionPointBoolean(n.indirectCrl, t, "indirectCrl");
			return;
		case 133:
			n.onlyContainsAttributeCerts = parseUniqueIssuingDistributionPointBoolean(n.onlyContainsAttributeCerts, t, "onlyContainsAttributeCerts");
			return;
		default: throw Error(`Unsupported IssuingDistributionPoint field tag: ${String(t.tag)}`);
	}
}
function parseUniqueIssuingDistributionPointBoolean(e, t, n) {
	if (e !== void 0) throw Error(`IssuingDistributionPoint ${n} must not repeat`);
	return decodeBoolean(t.value);
}
/** Decodes a SEQUENCE OF DistributionPoint from DER. */
function parseDistributionPoints(e) {
	let t = readRootElement(e, { maxDepth: 64 });
	if (t.tag !== 48) throw Error("DistributionPoints must use SEQUENCE");
	let r = childrenOf(e, t);
	if (r.length === 0) throw Error("DistributionPoints must not be empty");
	return r.map((t) => parseDistributionPoint(e, t, readRelativeDistinguishedName));
}
/** RFC 5280 §5.2.3: a received CRLNumber of any length, since verifiers MUST handle up to 20 octets. */
function decodeCrlNumber(e) {
	let t = readRootElement(e, { maxDepth: 64 });
	if (t.tag !== 2) throw Error("CRLNumber must be an INTEGER");
	return decodeIntegerMagnitude(t.value, "CRLNumber"), BigInt(`0x${toHex(t.value)}`);
}
/** Extracts the keyIdentifier field from an AuthorityKeyIdentifier extension value. */
function parseAuthorityKeyIdentifier(e) {
	let t = readRootElement(e, {
		maxDepth: 64,
		allowOpaqueConstructedTags: [161, 162]
	});
	if (t.tag !== 48) throw Error("authorityKeyIdentifier must use SEQUENCE");
	return readAuthorityKeyIdentifierFields(e, childrenOf(e, t), parseGeneralNames).keyIdentifier;
}
/** RFC 5280 §5.1.1.2: signatureAlgorithm MUST equal the tbsCertList signature field. */
function assertMatchingCrlSignatureAlgorithms(e, t) {
	if (e.oid !== t.oid || !optionalBytesEqual(e.parametersDer, t.parametersDer)) throw Error("CRL signatureAlgorithm must match TBSCertList signature");
}
/** Extracts the algorithm OID from an AlgorithmIdentifier SEQUENCE. */
function parseAlgorithmIdentifier(r, i) {
	let a = childrenOf(r, i);
	return encodedAlgorithmIdentifier(r, decodeAlgorithmFields(a, "algorithm OID"));
}
/**
* Parses PEM, DER, or an already-parsed CRL's `der`, so every decoded field
* comes from the signed bytes.
*
* @internal
*/
function normalizeCrl(e) {
	if (typeof e == "string") return parseCertificateRevocationListPemOrThrow(e);
	if (e instanceof Uint8Array) return parseCertificateRevocationListDerOrThrow(new Uint8Array(e));
	if (hasReparseableCrlShape(e)) return parseCertificateRevocationListDerOrThrow(new Uint8Array(e.der));
	throw Error("certificate revocation list input is malformed");
}
function parseSignedCrlFields(e) {
	let t = readRootElement(e, { maxDepth: 64 }), r = childrenOf(e, t), i = parseCrlVersionField(r), a = i.version, o = requireElement(r[i.nextIndex], "signature"), l = i.nextIndex + 1, u = requireElement(r[l], "issuer"), d = requireElement(r[l + 1], "thisUpdate"), p = l + 2, m = r[p], h = m !== void 0 && (m.tag === 23 || m.tag === 24) ? parseTime(m) : void 0;
	h !== void 0 && (p += 1);
	let g = r[p], _ = g?.tag === 48 ? parseRevokedCertificates(e, g, a) : [];
	g?.tag === 48 && (p += 1);
	let v = parseCrlExtensionFields(e, r[p], a);
	return {
		version: a,
		signature: parseAlgorithmIdentifier(e, o),
		issuer: readName(e, u, readIssuerAttribute),
		thisUpdate: parseTime(d),
		...h === void 0 ? {} : { nextUpdate: h },
		...v.authorityKeyIdentifier === void 0 ? {} : { authorityKeyIdentifier: v.authorityKeyIdentifier },
		...v.crlNumber === void 0 ? {} : { crlNumber: v.crlNumber },
		...v.baseCrlNumber === void 0 ? {} : { baseCrlNumber: v.baseCrlNumber },
		...v.issuingDistributionPoint === void 0 ? {} : { issuingDistributionPoint: v.issuingDistributionPoint },
		...v.freshestCrlDistributionPoints === void 0 ? {} : { freshestCrlDistributionPoints: v.freshestCrlDistributionPoints },
		revokedCertificates: _
	};
}
function parseCrlVersionField(e) {
	let t = e[0];
	if (t !== void 0 && t.tag !== 2 && t.tag !== 48) throw Error("version must use INTEGER");
	if (t?.tag !== 2) return {
		version: 1,
		nextIndex: 0
	};
	let n = decodeIntegerNumber(t.value) + 1;
	if (n !== 2) throw Error(`Unsupported CRL version: ${String(n)}`);
	return {
		version: n,
		nextIndex: 1
	};
}
function parseRevokedCertificates(e, t, r) {
	return childrenOf(e, t).map((t) => parseRevokedCertificateEntry(e, t, r));
}
function parseRevokedCertificateEntry(e, t, n) {
	let r = e.slice(t.start - t.headerLength, t.end), i = readSequenceChildren(r), a = requireElement(i[0], "revoked serialNumber");
	if (a.tag !== 2) throw Error("revoked serialNumber must use INTEGER");
	let o = i[2];
	if (o !== void 0 && n !== 2) throw Error("revoked certificate extensions require CRL version 2");
	let l = parseRevokedCertificateExtensions(r, o);
	return {
		serialNumberHex: toHex(a.value),
		revocationDate: parseTime(requireElement(i[1], "revocationDate")),
		...l.reasonCode === void 0 ? {} : { reasonCode: l.reasonCode },
		...l.invalidityDate === void 0 ? {} : { invalidityDate: l.invalidityDate },
		...l.certificateIssuer === void 0 ? {} : { certificateIssuer: l.certificateIssuer }
	};
}
function parseCrlExtensionFields(e, t, r) {
	if (t?.tag !== 160) return {};
	if (r !== 2) throw Error("CRL extensions require version 2");
	let i = {}, a = /* @__PURE__ */ new Set(), o = requireElement(childrenOf(e, t)[0], "crl extensions");
	for (let t of childrenOf(e, o)) {
		let { oid: n, critical: r, value: o } = readCrlExtension(e, t, a, "CRL extension");
		if (r && !isSupportedCrlExtensionOid(n)) throw Error(`Unsupported critical CRL extension OID: ${n}`);
		applyParsedCrlExtensionField(n, o, i);
	}
	return i;
}
function isSupportedCrlExtensionOid(e) {
	return e === t$1.authorityKeyIdentifier || e === t$1.cRLNumber || e === t$1.deltaCRLIndicator || e === t$1.issuingDistributionPoint || e === t$1.freshestCRL;
}
function applyParsedCrlExtensionField(e, t, n) {
	if (e === t$1.authorityKeyIdentifier) {
		let e = parseAuthorityKeyIdentifier(t);
		e !== void 0 && (n.authorityKeyIdentifier = e);
	}
	e === t$1.cRLNumber && (n.crlNumber = decodeCrlNumber(t)), e === t$1.deltaCRLIndicator && (n.baseCrlNumber = decodeCrlNumber(t)), e === t$1.issuingDistributionPoint && (n.issuingDistributionPoint = parseIssuingDistributionPoint(t)), e === t$1.freshestCRL && (n.freshestCrlDistributionPoints = parseDistributionPoints(t));
}
function hasReparseableCrlShape(e) {
	return "der" in e && e.der instanceof Uint8Array;
}
// ../../dist/revocation/options.js
/**
* Validate maximum CRL age and clock skew at revocation and verification boundaries.
*
* @module
*/
function assertCrlMaxAge(e) {
	if (e !== void 0 && (!Number.isFinite(e) || e < 0)) throw RangeError(`Invalid maxAgeMs: must be a non-negative number, got ${e}`);
}
function assertClockSkew(e) {
	if (e !== void 0 && (!Number.isFinite(e) || e < 0)) throw RangeError(`Invalid clockSkewMs: must be a non-negative number, got ${e}`);
}
// ../../dist/revocation/source.js
/** Reparse a supplied certificate's DER before relying on its signed fields. */
function normalizeCertificate(r) {
	return typeof r != "string" && hasParsedCertificateShape(r) ? parseCertificateDerOrThrow(new Uint8Array(r.der)) : parseCertificateFromSource(r);
}
// ../../dist/revocation/crl/authenticate.js
/**
* Verify CRL signatures, bind them to their issuers and evaluate freshness.
*
* @module
*/
/**
* Verifies the CRL signature against the issuer certificate's public key.
*
* Does **not** check issuer name match, key-usage, or freshness — use
* {@linkcode validateCertificateRevocationList} for full validation.
*/
async function verifyCertificateRevocationListSignature(e, n$17, a = {}) {
	let o = callerVerification(a.signatureVerifiers), l, u;
	try {
		l = typeof e == "string" ? parseCertificateRevocationListPemOrThrow(e) : parseCertificateRevocationListDerOrThrow(new Uint8Array(e)), u = parseCertificateFromSource(typeof n$17 == "string" ? n$17 : new Uint8Array(n$17));
	} catch (e) {
		let n$16 = decodeRefusalOf(e, n);
		return n$16 === void 0 ? verifyCertificateRevocationListFailureResult("malformed", "certificate revocation list or issuer certificate input is malformed") : verifyCertificateRevocationListFailureResult(n$16.code, n$16.message);
	}
	return await verifyCrlSignature(l, u, o);
}
/**
* Full CRL validation: issuer name match, authority key identifier match,
* a v3 issuer certificate's key usage must be present and assert cRLSign
* (RFC 10007 §4), signature verification, `thisUpdate`/`nextUpdate`
* freshness check (with optional clock-skew tolerance), and the optional
* `maxAgeMs` bound on `thisUpdate`. A CRL that omits `nextUpdate` fails with
* `stale_crl` unless `maxAgeMs` is set.
*/
async function validateCertificateRevocationList(e) {
	return await validateCrlWith(e, callerVerification(e.signatureVerifiers));
}
/** {@linkcode validateCertificateRevocationList} with resolved caller verification. */
async function validateCrlWith(e, t) {
	return await validateCrlBy(e, {
		kind: "certificate",
		certificate: e.issuerCertificate
	}, t);
}
/** {@linkcode validateCertificateRevocationList} for a CRL that `authority` signs. */
async function validateCrlBy(e, t, n) {
	assertCrlMaxAge(e.maxAgeMs), assertClockSkew(e.clockSkewMs);
	let r = await authenticateCrl(e.crl, t, n);
	if (!r.ok) return r;
	let i = crlFreshnessFailure(r.value, e.at ?? /* @__PURE__ */ new Date(), e.clockSkewMs ?? 0, e.maxAgeMs);
	return i === void 0 ? r : validateCertificateRevocationListFailureResult("stale_crl", i);
}
/** Verify only the signed bytes after the caller resolves the signing key. */
async function verifyCrlSignature(n$19, r, a) {
	let o;
	try {
		o = await verifySignedDataDetailed(n$19.signatureAlgorithmOid, n$19.signatureAlgorithmParametersDer, r.publicKeyAlgorithmOid, r.publicKeyParametersOid, r.subjectPublicKeyInfoDer, n$19.signatureValue, n$19.signatureValueUnusedBits, n$19.tbsCertListDer, a);
	} catch (e) {
		let n$18 = decodeRefusalOf(e, n);
		return n$18 === void 0 ? verifyCertificateRevocationListFailureResult("signature_invalid", "certificate revocation list signature verification failed") : verifyCertificateRevocationListFailureResult(n$18.code, n$18.message);
	}
	return o.ok ? o.valid ? {
		ok: !0,
		value: n$19
	} : verifyCertificateRevocationListFailureResult("signature_invalid", "certificate revocation list signature does not verify") : o.code === "verification_error" ? verifyCertificateRevocationListFailureResult("signature_invalid", "certificate revocation list signature verification failed") : verifyCertificateRevocationListFailureResult("signature_invalid", "certificate revocation list signature uses unsupported algorithm parameters");
}
/**
* Verifies the issuer binding, cRLSign permission and signature of `crl`
* against `authority`, without freshness checks. A trust anchor carries no
* certificate, so the RFC 10007 §4 key usage check applies to certificates only.
*
* @internal
*/
async function authenticateCrl(e, r, a = _$1) {
	let s;
	try {
		s = normalizeCrl(e);
	} catch (e) {
		let n$20 = decodeRefusalOf(e, n);
		return n$20 === void 0 ? validateCertificateRevocationListFailureResult("malformed", "certificate revocation list signed content is malformed") : validateCertificateRevocationListFailureResult(n$20.code, n$20.message);
	}
	let c = resolveCrlSigningKey(r);
	if (!c.ok) return c;
	let { issuer: l, issuerCertificate: u } = c;
	if (!compareDistinguishedNames(s.issuer, l.subject)) return validateCertificateRevocationListFailureResult("issuer_mismatch", "CRL issuer name does not match certificate subject");
	if (s.authorityKeyIdentifier !== void 0 && l.subjectKeyIdentifier !== void 0 && s.authorityKeyIdentifier !== l.subjectKeyIdentifier) return validateCertificateRevocationListFailureResult("issuer_mismatch", "CRL authority key identifier does not match issuer subject key identifier");
	let d = u === void 0 ? void 0 : crlSignFailure(u);
	return d === void 0 ? await verifyCrlSignature(s, l, a) : d;
}
/** The signing key `authority` names, with its certificate when it has one. */
function resolveCrlSigningKey(e) {
	if (e.kind === "trust_anchor") return {
		ok: !0,
		issuer: e.trustAnchor,
		issuerCertificate: void 0
	};
	try {
		let t = normalizeCertificate(e.certificate);
		return {
			ok: !0,
			issuer: t,
			issuerCertificate: t
		};
	} catch (e) {
		let n$21 = decodeRefusalOf(e, n);
		return n$21 === void 0 ? validateCertificateRevocationListFailureResult("malformed", "issuer certificate input is malformed") : validateCertificateRevocationListFailureResult(n$21.code, n$21.message);
	}
}
/** RFC 10007 §4: a v3 CRL issuer certificate must carry key usage asserting cRLSign. */
function crlSignFailure(e) {
	if (e.keyUsage === void 0 && e.version === 3) return validateCertificateRevocationListFailureResult("crl_sign_not_permitted", "v3 issuer certificate has no key usage extension");
	if (e.keyUsage !== void 0 && !e.keyUsage.flags.includes("cRLSign")) return validateCertificateRevocationListFailureResult("crl_sign_not_permitted", "issuer certificate key usage does not permit CRL signing");
}
function crlFreshnessFailure(e, t, n, r) {
	if (e.thisUpdate.getTime() - n > t.getTime() || e.nextUpdate !== void 0 && e.nextUpdate.getTime() + n < t.getTime()) return "CRL is not valid at requested time";
	if (e.nextUpdate === void 0 && r === void 0) return "CRL has no nextUpdate and no maximum age is set";
	if (r !== void 0 && t.getTime() - e.thisUpdate.getTime() > r + n) return "CRL thisUpdate is older than the maximum age";
}
function deltaCrlFreshnessFailure(e, t, n, r) {
	return e.nextUpdate === void 0 ? "delta CRL has no nextUpdate" : crlFreshnessFailure(e, t, n, r);
}
/** Whether `crl` was issued by `at`, so its entries record revocations known then. */
function isIssuedCrl(e, t, n) {
	return e.thisUpdate.getTime() - n <= t.getTime();
}
/** Builds a `VerifyCertificateRevocationListSignatureFailureResult`. */
function verifyCertificateRevocationListFailureResult(e, t) {
	return failureResult(e, t);
}
/** Builds a `ValidateCertificateRevocationListFailureResult`. */
function validateCertificateRevocationListFailureResult(e, t) {
	return failureResult(e, t);
}
// ../../dist/revocation/crl/status.js
/**
* Resolve a certificate's status from a complete CRL and an optional delta CRL.
*
* @module
*/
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
async function checkCertificateRevocationAgainstCrl(e) {
	return await checkCertificateRevocationAgainstCrlWith(e, callerVerification(e.signatureVerifiers));
}
/**
* {@linkcode checkCertificateRevocationAgainstCrl} with resolved caller
* verification, which can carry the issuer's inherited key parameters.
*
* @internal
*/
async function checkCertificateRevocationAgainstCrlWith(t, r) {
	assertCrlMaxAge(t.maxAgeMs), assertClockSkew(t.clockSkewMs);
	let i;
	try {
		i = normalizeCertificate(t.certificate);
	} catch (t) {
		let r = decodeRefusalOf(t, n);
		return r === void 0 ? checkCertificateRevocationAgainstCrlFailureResult("malformed", "certificate input is malformed") : checkCertificateRevocationAgainstCrlFailureResult(r.code, r.message);
	}
	return await checkCertificateRevocationAgainstCrlBy(i, t.crl, {
		kind: "certificate",
		certificate: t.issuerCertificate
	}, t, r);
}
/**
* {@linkcode checkCertificateRevocationAgainstCrl} for a CRL that `authority`
* signs, which may be a bare trust anchor.
*
* @internal
*/
async function checkCertificateRevocationAgainstCrlBy(e, t, n, r, a) {
	let o = await authenticateCrl(t, n, a);
	if (!o.ok) return checkCertificateRevocationAgainstCrlFailureResult(o.code, o.message);
	let s = await checkRevocationAgainstAuthenticatedCrl(e, o.value, n, r, a);
	if (s.kind === "checked") return s.result;
	let l = s.kind === "delta_unresolved" ? s.complete : await checkCompleteCrlAlone(e, o.value, n, r, a);
	return s.kind === "delta_stale" ? l : irremovableCrlRevocation(e, l, r.at ?? /* @__PURE__ */ new Date()) ?? s.failure;
}
/** {@linkcode checkRevocationAgainstAuthenticatedCrl} on `completeCrl` without its delta CRL. */
async function checkCompleteCrlAlone(e, t, n, r, i) {
	let { deltaCrl: a, ...o } = r, s = await checkRevocationAgainstAuthenticatedCrl(e, t, n, o, i);
	return s.kind === "checked" ? s.result : s.failure;
}
/**
* Checks `certificate` against a complete CRL that {@linkcode authenticateCrl}
* accepted for `authority`, updated by `input.deltaCrl` when given.
*/
async function checkRevocationAgainstAuthenticatedCrl(e, t, n, i, o = callerVerification(i.signatureVerifiers)) {
	if (i.deltaCrl === void 0) {
		let n = crlFreshnessFailure(t, i.at ?? /* @__PURE__ */ new Date(), i.clockSkewMs ?? 0, i.maxAgeMs);
		if (n !== void 0) return {
			kind: "checked",
			result: staleCompleteCrlResult(e, t, checkCertificateRevocationAgainstCrlFailureResult("stale_crl", n), i)
		};
	}
	let s = await validateOptionalDeltaCrl(i, t, n, o);
	if (!s.ok) return {
		kind: "delta_rejected",
		failure: s
	};
	if (s.value !== void 0 && s.stale !== void 0) return staleDeltaCrlOutcome(e, t, s.value, s.stale, i);
	let u = s.value, d = checkCrlApplicability(e, t);
	if (!d.ok) return {
		kind: "checked",
		result: d.failure
	};
	if (u !== void 0) {
		let t = checkCrlApplicability(e, u, !0);
		if (!t.ok) return {
			kind: "delta_rejected",
			failure: t.failure
		};
	}
	let f = findRevokedCertificateEntry(e, t);
	if (!f.ok) return {
		kind: "checked",
		result: f
	};
	let p;
	if (u !== void 0) {
		let n = findRevokedCertificateEntry(e, u);
		if (!n.ok) return {
			kind: "delta_unresolved",
			failure: n,
			complete: resolveCertificateRevocationStatus(e, void 0, t, f.entry, void 0, d.coveredReasons, i.unrecognizedReasonCode ?? "revoked")
		};
		p = n.entry;
	}
	return {
		kind: "checked",
		result: resolveCertificateRevocationStatus(e, u?.thisUpdate, t, f.entry, p, d.coveredReasons, i.unrecognizedReasonCode ?? "revoked")
	};
}
/**
* `result` when it revokes `certificate` in a way no delta CRL could undo at
* `at`. RFC 5280 §5.3.1 lets removeFromCRL clear only a certificateHold entry
* or a certificate that has expired.
*/
function irremovableCrlRevocation(e, t, n) {
	return e.notAfter.getTime() >= n.getTime() && t.ok && t.value.status === "revoked" && t.value.reasonCode !== "certificateHold" ? t : void 0;
}
/**
* Authenticates an optional delta CRL and checks compatibility with its
* complete CRL. A delta CRL issued by `input.at` but not current there comes
* back with the freshness failure as `stale`.
*/
async function validateOptionalDeltaCrl(e, t, n, r) {
	if (e.deltaCrl === void 0) return { ok: !0 };
	assertCrlMaxAge(e.maxAgeMs), assertClockSkew(e.clockSkewMs);
	let a = await authenticateCrl(e.deltaCrl, n, r);
	if (!a.ok) return checkCertificateRevocationAgainstCrlFailureResult(a.code, a.message);
	let l = e.at ?? /* @__PURE__ */ new Date(), f = e.clockSkewMs ?? 0, p = deltaCrlFreshnessFailure(a.value, l, f, e.maxAgeMs);
	if (p !== void 0 && !isIssuedCrl(a.value, l, f)) return checkCertificateRevocationAgainstCrlFailureResult("stale_crl", p);
	let g;
	try {
		g = checkDeltaCrlCompatibility(t, a.value);
	} catch (e) {
		return crlNameRefusalFailure(e);
	}
	return g === void 0 ? {
		ok: !0,
		value: a.value,
		...p === void 0 ? {} : { stale: checkCertificateRevocationAgainstCrlFailureResult("stale_crl", p) }
	} : p === void 0 ? g : checkCertificateRevocationAgainstCrlFailureResult("stale_crl", p);
}
/**
* The result of `completeCrl`, which is not current at `input.at`: its
* revocation of `certificate` when no later CRL could remove it (RFC 5280
* §5.3.1, §3.3), otherwise `stale`. A CRL issued after `input.at` yields
* `stale`.
*/
function staleCompleteCrlResult(e, t, n, r) {
	let i = r.at ?? /* @__PURE__ */ new Date();
	if (!isIssuedCrl(t, i, r.clockSkewMs ?? 0) || !checkCrlApplicability(e, t).ok) return n;
	let a = findRevokedCertificateEntry(e, t);
	if (!a.ok || a.entry === void 0) return n;
	let o = revokedEntryResult(t, a.entry, r.unrecognizedReasonCode ?? "revoked");
	return o.ok ? irremovableCrlRevocation(e, o, i) ?? n : o;
}
/**
* The outcome of `deltaCrl`, which updates `completeCrl` but is not current at
* `input.at`. Its revocation of `certificate` settles the status when no later
* CRL could remove it (RFC 5280 §5.3.1). Otherwise it is `delta_stale` when it
* applies to `certificate`, and settles nothing. A delta CRL that does not
* apply is rejected with `stale`.
*/
function staleDeltaCrlOutcome(e, t, n, r, i) {
	let a = {
		kind: "delta_rejected",
		failure: r
	};
	if (!checkCrlApplicability(e, t).ok || !checkCrlApplicability(e, n, !0).ok) return a;
	let o = findRevokedCertificateEntry(e, n);
	if (!o.ok) return a;
	let s = {
		kind: "delta_stale",
		failure: r
	};
	if (o.entry === void 0 || o.entry.reasonCode === "removeFromCRL") return s;
	let c = revokedEntryResult(t, o.entry, i.unrecognizedReasonCode ?? "revoked");
	return c.ok && irremovableCrlRevocation(e, c, i.at ?? /* @__PURE__ */ new Date()) === void 0 ? s : {
		kind: "checked",
		result: c
	};
}
/** Wraps a success value into a `CheckCertificateRevocationAgainstCrlResult`. */
function checkCertificateRevocationAgainstCrlSuccess(e) {
	return {
		ok: !0,
		value: e
	};
}
/**
* Quick serial-number lookup — returns `true` if the serial appears in the
* CRL's revoked entries. Does **not** validate the CRL or check applicability.
*/
function isCertificateRevoked(e, n) {
	let r = typeof e == "string" ? e.toLowerCase() : toHex(e);
	return n.revokedCertificates.some((e) => e.serialNumberHex.toLowerCase() === r);
}
/** Searches CRL entries for the certificate's serial, respecting indirect-CRL issuer overrides. */
function findRevokedCertificateEntry(e, t) {
	try {
		return lookupRevokedCertificateEntry(e, t);
	} catch (e) {
		return crlNameRefusalFailure(e);
	}
}
function lookupRevokedCertificateEntry(e, t) {
	let n = e.serialNumberHex.toLowerCase(), r, i = !1, a;
	for (let o of t.revokedCertificates) {
		if (o.certificateIssuer !== void 0 && (r = o.certificateIssuer), o.serialNumberHex.toLowerCase() !== n) continue;
		let s = matchesRevokedEntryIssuer(e, t, r);
		if (s === "match") {
			if (a !== void 0) return checkCertificateRevocationAgainstCrlFailureResult("signature_invalid", "CRL contains multiple revoked entries for certificate");
			a = o;
		} else s === "unsupported" && (i = !0);
	}
	return a === void 0 ? i ? nonApplicable("unsupported_indirect_crl", "indirect CRL entry certificateIssuer must include a directoryName") : { ok: !0 } : {
		ok: !0,
		entry: a
	};
}
/** Determines whether a revoked entry's effective issuer matches the certificate's issuer. */
function matchesRevokedEntryIssuer(e, t, n) {
	if (n === void 0) return compareDistinguishedNames(e.issuer, t.issuer) ? "match" : "mismatch";
	let r = !1;
	for (let t of n) if (t.type === "directoryName") {
		if (directoryNameDerHexMatchesParsedName(t.derHex, e.issuer)) return "match";
	} else r = !0;
	return r ? "unsupported" : "mismatch";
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
function resolveCertificateRevocationStatus(e, t, n, r, i, a, o) {
	if (i !== void 0) {
		if (i.reasonCode === "removeFromCRL") {
			if (r?.reasonCode === "certificateHold" || t !== void 0 && e.notAfter.getTime() < t.getTime()) return checkCertificateRevocationAgainstCrlSuccess({
				status: "good",
				crl: n,
				coveredReasons: a
			});
		} else return revokedEntryResult(n, i, o);
	}
	return r === void 0 ? checkCertificateRevocationAgainstCrlSuccess({
		status: "good",
		crl: n,
		coveredReasons: a
	}) : revokedEntryResult(n, r, o);
}
function revokedEntryResult(e, t, n) {
	return n === "reject" && typeof t.reasonCode == "object" ? checkCertificateRevocationAgainstCrlFailureResult("reason_code_unrecognized", `CRL entry carries unrecognized reason code ${String(t.reasonCode.code)}`) : checkCertificateRevocationAgainstCrlSuccess({
		status: "revoked",
		crl: e,
		revocationDate: t.revocationDate,
		...t.reasonCode === void 0 ? {} : { reasonCode: t.reasonCode }
	});
}
// ../../dist/revocation/crl/delta.js
/**
* Rank applicable deltas and resolve their effects under per-base and shared attempt limits.
*
* @module
*/
/**
* A key equal for two CRLs exactly when their signed content and signature
* are equal.
*
* @internal
*/
function signedCrlKey(t) {
	return [
		t.signatureAlgorithmOid,
		toHex(t.signatureAlgorithmParametersDer ?? /* @__PURE__ */ new Uint8Array()),
		toHex(t.signatureValue),
		t.signatureValueUnusedBits,
		toHex(t.tbsCertListDer)
	].join(":");
}
/**
* `crls` with each signed content and signature kept once.
*
* @internal
*/
function distinctSignedCrls(e) {
	let t = /* @__PURE__ */ new Set();
	return e.filter((e) => {
		let n = signedCrlKey(e);
		return !t.has(n) && (t.add(n), !0);
	});
}
/**
* Every delta CRL that can update `baseCrl` and was issued by `at`, newest
* first. A delta CRL that is no longer current still settles a revocation no
* later CRL could remove (RFC 5280 §5.3.1), so currency does not move it
* behind older ones.
*/
function rankApplicableDeltaCrls(e, t, n, r) {
	return t.filter((t) => isCompatibleDeltaCrl(e, t) && isIssuedCrl(t, n, r)).sort(compareDeltaCrlRecency);
}
/** Whether {@linkcode checkDeltaCrlCompatibility} accepts `deltaCrl` for `completeCrl`. */
function isCompatibleDeltaCrl(e, n) {
	try {
		return checkDeltaCrlCompatibility(e, n) === void 0;
	} catch (e) {
		return rethrowIfInvariant(e), !1;
	}
}
/**
* Orders delta CRLs newest first by `thisUpdate`, the key RFC 5280 §5.2.4
* names for the most current one, then by CRL number.
*/
function compareDeltaCrlRecency(e, t) {
	let n = t.thisUpdate.getTime() - e.thisUpdate.getTime();
	if (n !== 0) return n;
	let r = e.crlNumber ?? 0n, i = t.crlNumber ?? 0n;
	return r === i ? 0 : r < i ? 1 : -1;
}
/**
* Whether `newer` supersedes `older` by both its `thisUpdate` and its CRL
* number (RFC 5280 §5.2.3, §5.1.2.4). RFC 5280 leaves a pair whose keys
* disagree unspecified, and micro509 ranks such a pair alike.
*/
function supersedesDeltaCrl(e, t) {
	return e.thisUpdate.getTime() > t.thisUpdate.getTime() && e.crlNumber !== void 0 && t.crlNumber !== void 0 && e.crlNumber > t.crlNumber;
}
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
async function checkCertificateRevocationAgainstCrlsBy(e, t, r, i, s, u, d = []) {
	let f = await authenticateCrl(t, i, u);
	if (!f.ok) return {
		kind: "checked",
		result: checkCertificateRevocationAgainstCrlFailureResult(f.code, f.message)
	};
	let p = s.at ?? /* @__PURE__ */ new Date(), m = checkCrlApplicability(e, f.value).ok ? rankApplicableDeltaCrls(f.value, r, p, s.clockSkewMs ?? 0) : [], h = {
		attempts: 0,
		unread: []
	};
	for (let [t, n] of m.entries()) {
		if (!spendDeltaCrlAttempt(h, d)) {
			h.unread = m.slice(t);
			break;
		}
		if (recordDeltaCrlOutcome(h, e, n, await checkRevocationAgainstAuthenticatedCrl(e, f.value, i, {
			...s,
			deltaCrl: n
		}, u), p), h.result !== void 0) return h.result;
	}
	let g = s.unreadSupersededDeltaCrls === "ignore" ? h.unread.some((e) => mayChangeSettledStatus(h, e, p, s)) : h.unread.length > 0;
	if (!g && h.good !== void 0) return h.good;
	let _ = await checkRevocationAgainstAuthenticatedCrl(e, f.value, i, s, u), v = _.kind === "checked" ? _.result : _.failure;
	return g ? settledOrUnsettled(irremovableCrlRevocation(e, v, p), "retry_limit") : {
		kind: "checked",
		result: v
	};
}
/**
* Whether reading the unread `deltaCrl` could change the status `search`
* reached by more than an older entry its newer delta CRLs omit. After a good
* status, only a delta CRL that the one settling it supersedes cannot.
* Otherwise only one that is not current and that a delta CRL examined
* supersedes cannot, since a current one settles the status.
*/
function mayChangeSettledStatus(e, t, n, i) {
	return e.good === void 0 ? deltaCrlFreshnessFailure(t, n, i.clockSkewMs ?? 0, i.maxAgeMs) === void 0 || e.newest === void 0 || !supersedesDeltaCrl(e.newest, t) : !supersedesDeltaCrl(e.good.deltaCrl, t);
}
/** Spends one delta CRL check from the per-base limit and every budget, or none when any is spent. */
function spendDeltaCrlAttempt(e, t) {
	if (e.attempts >= 4 || t.some((e) => e.remaining <= 0)) return !1;
	e.attempts += 1;
	for (let e of t) --e.remaining;
	return !0;
}
/**
* Folds the outcome of `deltaCrl` into `search`. A delta CRL that the one
* settling the status as good supersedes only adds what
* {@linkcode olderDeltaRevocation} finds. Any other settles like the first,
* so two delta CRLs ranked alike that disagree yield the stricter result.
*/
function recordDeltaCrlOutcome(e, t, n, r, i) {
	r.kind !== "delta_rejected" && (e.newest ??= n, e.good !== void 0 && supersedesDeltaCrl(e.good.deltaCrl, n) ? e.result = olderDeltaRevocation(t, n, r, i) : r.kind === "checked" ? isGoodResult(r.result) ? e.good ??= {
		kind: "checked",
		result: r.result,
		deltaCrl: n
	} : e.result = {
		kind: "checked",
		result: r.result,
		deltaCrl: n
	} : r.kind === "delta_unresolved" && (e.result = settledOrUnsettled(irremovableCrlRevocation(t, r.complete, i), "delta_unusable")));
}
function isGoodResult(e) {
	return e.ok && e.value.status === "good";
}
/**
* What an older delta CRL changes after a newer one settled the status as
* good: a revocation no later CRL may drop (RFC 5280 §5.3.1, §3.3), a
* failure such as an entry `unrecognizedReasonCode: 'reject'` refuses, or
* entries that cannot settle the status. A newer delta CRL that omits such an
* entry contradicts its issuer.
*/
function olderDeltaRevocation(e, t, n, r) {
	if (n.kind === "delta_unresolved") return settledOrUnsettled(irremovableCrlRevocation(e, n.complete, r), "delta_unusable");
	if (n.kind !== "checked") return;
	if (!n.result.ok) return {
		kind: "checked",
		result: n.result,
		deltaCrl: t
	};
	let i = irremovableCrlRevocation(e, n.result, r);
	return i === void 0 ? void 0 : {
		kind: "checked",
		result: i,
		deltaCrl: t
	};
}
function settledOrUnsettled(e, t) {
	return e === void 0 ? {
		kind: "unsettled",
		reason: t
	} : {
		kind: "checked",
		result: e
	};
}
// ../../dist/revocation/ocsp/cert-id.js
/**
* Encode and decode CertID values and compute issuer hashes from the original key and name bytes.
*
* @module
*/
/** The name and key a CertID for `issuer` hashes (RFC 6960 §4.1.1). */
function certIdIssuerKey(e) {
	return e.kind === "certificate" ? e.certificate : {
		...e.trustAnchor,
		subject: e.certificateIssuer
	};
}
/** DER-encodes a CertID SEQUENCE (hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber). */
async function encodeOcspCertId(e, t, r) {
	let i = r === "SHA-1" ? i$1["SHA-1"].oid : i$1["SHA-256"].oid, a = await buildParsedOcspCertId(i, t, e.serialNumberHex);
	return sequence([
		sequence([objectIdentifier(i), nullValue()]),
		octetString(hexToBytes(a.issuerNameHashHex)),
		octetString(hexToBytes(a.issuerKeyHashHex)),
		integer(hexToBytes(a.serialNumberHex))
	]);
}
/** Computes issuer name/key hashes for a CertID given the hash algorithm OID and issuer certificate. */
async function buildParsedOcspCertId(e, t, r) {
	let i = ocspHashAlgorithmFromOid(e);
	return {
		hashAlgorithmOid: e,
		hashAlgorithmName: describeHashAlgorithm(e),
		issuerNameHashHex: toHex(await digestBytes(i, hexToBytes(t.subject.derHex))),
		issuerKeyHashHex: toHex(await hashOcspPublicKey(i, t.subjectPublicKeyInfoDer)),
		serialNumberHex: r
	};
}
/** Hashes `bytes` with the given WebCrypto algorithm name. */
async function digestBytes(e, t) {
	return new Uint8Array(await getCrypto().subtle.digest(e, toArrayBuffer(t)));
}
/** Decodes a DER-encoded CertID SEQUENCE into a {@linkcode ParsedOcspCertId}. */
function parseOcspCertId(n) {
	let i = readRootElement(n, { maxDepth: 64 });
	if (i.tag !== 48) throw Error("CertID must use SEQUENCE");
	let o = childrenOf(n, i);
	if (o.length !== 4) throw Error("CertID must contain hashAlgorithm, issuerNameHash, issuerKeyHash, and serialNumber");
	let s = requireElement(o[0], "hashAlgorithm");
	if (s.tag !== 48) throw Error("hashAlgorithm must use SEQUENCE");
	let c = childrenOf(n, s);
	if (c.length < 1 || c.length > 2) throw Error("Malformed hashAlgorithm");
	let { oid: l } = decodeAlgorithmFields(c, "hashAlgorithm OID");
	if (requireElement(o[1], "issuerNameHash").tag !== 4) throw Error("issuerNameHash must use OCTET STRING");
	if (requireElement(o[2], "issuerKeyHash").tag !== 4) throw Error("issuerKeyHash must use OCTET STRING");
	let u = requireElement(o[3], "serialNumber");
	if (u.tag !== 2) throw Error("serialNumber must use INTEGER");
	return {
		hashAlgorithmOid: l,
		hashAlgorithmName: describeHashAlgorithm(l),
		issuerNameHashHex: toHex(requireElement(o[1], "issuerNameHash").value),
		issuerKeyHashHex: toHex(requireElement(o[2], "issuerKeyHash").value),
		serialNumberHex: toHex(u.value)
	};
}
/** CertID and ResponderID both hash the key bits without the unused-bit count. */
function hashOcspPublicKey(e, n) {
	let i = childrenOf(n, readElement(n)), a = requireElement(i[1], "subjectPublicKey BIT STRING");
	return digestBytes(e, publicKeyPayload(a, "SPKI missing subjectPublicKey BIT STRING"));
}
/** Maps a hash algorithm OID to the WebCrypto algorithm name. Throws on unsupported OIDs. */
function ocspHashAlgorithmFromOid(e) {
	let t = digestByOid(e)?.name;
	if (t === "SHA-1" || t === "SHA-256") return t;
	throw Error(`Unsupported OCSP hash algorithm OID: ${e}`);
}
/** Produces a colon-delimited canonical string for CertID set comparison. */
function serializeCertId(e) {
	return [
		e.hashAlgorithmOid,
		e.issuerNameHashHex,
		e.issuerKeyHashHex,
		e.serialNumberHex
	].join(":");
}
/** Locate a target serial. A match only establishes status after issuer and signature validation. */
function findOcspEntry(e, t) {
	return e.responses?.find((e) => e.certId.serialNumberHex.toLowerCase() === t.serialNumberHex.toLowerCase());
}
// ../../dist/revocation/ocsp/errors.js
/** Builds a `ValidateOcspResponseFailureResult`. */
function validateOcspResponseFailureResult(t, n) {
	return failureResult(t, n);
}
// ../../dist/revocation/ocsp/freshness.js
/**
* Check the issuing key and timestamps of each OCSP status entry in response order.
*
* @module
*/
/** Checks response-level and per-certificate OCSP timestamps against the validation time. */
async function validateOcspResponseFreshness(e, n, r) {
	if (e.producedAt !== void 0 && e.producedAt.getTime() - r.skew > r.at.getTime()) return validateOcspResponseFailureResult("stale_response", "OCSP response producedAt is later than requested time");
	for (let t of e.responses ?? []) {
		let i = await validateOcspSingleResponseFreshness(t, e.producedAt, n, r);
		if (i !== void 0) return i;
	}
}
async function validateOcspSingleResponseFreshness(n, r, i, a) {
	let o;
	try {
		o = await buildParsedOcspCertId(n.certId.hashAlgorithmOid, i, n.certId.serialNumberHex);
	} catch {
		return validateOcspResponseFailureResult("signature_invalid", "OCSP response CertID hash algorithm is unsupported");
	}
	return n.certId.issuerNameHashHex !== o.issuerNameHashHex || n.certId.issuerKeyHashHex !== o.issuerKeyHashHex ? validateOcspResponseFailureResult("issuer_mismatch", "OCSP response certId does not match issuer certificate") : validateOcspSingleResponseTimes(n, r, a);
}
function validateOcspSingleResponseTimes(e, n, { at: r, skew: i, profile: a }) {
	if (a === "rfc9919" && e.nextUpdate === void 0) return validateOcspResponseFailureResult("next_update_missing", "OCSP response omits nextUpdate, which the RFC 9919 profile requires");
	if (e.thisUpdate.getTime() - i > r.getTime() || e.nextUpdate !== void 0 && e.nextUpdate.getTime() + i < r.getTime()) return validateOcspResponseFailureResult("stale_response", "OCSP response is not valid at requested time");
	if (n !== void 0 && e.nextUpdate !== void 0 && n.getTime() - i > e.nextUpdate.getTime()) return validateOcspResponseFailureResult("stale_response", "OCSP response producedAt is later than nextUpdate");
}
// ../../dist/revocation/ocsp/nonce.js
/**
* Read and write the nonce extension shared by OCSP requests and responses.
*
* @module
*/
/** Extracts the nonce value (as hex) from an OCSP extensions wrapper, if present. */
function parseOcspNonceFromExtensions(r, a) {
	let s = childrenOf(r, a), l = requireElement(s[0], "extensions");
	if (s.length !== 1 || l.tag !== 48) throw Error("Malformed OCSP extensions");
	let u = /* @__PURE__ */ new Set(), d;
	for (let t of childrenOf(r, l)) {
		let { oid: e, value: a } = readExtensionEnvelope(r, t, "OCSP extension");
		if (u.has(e)) throw Error(`Duplicate OCSP extension OID: ${e}`);
		if (u.add(e), a.tag !== 4) throw Error("OCSP extension value must use OCTET STRING");
		if (e !== t$1.ocspNonce) continue;
		let s = readRootElement(a.value, { maxDepth: 64 });
		if (s.tag !== 4) throw Error("OCSP nonce extension value must use OCTET STRING");
		d = toHex(s.value);
	}
	return d;
}
/** The nonce itself is an OCTET STRING inside the extension's extnValue. */
function encodeOcspNonceExtensions(e) {
	return sequence([encodeExtension(t$1.ocspNonce, octetString(e))]);
}
// ../../dist/revocation/ocsp/request.js
/**
* Read OCSP requests, optional nonces and signature fields.
*
* @module
*/
/** Throwing core for {@linkcode parseOcspRequestDer}. */
function parseOcspRequestDerOrThrow(e) {
	let n = readSequenceChildren(e, { maxDepth: 64 });
	if (n.length < 1 || n.length > 2) throw Error("Malformed OCSP request");
	let r = requireElement(n[0], "tbsRequest"), a = n[1];
	if (a !== void 0 && a.tag !== 160) throw Error("Malformed OCSP request");
	a !== void 0 && validateOcspOptionalSignature(e, a);
	let s = childrenOf(e, r), c = skipOcspRequestVersion(e, s, 0);
	c = skipOcspRequestorName(e, s, c);
	let l = requireElement(s[c], "requestList");
	if (l.tag !== 48) throw Error("requestList must use SEQUENCE");
	if (childrenOf(e, l).length === 0) throw Error("requestList must not be empty");
	let u = childrenOf(e, l).map((n) => {
		let r = childrenOf(e, n);
		if (r.length < 1 || r.length > 2 || r[1] !== void 0 && r[1].tag !== 160) throw Error("Malformed OCSP request entry");
		let a = requireElement(r[0], "reqCert");
		return parseOcspCertId(e.slice(a.start - a.headerLength, a.end));
	});
	c += 1;
	let p = s[c];
	if (p !== void 0 && p.tag !== 162 || s.length !== c + (p === void 0 ? 0 : 1)) throw Error("Malformed OCSP request");
	let m = p === void 0 ? void 0 : parseOcspNonceFromExtensions(e, p);
	return {
		der: new Uint8Array(e),
		requests: u,
		...m === void 0 ? {} : { nonce: m }
	};
}
function skipOcspRequestVersion(e, r, a) {
	if (r[a]?.tag !== 160) return a;
	let o = requireElement(r[a], "version"), s = childrenOf(e, o), c = requireElement(s[0], "version");
	if (s.length !== 1 || c.tag !== 2) throw Error("version must use INTEGER");
	if (decodeNonNegativeIntegerNumber(c.value, "OCSP request version") !== 0) throw Error("Unsupported OCSP request version");
	return a + 1;
}
function skipOcspRequestorName(e, t, n) {
	let r = t[n];
	return r?.tag === 161 ? (validateOcspRequestorName(e, r), n + 1) : n;
}
/** Decodes a PEM-encoded OCSP request (`-----BEGIN OCSP REQUEST-----`). */
function parseOcspRequestPemOrThrow(e) {
	return parseOcspRequestDerOrThrow(pemDecodeOrThrow("OCSP REQUEST", e));
}
/**
* Decodes a DER-encoded OCSP request into a structured {@linkcode ParsedOcspRequest}.
*
* Returns a typed failure (`code: 'malformed'`) on malformed input. For the
* throwing form use {@linkcode parseOcspRequestDerOrThrow}.
*/
function parseOcspRequestDer(e) {
	try {
		return successResult(parseOcspRequestDerOrThrow(e));
	} catch (e) {
		return rethrowIfInvariant(e), decodeFailureResult(e, n, "Malformed OCSP request");
	}
}
/**
* Decodes a PEM-encoded OCSP request (`-----BEGIN OCSP REQUEST-----`).
*
* Returns a typed failure (`code: 'malformed'`) on malformed input. For the
* throwing form use {@linkcode parseOcspRequestPemOrThrow}.
*/
function parseOcspRequestPem(e) {
	try {
		return successResult(parseOcspRequestPemOrThrow(e));
	} catch (e) {
		return rethrowIfInvariant(e), decodeFailureResult(e, n, "Malformed OCSP request");
	}
}
/** Accepts PEM, DER, or already-parsed OCSP request and returns a parsed request. */
function normalizeOcspRequest(e) {
	if (typeof e == "string") return parseOcspRequestPemOrThrow(e);
	if (e instanceof Uint8Array) return parseOcspRequestDerOrThrow(e);
	if (hasReparseableOcspRequestShape(e)) return parseOcspRequestDerOrThrow(new Uint8Array(e.der));
	throw Error("OCSP request input is malformed");
}
function hasReparseableOcspRequestShape(e) {
	return "der" in e && e.der instanceof Uint8Array;
}
function validateOcspRequestorName(e, n) {
	let r = childrenOf(e, n), a = requireElement(r[0], "requestorName");
	if (r.length !== 1 || (a.tag & 192) != 128) throw Error("requestorName must wrap exactly one GeneralName");
}
function validateOcspOptionalSignature(e, n) {
	let a = childrenOf(e, n), o = requireElement(a[0], "optionalSignature");
	if (a.length !== 1 || o.tag !== 48) throw Error("optionalSignature must wrap exactly one Signature");
	let s = childrenOf(e, o);
	if (s.length < 2 || s.length > 3 || s[0]?.tag !== 48 || s[2] !== void 0 && s[2]?.tag !== 160) throw Error("Malformed optionalSignature");
	let c = requireElement(s[0], "signatureAlgorithm"), l = requireElement(s[1], "signature"), u = s[2];
	if (validateAlgorithmIdentifierShape(e, c, "optionalSignature algorithm"), extractBitStringValue(l), u !== void 0) {
		let n = childrenOf(e, u);
		if (n.length !== 1 || n[0]?.tag !== 48) throw Error("optionalSignature certs must use SEQUENCE OF Certificate");
	}
}
function validateAlgorithmIdentifierShape(n, r, i) {
	let a = childrenOf(n, r);
	if (r.tag !== 48 || a.length < 1 || a.length > 2 || a[0]?.tag !== 6) throw Error(`${i} must use AlgorithmIdentifier SEQUENCE`);
	decodeAlgorithmFields(a, `${i} OID`);
}
// ../../dist/revocation/exemptions.js
/**
* Identify noRevAvail and OCSP no-check exemptions in a certificate's signed fields.
*
* @module
*/
/**
* Reports whether a certificate carries the `id-pkix-ocsp-nocheck` extension
* (RFC 6960 §4.2.2.2.1) — the CA's assertion that relying parties may trust
* this OCSP responder certificate for its lifetime without revocation checks.
* An extension whose value is not the NULL that §4.2.2.2.1 requires does not count.
*/
function hasOcspNoCheckExtension(e) {
	return carriesOcspNoCheck(normalizeCertificate(e));
}
/** The RFC 9608 §4 exemption a certificate parsed from its signed DER carries. */
function revocationSkipReasonOf(e) {
	return e.noRevAvail === !0 ? "no_rev_avail" : carriesOcspNoCheck(e) ? "ocsp_nocheck" : void 0;
}
/** Whether a parsed certificate carries `id-pkix-ocsp-nocheck` with its NULL value. */
function carriesOcspNoCheck(t) {
	return t.extensions.some((t) => t.oid === t$1.ocspNoCheck && t.valueHex === "0500");
}
/**
* RFC 9608 §4: path validation skips RFC 5280 §6.1.3 step (a)(3) for a
* certificate carrying noRevAvail or id-pkix-ocsp-nocheck, read from its
* signed DER.
*/
function revocationSkipReason(e) {
	let t = parseCertificateDer(e.der);
	return t.ok ? revocationSkipReasonOf(t.value) : void 0;
}
// ../../dist/revocation/ocsp/responder-revocation.js
/**
* Apply delegated responder revocation policy and evaluate the supplied CRLs.
*
* @module
*/
/** The CRLs among `sources` that parse, split into complete and delta CRLs. */
function partitionResponderCrls(e) {
	let t = [], i = [];
	for (let n of e) {
		let e;
		try {
			e = normalizeCrl(n);
		} catch {
			continue;
		}
		(e.baseCrlNumber === void 0 ? t : i).push(e);
	}
	return {
		complete: distinctSignedCrls(t),
		delta: distinctSignedCrls(i)
	};
}
function responderCrlCheck(e) {
	return {
		at: e.at ?? /* @__PURE__ */ new Date(),
		...e.responderRevocationCrlMaxAgeMs === void 0 ? {} : { maxAgeMs: e.responderRevocationCrlMaxAgeMs },
		...e.clockSkewMs === void 0 ? {} : { clockSkewMs: e.clockSkewMs },
		...e.responderRevocationUnrecognizedReasonCode === void 0 ? {} : { unrecognizedReasonCode: e.responderRevocationUnrecognizedReasonCode },
		...e.responderRevocationUnreadSupersededDeltaCrls === void 0 ? {} : { unreadSupersededDeltaCrls: e.responderRevocationUnreadSupersededDeltaCrls }
	};
}
/** The responder revocation outcome that `policy` and the responder's own extensions settle before any CRL is read. */
function responderRevocationSettledWithoutCrls(e, t) {
	if (t === "skip") return { ok: !0 };
	let n = revocationSkipReasonOf(e);
	return n === "no_rev_avail" ? t === "require-evidence" ? validateOcspResponseFailureResult("responder_revocation_unknown", "Delegated OCSP responder carries noRevAvail, which no CRL lists") : { ok: !0 } : n === "ocsp_nocheck" && t !== "require-evidence" ? { ok: !0 } : void 0;
}
/**
* Applies the delegated-responder revocation policy (RFC 6960 §4.2.2.2.1).
* See {@linkcode OcspResponderRevocationPolicy} for the policy semantics.
*/
async function checkDelegatedResponderRevocation(e, n, r, a) {
	let s = r.responderRevocationPolicy ?? "nocheck-or-evidence", c = responderRevocationSettledWithoutCrls(e, s);
	if (c !== void 0) return c;
	let l = responderCrlCheck(r), u = {
		verifiers: a.verifiers,
		workingParameters: { parametersDer: a.issuerWorkingKey.parametersDer }
	}, d = partitionResponderCrls(r.responderRevocationCrls ?? []), f = /* @__PURE__ */ new Set(), p = !1, m = !1;
	for (let r of d.complete) {
		let i = await checkCertificateRevocationAgainstCrlsBy(e, r, d.delta, n, l, u, [a.deltaBudget]);
		if (i.kind === "unsettled") {
			m = !0;
			continue;
		}
		let s = i.result;
		if (!s.ok) p ||= s.code === "reason_code_unrecognized";
		else {
			if (s.value.status === "revoked") return validateOcspResponseFailureResult("responder_revoked", "Delegated OCSP responder certificate is revoked");
			for (let e of s.value.coveredReasons) f.add(e);
		}
	}
	return p ? validateOcspResponseFailureResult("responder_revocation_unknown", "Delegated OCSP responder carries an unrecognized CRL reason code") : m ? validateOcspResponseFailureResult("responder_revocation_unknown", "A delta CRL for the delegated OCSP responder could not settle its status") : coversAllDistributionPointReasons(f) || s === "honor-nocheck" && !hasCriticalCrlDistributionPoints(e) ? { ok: !0 } : validateOcspResponseFailureResult("responder_revocation_unknown", "Delegated OCSP responder revocation status could not be established");
}
function hasCriticalCrlDistributionPoints(t) {
	return t.extensions.some((t) => t.oid === t$1.cRLDistributionPoints && t.critical);
}
// ../../dist/verify/certificates.js
function normalizeValidationChain(e) {
	let t = [];
	for (let [n, r] of e.entries()) try {
		t.push(reparseCertificateForTrust(r));
	} catch (e) {
		return {
			ok: !1,
			index: n,
			error: e
		};
	}
	return {
		ok: !0,
		chain: t
	};
}
function reparseCertificateForTrust(t) {
	return parseCertificateDerOrThrow(new Uint8Array(t.der));
}
// ../../dist/verify/anchors.js
/**
* Bare trust anchors and their certificate and key representations.
*
* @module
*/
/** Extracts a {@linkcode TrustAnchor} from a parsed certificate, copying the subject, SPKI, and key identifiers. */
function trustAnchorFromCertificate(n$15) {
	let r;
	try {
		r = reparseCertificateForTrust(n$15);
	} catch (n$14) {
		throw rethrowDecodeRefusal(n$14, n), Error("certificate input is malformed");
	}
	return {
		subject: r.subject,
		subjectPublicKeyInfoDer: r.subjectPublicKeyInfoDer,
		publicKeyAlgorithmOid: r.publicKeyAlgorithmOid,
		...r.publicKeyParametersOid === void 0 ? {} : { publicKeyParametersOid: r.publicKeyParametersOid },
		...r.subjectKeyIdentifier === void 0 ? {} : { subjectKeyIdentifier: r.subjectKeyIdentifier }
	};
}
/** Whether `certificate` carries `anchor`'s name and public key: the anchor's own certificate. */
function carriesTrustAnchorKey(e, t) {
	return compareDistinguishedNames(e.subject, t.subject) && bytesEqual(e.subjectPublicKeyInfoDer, t.subjectPublicKeyInfoDer);
}
/**
* `anchor` with `parametersDer` in its SubjectPublicKeyInfo: the trust anchor
* information of RFC 5280 §6.1.1 (d) for a key whose path supplies its
* parameters (§6.1.4 (e)).
*/
function withWorkingParameters(e, t) {
	let i = e.subjectPublicKeyInfoDer, [a, o] = readSequenceChildren(i);
	if (a === void 0 || o === void 0) throw Error("SubjectPublicKeyInfo lacks its algorithm or key");
	let s = i.subarray(a.start - a.headerLength, a.end), [c] = readSequenceChildren(s);
	if (c === void 0) throw Error("AlgorithmIdentifier lacks its OID");
	return {
		...e,
		subjectPublicKeyInfoDer: sequence([sequence([s.subarray(c.start - c.headerLength, c.end), t]), i.subarray(o.start - o.headerLength, o.end)])
	};
}
// ../../dist/verify/errors.js
/**
* Verification diagnostics and indexed error results.
*
* @module
*/
/** Constructs a {@linkcode VerifyChainFailure} with the given code, message, optional chain index, and details. */
function failure(e, t, n, i) {
	return {
		ok: !1,
		...indexedMicro509Error(e, t, n, i)
	};
}
/** Wraps a {@linkcode VerifyChainFailure} into the standard indexed error result shape. */
function verifyFailureResult(e) {
	return indexedErrorResult(e);
}
/** Strips `undefined` values from a loose input to produce a clean {@linkcode VerifyFailureDetails}. */
function detail(e) {
	return {
		...e.subjectCommonName === void 0 ? {} : { subjectCommonName: e.subjectCommonName },
		...e.issuerCommonName === void 0 ? {} : { issuerCommonName: e.issuerCommonName },
		...e.expected === void 0 ? {} : { expected: e.expected },
		...e.actual === void 0 ? {} : { actual: e.actual },
		...e.unprocessedSubjectAltNameType === void 0 ? {} : { unprocessedSubjectAltNameType: e.unprocessedSubjectAltNameType },
		...e.chainCommonNames === void 0 ? {} : { chainCommonNames: e.chainCommonNames },
		...e.presentedIdentifierTypes === void 0 ? {} : { presentedIdentifierTypes: e.presentedIdentifierTypes },
		...e.commonNameFallbackReason === void 0 ? {} : { commonNameFallbackReason: e.commonNameFallbackReason },
		...e.userNoticeField === void 0 ? {} : { userNoticeField: e.userNoticeField },
		...e.source === void 0 ? {} : { source: e.source }
	};
}
function certificateSourceFailure(n$13, r) {
	let i = decodeRefusalOf(n$13, n);
	return i === void 0 ? failure("malformed", "certificate source is malformed or leaf source does not contain exactly one certificate", 0, detail({
		actual: n$13 instanceof Error ? n$13.message : "certificate source is malformed",
		source: r
	})) : failure(i.code, i.message, 0, detail({
		actual: i.message,
		source: r
	}));
}
// ../../dist/verify/path/distrust.js
/** Caller-supplied SHA-256 SPKI distrust, scoped to one verification operation. */
/** Validates and snapshots the caller's hashes before any asynchronous work. */
function createSpkiDistrustCheck(i) {
	let a = i$1["SHA-256"], o = /* @__PURE__ */ new Set();
	for (let e of i ?? []) {
		if (typeof e != "string" || e.length !== a.bytes * 2 || !/^[0-9a-fA-F]+$/.test(e)) throw RangeError("distrustedSpkiSha256 entries must be 64 hexadecimal characters");
		o.add(e.toLowerCase());
	}
	let s = /* @__PURE__ */ new Map();
	return async (n) => {
		if (o.size === 0) return;
		let i = toHex(n), c = s.get(i);
		c === void 0 && (c = getCrypto().subtle.digest(a.name, toArrayBuffer(n)).then((e) => toHex(new Uint8Array(e))), s.set(i, c));
		let l = await c;
		return o.has(l) ? l : void 0;
	};
}
// ../../dist/verify/path/limits.js
/**
* Search work limits and certificate path counter bounds.
*
* @module
*/
/** Default upper bound on issuer candidates and trust anchors one path search may try. */
const e = 1e5;
const t = 65536;
/** Throws when a caller-supplied path-building limit is not a positive safe integer. */
function assertPathBuildingChecks(e) {
	if (e !== void 0 && (!Number.isSafeInteger(e) || e < 1)) throw RangeError(`Invalid maxPathBuildingChecks: must be an integer >= 1, got ${e}`);
}
/** Returns `true` if the value is a non-negative integer (including zero). */
function isNonNegativeInteger(e) {
	return e !== void 0 && Number.isInteger(e) && e >= 0;
}
// ../../dist/verify/path/constraints.js
/**
* Internal name-constraints evaluation engine.
*
* Accumulates and evaluates the shipped RFC 5280
* [§4.2.1.10](https://datatracker.ietf.org/doc/html/rfc5280#section-4.2.1.10) / [§6.1](https://datatracker.ietf.org/doc/html/rfc5280#section-6.1)
* name-constraint subset during certificate path validation.
*
* @module
*/
/** Constructs a {@linkcode NameConstraintValidationFailure} with optional details. */
function nameConstraintFailure(e, t, n, r) {
	return {
		ok: !1,
		code: e,
		message: t,
		index: n,
		...r === void 0 ? {} : { details: r }
	};
}
/** Strips undefined fields and returns `undefined` when all fields are empty. */
function nameConstraintDetails(e) {
	let t = {
		...e.subjectCommonName === void 0 ? {} : { subjectCommonName: e.subjectCommonName },
		...e.actual === void 0 ? {} : { actual: e.actual }
	};
	return Object.keys(t).length === 0 ? void 0 : t;
}
/**
* Initializes validation state from caller-supplied initial constraints.
*
* Call once before {@linkcode evaluateNameConstraints}.
*/
function createNameConstraintValidationState(e) {
	let { maxNameConstraintChecks: t$2 = t } = e;
	if (!Number.isSafeInteger(t$2) || t$2 < 1) throw RangeError("maxNameConstraintChecks must be a positive safe integer");
	return {
		maxNameConstraintChecks: t$2,
		initialPermittedSubtrees: e.permittedSubtrees?.map((e) => e.base) ?? [],
		initialExcludedSubtrees: e.excludedSubtrees?.map((e) => e.base) ?? []
	};
}
/**
* Walks the chain root-to-leaf, accumulating nameConstraints from CA
* certificates and checking each non-self-issued certificate's names
* against the accumulated constraints.
*
* RFC 5280 §6.1.3(b)-(c) for name checks, §6.1.4(g) for constraint accumulation.
*/
function evaluateNameConstraints(e, t, n = !0) {
	let r = {
		groups: /* @__PURE__ */ new Map(),
		remaining: t.maxNameConstraintChecks,
		unsupportedCriticalForms: /* @__PURE__ */ new Set(),
		unsupportedCriticalOtherNames: /* @__PURE__ */ new Set()
	};
	addLevel(r, t.initialPermittedSubtrees, t.initialExcludedSubtrees);
	for (let t = e.length - 1; t >= 0; --t) {
		let i = e[t];
		if (i === void 0) throw Error(`Certificate chain contains undefined at index ${String(t)}`);
		if (!(n && t === e.length - 1) && (t === 0 || !isSelfIssued(i))) {
			let e = checkCertificateNames(i, r, t);
			if (!e.ok) return e;
		}
		t > 0 && i.nameConstraints !== void 0 && accumulateConstraints(r, i.nameConstraints, hasCriticalNameConstraintsExtension(i));
	}
	return { ok: !0 };
}
/** True when the certificate carries a critical nameConstraints extension. */
function hasCriticalNameConstraintsExtension(e) {
	return e.extensions.some((e) => e.oid === t$1.nameConstraints && e.critical);
}
/** Append one CA's restrictions to this walk without copying ancestor levels. */
function addLevel(e, t, n) {
	let r = /* @__PURE__ */ new Map();
	function groupFor(t) {
		let n = e.groups.get(t.type);
		return n === void 0 && (n = {
			permittedLevels: [],
			excluded: [],
			pending: []
		}, e.groups.set(t.type, n)), n.pending.push(t), n;
	}
	for (let e of n) groupFor(e).excluded.push(e);
	for (let e of t) {
		let t = groupFor(e), n = r.get(e.type);
		n === void 0 && (n = [], r.set(e.type, n), t.permittedLevels.push(n)), n.push(e);
	}
}
function accumulateConstraints(e, t, n) {
	function collect(t) {
		return isSupportedNameConstraintForm(t) ? [t] : (n && (t.type === "otherName" ? e.unsupportedCriticalOtherNames.add(t.typeId) : e.unsupportedCriticalForms.add(t.type)), []);
	}
	addLevel(e, t.permittedSubtrees?.flatMap(({ base: e }) => collect(e)) ?? [], t.excludedSubtrees?.flatMap(({ base: e }) => collect(e)) ?? []);
}
/** True for name forms this engine can evaluate: dns, email, uri, ip, directoryName, srv. */
function isSupportedNameConstraintForm(e) {
	switch (e.type) {
		case "dns":
		case "email":
		case "uri":
		case "ip":
		case "directoryName":
		case "srv": return !0;
		case "otherName":
		case "x400Address":
		case "ediPartyName":
		case "registeredID": return !1;
		default: throw Error(`Unhandled NameConstraintForm type: ${String(e)}`);
	}
}
/**
* Checks a certificate's subject DN and SANs against accumulated
* name constraints. Returns a failure if any name violates constraints.
*/
function checkCertificateNames(e, t, r) {
	try {
		let n = checkCertificateSubjectName(e, t, r);
		if (!n.ok) return n;
		let i = checkCertificateSubjectAltNames(e, t, r);
		return i.ok ? checkCertificateSubjectEmails(e, t, r) : i;
	} catch (t) {
		let i = decodeRefusalOf(t, n);
		if (i === void 0) throw t;
		return nameConstraintFailure(i.code, i.message, r, nameConstraintDetails({
			subjectCommonName: e.subject.values.commonName,
			actual: i.message
		}));
	}
}
/** Checks a certificate subject DN against the accumulated directory-name constraints. */
function checkCertificateSubjectName(e, t, n) {
	return e.subject.derHex === "3000" || isNamePermitted({
		type: "directoryName",
		derHex: e.subject.derHex
	}, t) ? { ok: !0 } : nameConstraintFailure("name_constraints_violated", "subject distinguished name violates name constraints", n, nameConstraintDetails({ subjectCommonName: e.subject.values.commonName }));
}
function checkCertificateSubjectAltNames(e, t, n) {
	for (let r of e.subjectAltNames ?? []) {
		let i = checkCertificateSubjectAltName(e, t, r, n);
		if (!i.ok) return i;
	}
	return { ok: !0 };
}
function checkCertificateSubjectAltName(e, t, n, r) {
	let i = unprocessableConstraintFormOf(n, t);
	if (i !== void 0) return nameConstraintFailure("unsupported_name_constraints", `critical name constraints impose ${i} constraints that cannot be processed, and the certificate contains a ${i} subject alternative name`, r, nameConstraintDetails({
		subjectCommonName: e.subject.values.commonName,
		actual: i
	}));
	if (n.type === "smtpUtf8Mailbox") return checkSmtpUtf8Mailbox(e, t, n.value, r);
	let a = sanToConstraintCheckable(n);
	if (!a.ok) return nameConstraintFailure("name_constraints_violated", `SAN ${a.actual} is malformed and cannot be checked against name constraints`, r, nameConstraintDetails({
		subjectCommonName: e.subject.values.commonName,
		actual: a.actual
	}));
	let s = a.value;
	return s?.type === "srv" && t.groups.has("srv") && parsePresentedSrvName(asciiLowercase(s.value)) === void 0 ? nameConstraintFailure("name_constraints_violated", `SAN srv:${s.value} is not _Service.Name and cannot be evaluated against SRVName constraints`, r, nameConstraintDetails({
		subjectCommonName: e.subject.values.commonName,
		actual: `srv:${s.value}`
	})) : s?.type === "uri" && t.groups.has("uri") && uriConstraintHost(s.value) === void 0 ? nameConstraintFailure("name_constraints_violated", `SAN uri:${s.value} has no FQDN authority host and cannot be evaluated against URI name constraints`, r, nameConstraintDetails({
		subjectCommonName: e.subject.values.commonName,
		actual: `uri:${s.value}`
	})) : s === void 0 || isNamePermitted(s, t) ? { ok: !0 } : nameConstraintFailure("name_constraints_violated", `SAN ${formatConstraintForm(s)} violates name constraints`, r, nameConstraintDetails({
		subjectCommonName: e.subject.values.commonName,
		actual: formatConstraintForm(s)
	}));
}
/**
* RFC 9598 §6 applies rfc822Name constraints to a SmtpUTF8Mailbox by its domain
* alone: the Local-part and "@" are stripped from the name and the constraint,
* and the remaining domains compare octet for octet after lowercasing, as a
* suffix when the constraint starts with ".". A mailbox that breaks the §3
* syntax cannot be compared, so it fails whenever rfc822Name constraints are
* in force.
*/
function checkSmtpUtf8Mailbox(e, t, n, r) {
	return !t.groups.has("email") || isSmtpUtf8MailboxDomainPermitted(n, t) ? { ok: !0 } : nameConstraintFailure("name_constraints_violated", `SAN smtpUtf8Mailbox:${n} violates name constraints`, r, nameConstraintDetails({
		subjectCommonName: e.subject.values.commonName,
		actual: `smtpUtf8Mailbox:${n}`
	}));
}
/** RFC 9598 §5: a presented SmtpUTF8Mailbox whose domain the email constraints permit. */
function isSmtpUtf8MailboxDomainPermitted(e, t) {
	let n = presentedSmtpUtf8MailboxDomain(e);
	return n !== void 0 && isMailboxDomainPermitted(n, t);
}
function isMailboxDomainPermitted(e, t) {
	return permits(t, "email", (t) => t.type === "email" && matchesMailboxDomainConstraint(e, t.value) ? "match" : "mismatch");
}
function isWellFormedConstraint(e) {
	switch (e.type) {
		case "dns": {
			let t = asciiLowercase(e.value);
			return t.length === 0 || isComparableDomain(t.startsWith(".") ? t.slice(1) : t);
		}
		case "email": return constraintMailboxDomain(e.value) !== void 0;
		case "srv": return parseSrvNameRestriction(asciiLowercase(e.value)) !== void 0;
		case "directoryName": return parseDirectoryNameDerHex(e.derHex) !== void 0;
		case "uri": return parseUriNameConstraint(e.value) !== void 0;
		case "ip": return !0;
		default: throw Error(`Unhandled NameConstraintForm type: ${String(e)}`);
	}
}
/** Labels of 1 to 63 letters, digits, hyphens or underscores, with each `xn--` label an A-label. */
function isComparableDomain(e) {
	return e.length <= 253 && e.split(".").every((e) => /^[a-z0-9_-]{1,63}$/.test(e)) && domainToAscii(e, "lookup").ok;
}
/** RFC 9598 §6: the lowercased domain of an rfc822Name constraint, keeping a leading ".". */
function constraintMailboxDomain(e) {
	let t = asciiLowercase(e.slice(e.lastIndexOf("@") + 1)), n = t.startsWith(".") ? t.slice(1) : t;
	return isMailboxDomain(n, "lookup") ? t : void 0;
}
function matchesMailboxDomainConstraint(e, t) {
	let n = constraintMailboxDomain(t);
	return n?.startsWith(".") === !0 ? e.endsWith(n) : e === n;
}
function checkCertificateSubjectEmails(e, t, n) {
	if (!t.groups.has("email")) return { ok: !0 };
	for (let { key: r, value: i } of e.subject.attributes) if (r === "emailAddress" && !permitsSubjectEmail(i, t)) return nameConstraintFailure("name_constraints_violated", `subject emailAddress ${i} violates name constraints`, n, nameConstraintDetails({
		subjectCommonName: e.subject.values.commonName,
		actual: i
	}));
	return { ok: !0 };
}
/** DN emailAddress values are case-insensitive (RFC 5280 §4.1.2.6), unlike SAN local parts. */
function permitsSubjectEmail(e, t) {
	let n = e.lastIndexOf("@"), r = asciiLowercase(e);
	return n < 1 || /[^ -~]/.test(e) || !isSmtpUtf8LocalPart(e.slice(0, n)) || !isMailboxDomain(r.slice(n + 1), "lookup") ? !1 : permits(t, "email", (e) => e.type === "email" && matchesEmailConstraint(r, asciiLowercase(e.value)) ? "match" : "mismatch");
}
/**
* The unprocessable critical constraint form a SAN instantiates, if one is in
* force. An otherName is its own form per type-id. Raw `unknown` input carries
* the DER tag byte, and an unknown otherName meets every otherName type-id.
*/
function unprocessableConstraintFormOf(e, t) {
	let otherName = (e) => t.unsupportedCriticalOtherNames.has(e) ? `otherName ${e}` : void 0, direct = (e) => t.unsupportedCriticalForms.has(e) ? e : void 0, n = e.type === "unknown" ? generalNameTypeByWireTag(e.tag) : e.type;
	switch (n) {
		case "otherName": return e.type === "otherName" ? otherName(e.typeId) : t.unsupportedCriticalOtherNames.size > 0 ? "otherName" : void 0;
		case "smtpUtf8Mailbox": return otherName(t$1.idOnSmtpUtf8Mailbox);
		case "upn": return otherName(t$1.ntPrincipalName);
		case "krb5PrincipalName": return otherName(t$1.idPkinitSan);
		case "x400Address":
		case "ediPartyName":
		case "registeredID": return direct(n);
		default: return;
	}
}
/**
* Converts a SubjectAltName to a NameConstraintForm for checking.
* Returns `undefined` for name forms that don't participate in
* constraint checking (unknown tags).
*/
function sanToConstraintCheckable(e) {
	switch (e.type) {
		case "dns": return {
			ok: !0,
			value: {
				type: "dns",
				value: e.value
			}
		};
		case "email": return {
			ok: !0,
			value: {
				type: "email",
				value: e.value
			}
		};
		case "uri": return {
			ok: !0,
			value: {
				type: "uri",
				value: e.value
			}
		};
		case "srv": return {
			ok: !0,
			value: {
				type: "srv",
				value: e.value
			}
		};
		case "smtpUtf8Mailbox":
		case "upn":
		case "krb5PrincipalName":
		case "otherName":
		case "x400Address":
		case "ediPartyName":
		case "registeredID": return {
			ok: !0,
			value: void 0
		};
		case "ip": try {
			return {
				ok: !0,
				value: {
					type: "ip",
					addressBytes: parseIpAddressToBytes(e.value),
					maskBytes: allOnesMaskForIpAddress(e.value)
				}
			};
		} catch {
			return {
				ok: !1,
				actual: `ip:${e.value}`
			};
		}
		case "directoryName": return {
			ok: !0,
			value: {
				type: "directoryName",
				derHex: e.derHex
			}
		};
		case "unknown": return {
			ok: !0,
			value: void 0
		};
		default: throw Error(`Unhandled SubjectAltName type: ${String(e)}`);
	}
}
/**
* Checks whether a name is permitted by the accumulated constraints.
* A name is permitted if:
* 1. It does NOT match any excluded constraint, AND
* 2. For every permitted level that contains constraints of the same
*    name form, it matches at least one.
*/
function isNamePermitted(e, t) {
	return endsInRootDot(e) && t.groups.has(e.type) ? !1 : permits(t, e.type, (t) => nameConstraintMatch(e, t));
}
/** Charge only actual comparisons, including those that short-circuit a level. */
function permits(e, t, n) {
	let r = e.groups.get(t);
	if (r === void 0) return !0;
	if (r.pending.some((e) => !isWellFormedConstraint(e))) return !1;
	r.pending.length = 0;
	function compare(t) {
		return e.remaining === 0 && throwMicro509Error("limit_exceeded", "Path exceeded maxNameConstraintChecks"), --e.remaining, n(t);
	}
	return !r.excluded.some((e) => compare(e) !== "mismatch") && r.permittedLevels.every((e) => e.some((e) => compare(e) === "match"));
}
/** RFC 5280 §4.2.1.6: a dNSName or rfc822Name host in RFC 1034 §3.5 preferred name syntax has no trailing root dot. */
function endsInRootDot(e) {
	return (e.type === "dns" || e.type === "email") && e.value.endsWith(".");
}
/** RFC 4518 §2: a comparison that string preparation cannot perform is Undefined. */
function nameConstraintMatch(e, t) {
	return e.type === "directoryName" && t.type === "directoryName" ? matchesDnConstraint(e.derHex, t.derHex) : nameMatchesConstraint(e, t) ? "match" : "mismatch";
}
/** Dispatches to the type-specific matching function for the name form. */
function nameMatchesConstraint(e, t) {
	return e.type === "dns" && t.type === "dns" ? matchesDnsConstraint(e.value, t.value) : e.type === "email" && t.type === "email" ? matchesEmailConstraint(e.value, t.value) : e.type === "uri" && t.type === "uri" ? matchesUriConstraint(e.value, t.value) : e.type === "ip" && t.type === "ip" ? matchesIpConstraint(e.addressBytes, t.addressBytes, t.maskBytes) : e.type === "srv" && t.type === "srv" && matchesSrvConstraint(e.value, t.value);
}
/**
* RFC 4985 §4: a restriction's service, when present, must equal the SRVName's
* service case-insensitively (§2), and its Name, when present, is satisfied by
* that domain or any subdomain added to the left.
*/
function matchesSrvConstraint(e, t) {
	let n = parsePresentedSrvName(asciiLowercase(e)), r = parseSrvNameRestriction(asciiLowercase(t));
	return n !== void 0 && r !== void 0 && (r.service.length === 0 || n.service === r.service) && (r.name.length === 0 || n.name === r.name || n.name.endsWith(`.${r.name}`));
}
/**
* DNS name constraint matching. RFC 5280 §4.2.1.10 adds zero or more labels on
* the left; §7.2 compares label by label case-insensitively. Constraint
* "example.com" matches "example.com" and any subdomain. RFC 5280 defines no
* leading-period dNSName form; ".example.com" matches subdomains only, as in
* OpenSSL, BoringSSL, Go, NSS, mozilla::pkix and rustls-webpki (RFC 5280
* erratum 5997).
*/
function matchesDnsConstraint(e, t) {
	let n = e.toLowerCase(), r = t.toLowerCase();
	return r.length === 0 ? !0 : r.startsWith(".") ? n.endsWith(r) : n === r || n.endsWith(`.${r}`);
}
/**
* RFC 5280 §4.2.1.10 email constraint matching, deferring to §7.5 (as
* replaced by RFC 9549 §7.5.1): the local part matches exactly, the host part
* case-insensitively.
* - "user@example.com" constrains the local part exactly and the host case-insensitively.
* - "example.com" matches any address whose host is example.com.
* - ".example.com" matches any address under a subdomain of example.com.
*/
function matchesEmailConstraint(e, t) {
	if (t.includes("@")) {
		let n = e.lastIndexOf("@"), r = t.lastIndexOf("@");
		return n < 0 || r < 0 || e.slice(0, n) !== t.slice(0, r) ? !1 : e.slice(n + 1).toLowerCase() === t.slice(r + 1).toLowerCase();
	}
	let n = e.lastIndexOf("@");
	if (n < 0) return !1;
	let r = e.slice(n + 1).toLowerCase(), i = t.toLowerCase();
	return i.startsWith(".") ? r.endsWith(i) : r === i;
}
/**
* RFC 5280 §4.2.1.10: a URI constraint applies to the host part, a constraint
* without a leading period names one host, and ".example.com" is satisfied by
* its subdomains only.
*/
function matchesUriConstraint(e, t) {
	let n = uriConstraintHost(e), r = parseUriNameConstraint(t);
	if (n === void 0 || r === void 0) return !1;
	switch (r.type) {
		case "any": return !0;
		case "host": return n === r.name;
		case "subdomains": return n.endsWith(`.${r.name}`);
		default: throw Error(`Unhandled UriNameConstraint type: ${String(r)}`);
	}
}
/**
* RFC 5280 §4.2.1.10: the domain name of a URI's authority host, which a URI
* constraint in force requires. `undefined` for no authority, an IP address, a
* reg-name that is not a domain name, or a single-label host.
*/
function uriConstraintHost(e) {
	let t = uriAuthorityHost(e, "presented");
	return t.type === "dns" && t.name.includes(".") ? t.name : void 0;
}
/**
* RFC 5280 §4.2.1.10: IP constraint matching.
* (nameiP & mask) == (constraintiP & mask)
*/
function matchesIpConstraint(e, t, n) {
	if (e.length !== t.length) return !1;
	for (let r = 0; r < e.length; r += 1) {
		let i = e[r] ?? 0, a = t[r] ?? 0, o = n[r] ?? 0;
		if ((i & o) !== (a & o)) return !1;
	}
	return !0;
}
/**
* RFC 5280 §4.2.1.10: DirectoryName constraint matching.
* The subject DN must equal or be subordinate to the constraint DN,
* using RFC 5280 section 7.1 name comparison semantics.
*/
function matchesDnConstraint(e, t) {
	let n = parseDirectoryNameDerHex(e), r = parseDirectoryNameDerHex(t);
	return n === void 0 || r === void 0 ? "mismatch" : directoryNameSubtreeMatch(n, r);
}
/** Re-parses a hex-encoded DER Name for RDN-by-RDN comparison. Returns `undefined` on malformed input. */
function parseDirectoryNameDerHex(n$12) {
	if (/^(?:[0-9a-fA-F]{2})+$/.test(n$12)) try {
		let r = hexToBytes(n$12), a = readRootElement(r, { maxDepth: 64 }), o = unwrapDirectoryNameElement(r, a);
		return {
			...parseName(r, o, !0),
			derHex: toHex(r)
		};
	} catch (e) {
		rethrowDecodeRefusal(e, n);
		return;
	}
}
/** Human-readable label for a constraint form, used in error messages. */
function formatConstraintForm(e) {
	switch (e.type) {
		case "dns": return `dns:${e.value}`;
		case "email": return `email:${e.value}`;
		case "uri": return `uri:${e.value}`;
		case "ip": return `ip:${decodeIpAddress(e.addressBytes)}`;
		case "directoryName": return `dn:${e.derHex.slice(0, 20)}${e.derHex.length > 20 ? "..." : ""}`;
		case "srv": return `srv:${e.value}`;
		default: throw Error(`Unhandled NameConstraintForm type: ${String(e)}`);
	}
}
// ../../dist/verify/path/policy.js
/**
* Internal RFC 9618 policy-validation engine.
*
* Tracks the policy graph and counter state through each certificate in a
* chain, then derives the {@linkcode PolicyValidationOutcome}.
*
* @module
*/
/**
* Initializes mutable policy state from caller options.
*
* Counter values default to `chainLength + 1` (effectively disabled) unless
* the corresponding input flag is `true`.
*/
function createPolicyValidationState(e, t) {
	let n = t + 1;
	return {
		initialPolicySet: e.initialPolicySet ?? "any",
		explicitPolicy: e.requireExplicitPolicy === !0 ? 0 : n,
		inhibitPolicyMapping: e.inhibitPolicyMapping === !0 ? 0 : n,
		inhibitAnyPolicy: e.inhibitAnyPolicy === !0 ? 0 : n,
		validPolicyGraph: createInitialPolicyGraph()
	};
}
/**
* Walks the chain root-to-leaf, updating policy state per certificate,
* then checks whether the resulting policy set satisfies caller requirements.
*/
function evaluatePolicyChain(e, t, n = !0) {
	if (e.length === 0) throw RangeError("policy validation requires at least one certificate");
	processPolicyState(e, t, n);
	let r = derivePolicyValidationOutcome(t);
	return t.explicitPolicy === 0 && r.userConstrainedPolicies.length === 0 ? {
		ok: !1,
		error: {
			code: "explicit_policy_required",
			message: "policy validation requires an explicit permitted policy",
			details: {
				expected: t.initialPolicySet === "any" ? "explicit policy" : t.initialPolicySet.join(","),
				actual: describeFinalPolicies(r.userConstrainedPolicies)
			}
		}
	} : t.initialPolicySet !== "any" && r.userConstrainedPolicies.length === 0 ? {
		ok: !1,
		error: {
			code: "initial_policy_set_not_satisfied",
			message: "certificate chain does not satisfy the requested initial policy set",
			details: {
				expected: t.initialPolicySet.join(","),
				actual: describeFinalPolicies(r.userConstrainedPolicies)
			}
		}
	} : {
		ok: !0,
		value: r
	};
}
/** Builds the depth-0 graph with a single anyPolicy root node. */
function createInitialPolicyGraph() {
	let t = createPolicyGraphNode(0, t$1.anyPolicy, void 0, [t$1.anyPolicy], []);
	return { nodesByDepth: [/* @__PURE__ */ new Map([[policyNodeKey(0, t$1.anyPolicy), t]])] };
}
/** Constructs a new {@linkcode PolicyGraphNode} with empty child-key set. */
function createPolicyGraphNode(e, t, n, r, i) {
	return {
		depth: e,
		validPolicy: t,
		...n === void 0 ? {} : { qualifierSet: n },
		expectedPolicySet: new Set(r),
		parentKeys: new Set(i),
		childKeys: /* @__PURE__ */ new Set()
	};
}
/** Canonical map key for a graph node: `"depth:policyOID"`. */
function policyNodeKey(e, t) {
	return `${String(e)}:${t}`;
}
/**
* Applies each path certificate's policies to the state, top CA first. When
* `anchorInChain` is true the terminal certificate is the trust anchor and is
* excluded; a bare anchor leaves the terminal certificate a path certificate
* that must be processed.
*/
function processPolicyState(e, t, n) {
	if (e.length === 1) {
		let n = e[0];
		if (n === void 0) throw Error(`missing certificate at chain index 0 (chain length ${String(e.length)})`);
		processPolicyCertificate(t, n, 1, !0);
		return;
	}
	let r = n ? e.length - 1 : e.length;
	for (let n = r - 1; n >= 0; --n) {
		let i = e[n];
		if (i === void 0) throw Error(`missing certificate at chain index ${String(n)} (chain length ${String(e.length)})`);
		let a = r - n;
		processPolicyCertificate(t, i, a, a === r);
	}
}
/** Extracts the authority- and user-constrained policy sets from the completed graph (RFC 9618 §5.5 step (g)). */
function derivePolicyValidationOutcome(e) {
	let t = collectAuthorityConstrainedPolicies(e.validPolicyGraph);
	return {
		authorityConstrainedPolicies: [...t.values()].sort(comparePolicies),
		userConstrainedPolicies: deriveUserConstrainedPolicies(t, e.initialPolicySet)
	};
}
/**
* RFC 9618 §5.5 (g)(2)-(4) authority_constrained_policy_set. The
* valid_policy_node_set is every graph node, at any depth, whose valid_policy is
* not anyPolicy and whose single parent is an anyPolicy node, plus a depth-n
* anyPolicy node when present. Pruning has already removed nodes with no path to
* the leaf, so the whole graph is the final tree.
*/
function collectAuthorityConstrainedPolicies(t) {
	if (t === null) return /* @__PURE__ */ new Map();
	let n = /* @__PURE__ */ new Map(), record = (e) => {
		let r = n.get(e.validPolicy) ?? [];
		r.push(...gatherLineageQualifiers(t, e)), n.set(e.validPolicy, r);
	};
	for (let n of t.nodesByDepth) for (let r of n.values()) r.validPolicy !== t$1.anyPolicy && r.parentKeys.size === 1 && getSingleParent(t, r)?.validPolicy === t$1.anyPolicy && record(r);
	let r = t.nodesByDepth.length - 1, i = t.nodesByDepth[r]?.get(policyNodeKey(r, t$1.anyPolicy));
	i !== void 0 && record(i);
	let a = /* @__PURE__ */ new Map();
	for (let [e, t] of n) a.set(e, buildConstrainedPolicy(e, dedupeQualifiers(t)));
	return a;
}
/** Returns the sole parent of a node whose parent list has exactly one entry. */
function getSingleParent(e, t) {
	let n = [...t.parentKeys][0];
	return n === void 0 ? void 0 : getPolicyGraphNode(e, n);
}
/** RFC 9618 §5.5 (g)(4)(ii): qualifiers from a node, its ancestors, and its descendants. */
function gatherLineageQualifiers(e, t) {
	let n = [...t.qualifierSet ?? []];
	return collectDirectionalQualifiers(e, t.parentKeys, (e) => e.parentKeys, n), collectDirectionalQualifiers(e, t.childKeys, (e) => e.childKeys, n), n;
}
/** Follows one edge direction transitively, appending each visited node's qualifiers. */
function collectDirectionalQualifiers(e, t, n, r) {
	let i = /* @__PURE__ */ new Set(), a = [...t];
	for (; a.length > 0;) {
		let t = a.pop();
		if (t === void 0 || i.has(t)) continue;
		i.add(t);
		let o = getPolicyGraphNode(e, t);
		if (o !== void 0) {
			o.qualifierSet !== void 0 && r.push(...o.qualifierSet);
			for (let e of n(o)) a.push(e);
		}
	}
}
/** Deduplicates qualifiers by value, returning `undefined` when none remain. */
function dedupeQualifiers(e) {
	let t = /* @__PURE__ */ new Set(), n = [];
	for (let r of e) {
		let e = JSON.stringify(r, (e, t) => t instanceof Uint8Array ? Array.from(t) : t);
		t.has(e) || (t.add(e), n.push(r));
	}
	return n.length === 0 ? void 0 : n;
}
/**
* RFC 9618 §5.5 (g)(5)-(6) user_constrained_policy_set. It equals the
* authority-constrained set when the initial-policy-set is anyPolicy. Otherwise
* it keeps the members named in the initial-policy-set, and, when the authority
* set holds anyPolicy, adds the remaining requested OIDs with anyPolicy's
* qualifiers.
*/
function deriveUserConstrainedPolicies(t, n) {
	if (n === "any") return [...t.values()].sort(comparePolicies);
	let r = /* @__PURE__ */ new Map();
	for (let [e, i] of t) n.includes(e) && r.set(e, i);
	let i = t.get(t$1.anyPolicy);
	if (i !== void 0) for (let e of n) r.has(e) || r.set(e, buildConstrainedPolicy(e, i.policyQualifiers));
	return [...r.values()].sort(comparePolicies);
}
/** Constructs a {@linkcode ConstrainedPolicy}, omitting qualifiers when absent. */
function buildConstrainedPolicy(e, t) {
	return {
		policyIdentifier: e,
		...t === void 0 ? {} : { policyQualifiers: t }
	};
}
/** Lexicographic comparator for sorting policies by OID string. */
function comparePolicies(e, t) {
	return e.policyIdentifier.localeCompare(t.policyIdentifier);
}
/** Human-readable comma-joined OID list for error messages; `"<none>"` when empty. */
function describeFinalPolicies(e) {
	return e.length === 0 ? "<none>" : e.map((e) => e.policyIdentifier).join(",");
}
/** Applies one certificate's policies, mappings, and constraints to the running state. */
function processPolicyCertificate(e, t, r, i) {
	let a = normalizeCertificatePolicies(t.certificatePolicies);
	e.validPolicyGraph !== null && a === void 0 ? e.validPolicyGraph = null : e.validPolicyGraph !== null && a !== void 0 && (applyCertificatePolicyStep(e.validPolicyGraph, a, r, e.inhibitAnyPolicy > 0 || !i && isSelfIssued(t)), !i && t.policyMappings !== void 0 && applyPolicyMappingsStep(e.validPolicyGraph, r, t.policyMappings, e.inhibitPolicyMapping > 0)), updatePolicyCounters(e, t, i);
}
/** Deduplicates certificate policies by OID, keeping the first occurrence. */
function normalizeCertificatePolicies(e) {
	if (e === void 0) return;
	let t = /* @__PURE__ */ new Map();
	for (let n of e) t.has(n.policyIdentifier) || t.set(n.policyIdentifier, n);
	return t;
}
/** Extends the policy graph by one depth level using a certificate's policy extension. */
function applyCertificatePolicyStep(t, n, r, i) {
	let a = t.nodesByDepth[r - 1] ?? /* @__PURE__ */ new Map(), o = /* @__PURE__ */ new Map();
	t.nodesByDepth[r] = o;
	let s = n.get(t$1.anyPolicy), c = a.get(policyNodeKey(r - 1, t$1.anyPolicy)), l = policyNodeKey(r - 1, t$1.anyPolicy);
	addPolicyNodesFromExpectedParents(t, o, a, n, r), c !== void 0 && addPolicyNodesFromPreviousAnyPolicy(t, o, n, r, l), s !== void 0 && i && addAnyPolicyExpansionNodes(t, o, a, r, s, l, c !== void 0), prunePolicyGraph(t, r - 1);
}
/** Adds explicit certificate-policy nodes whose expected policies match parent nodes. */
function addPolicyNodesFromExpectedParents(t, n, r, i, a) {
	for (let o of i.values()) {
		if (o.policyIdentifier === t$1.anyPolicy) continue;
		let i = collectParentsForExpectedPolicy(r, o.policyIdentifier);
		i.length !== 0 && addOrMergePolicyNode(t, n, a, o.policyIdentifier, o.policyQualifiers, i, [o.policyIdentifier]);
	}
}
function addPolicyNodesFromPreviousAnyPolicy(t, n, r, i, a) {
	for (let o of r.values()) o.policyIdentifier !== t$1.anyPolicy && (n.has(policyNodeKey(i, o.policyIdentifier)) || addOrMergePolicyNode(t, n, i, o.policyIdentifier, o.policyQualifiers, [a], [o.policyIdentifier]));
}
/** Expands an accepted anyPolicy entry into the policies expected by the previous depth. */
function addAnyPolicyExpansionNodes(e, t, n, r, i, a, o) {
	for (let [s, c] of collectExpectedPolicyParents(n)) {
		if (t.has(policyNodeKey(r, s))) continue;
		let n = collectAnyPolicyExpansionParents(s, c, a, o);
		n.length !== 0 && addOrMergePolicyNode(e, t, r, s, i.policyQualifiers, n, [s]);
	}
}
function collectAnyPolicyExpansionParents(t, n, r, i) {
	return t === t$1.anyPolicy ? i ? [r] : [] : n;
}
/** Finds all previous-depth nodes whose expectedPolicySet contains the given OID. */
function collectParentsForExpectedPolicy(e, t) {
	let n = [];
	for (let [r, i] of e) i.expectedPolicySet.has(t) && n.push(r);
	return n;
}
/** Groups all previous-depth nodes by each OID in their expectedPolicySet. */
function collectExpectedPolicyParents(e) {
	let t = /* @__PURE__ */ new Map();
	for (let [n, r] of e) for (let e of r.expectedPolicySet) {
		let r = t.get(e);
		r === void 0 ? t.set(e, [n]) : r.push(n);
	}
	return t;
}
/** Inserts a node at the current depth, or merges parents/expected-policies into an existing one. */
function addOrMergePolicyNode(e, t, n, r, i, a, o) {
	let s = policyNodeKey(n, r), c = t.get(s);
	if (c !== void 0) {
		for (let t of a) c.parentKeys.add(t), getPolicyGraphNode(e, t)?.childKeys.add(s);
		for (let e of o) c.expectedPolicySet.add(e);
		c.qualifierSet === void 0 && i !== void 0 && (c.qualifierSet = i);
		return;
	}
	let l = createPolicyGraphNode(n, r, i, o, a);
	t.set(s, l);
	for (let t of a) getPolicyGraphNode(e, t)?.childKeys.add(s);
}
/** Looks up a node by its `"depth:oid"` key, parsing the depth prefix. */
function getPolicyGraphNode(e, t) {
	let n = t.indexOf(":");
	if (n <= 0) return;
	let r = t.slice(0, n), i = Number.parseInt(r, 10);
	if (!Number.isNaN(i)) return e.nodesByDepth[i]?.get(t);
}
/** Removes childless leaf nodes bottom-up, cascading deletions through parent links. */
function prunePolicyGraph(e, t) {
	for (let n = t; n >= 0; --n) {
		let t = e.nodesByDepth[n];
		if (t !== void 0) for (let n of t.keys()) {
			let r = t.get(n);
			r === void 0 || r.childKeys.size > 0 || deletePolicyGraphNode(e, n);
		}
	}
}
/** Removes a node and recursively prunes its parents if they become childless. */
function deletePolicyGraphNode(e, t) {
	let n = getPolicyGraphNode(e, t);
	if (n !== void 0) {
		e.nodesByDepth[n.depth]?.delete(t);
		for (let r of n.parentKeys) {
			let n = getPolicyGraphNode(e, r);
			n !== void 0 && (n.childKeys.delete(t), n.childKeys.size === 0 && deletePolicyGraphNode(e, r));
		}
	}
}
/** Applies issuer→subject policy mappings at the current depth, or deletes mapped nodes when disallowed. */
function applyPolicyMappingsStep(t, n, r, i) {
	let a = t.nodesByDepth[n];
	if (a === void 0) return;
	let o = /* @__PURE__ */ new Map();
	for (let t of r) {
		if (t.issuerDomainPolicy === t$1.anyPolicy || t.subjectDomainPolicy === t$1.anyPolicy) continue;
		let n = o.get(t.issuerDomainPolicy);
		n === void 0 ? o.set(t.issuerDomainPolicy, [t.subjectDomainPolicy]) : n.push(t.subjectDomainPolicy);
	}
	let s = a.get(policyNodeKey(n, t$1.anyPolicy));
	for (let [e, r] of o) {
		let o = policyNodeKey(n, e), c = a.get(o);
		if (i) {
			if (c !== void 0) {
				c.expectedPolicySet = new Set(r);
				continue;
			}
			s !== void 0 && addOrMergePolicyNode(t, a, n, e, s.qualifierSet, [...s.parentKeys], r);
		} else c !== void 0 && deletePolicyGraphNode(t, o);
	}
	prunePolicyGraph(t, n - 1);
}
/** Decrements explicitPolicy / inhibitPolicyMapping / inhibitAnyPolicy and applies policyConstraints overrides. */
function updatePolicyCounters(e, t, r) {
	r ? updateLeafPolicyCounter(e, t) : (isSelfIssued(t) || decrementPolicyCounters(e), applyPolicyCounterOverrides(e, t));
}
function updateLeafPolicyCounter(e, t) {
	decrementPositiveCounter(e, "explicitPolicy"), t.policyConstraints?.requireExplicitPolicy === 0 && (e.explicitPolicy = 0);
}
function decrementPolicyCounters(e) {
	decrementPositiveCounter(e, "explicitPolicy"), decrementPositiveCounter(e, "inhibitPolicyMapping"), decrementPositiveCounter(e, "inhibitAnyPolicy");
}
function decrementPositiveCounter(e, t) {
	e[t] > 0 && --e[t];
}
function applyPolicyCounterOverrides(e, n) {
	let r = n.policyConstraints;
	isNonNegativeInteger(r?.requireExplicitPolicy) && r.requireExplicitPolicy < e.explicitPolicy && (e.explicitPolicy = r.requireExplicitPolicy), isNonNegativeInteger(r?.inhibitPolicyMapping) && r.inhibitPolicyMapping < e.inhibitPolicyMapping && (e.inhibitPolicyMapping = r.inhibitPolicyMapping), isNonNegativeInteger(n.inhibitAnyPolicy?.skipCerts) && n.inhibitAnyPolicy.skipCerts < e.inhibitAnyPolicy && (e.inhibitAnyPolicy = n.inhibitAnyPolicy.skipCerts);
}
// ../../dist/verify/path/input.js
/**
* Resolve caller policy and name constraints before the validation walk.
*
* @module
*/
/** Merges flat and nested policy fields, with nested taking precedence. */
function resolvePolicyValidationInput(e) {
	let t = normalizeInitialPolicySet(e.initialPolicySet), n = normalizeInitialPolicySet(e.policy?.initialPolicySet);
	return {
		...t === void 0 ? {} : { initialPolicySet: t },
		...e.requireExplicitPolicy === void 0 ? {} : { requireExplicitPolicy: e.requireExplicitPolicy },
		...e.inhibitPolicyMapping === void 0 ? {} : { inhibitPolicyMapping: e.inhibitPolicyMapping },
		...e.inhibitAnyPolicy === void 0 ? {} : { inhibitAnyPolicy: e.inhibitAnyPolicy },
		...n === void 0 ? {} : { initialPolicySet: n },
		...e.policy?.requireExplicitPolicy === void 0 ? {} : { requireExplicitPolicy: e.policy.requireExplicitPolicy },
		...e.policy?.inhibitPolicyMapping === void 0 ? {} : { inhibitPolicyMapping: e.policy.inhibitPolicyMapping },
		...e.policy?.inhibitAnyPolicy === void 0 ? {} : { inhibitAnyPolicy: e.policy.inhibitAnyPolicy }
	};
}
/** Merges flat and nested name-constraint fields, with nested taking precedence. */
function resolveInitialNameConstraintsInput(e) {
	let t = e.nameConstraints?.maxNameConstraintChecks ?? e.maxNameConstraintChecks;
	return {
		...t === void 0 ? {} : { maxNameConstraintChecks: t },
		...e.permittedSubtrees === void 0 ? {} : { permittedSubtrees: e.permittedSubtrees },
		...e.excludedSubtrees === void 0 ? {} : { excludedSubtrees: e.excludedSubtrees },
		...e.nameConstraints?.permittedSubtrees === void 0 ? {} : { permittedSubtrees: e.nameConstraints.permittedSubtrees },
		...e.nameConstraints?.excludedSubtrees === void 0 ? {} : { excludedSubtrees: e.nameConstraints.excludedSubtrees }
	};
}
/** Extracts the resolved policy and name-constraint inputs for forwarding. */
function copyValidationInputs(e) {
	let t = resolvePolicyValidationInput(e), n = resolveInitialNameConstraintsInput(e);
	return {
		...hasPolicyValidationInput(t) ? { policy: t } : {},
		...hasInitialNameConstraintsInput(n) ? { nameConstraints: n } : {}
	};
}
/** Returns `true` if any policy validation field is defined. */
function hasPolicyValidationInput(e) {
	return e.initialPolicySet !== void 0 || e.requireExplicitPolicy !== void 0 || e.inhibitPolicyMapping !== void 0 || e.inhibitAnyPolicy !== void 0;
}
/** Returns `true` if any initial name constraint field is defined. */
function hasInitialNameConstraintsInput(e) {
	return e.maxNameConstraintChecks !== void 0 || e.permittedSubtrees !== void 0 || e.excludedSubtrees !== void 0;
}
/** Initializes policy and name-constraint validation state for a chain walk. */
function buildValidationState(e, t) {
	let n = createPolicyValidationState(resolvePolicyValidationInput(e), t), r = validateInitialNameConstraintsInput(resolveInitialNameConstraintsInput(e));
	return r.ok ? {
		ok: !0,
		value: {
			policy: n,
			nameConstraints: createNameConstraintValidationState(r.value)
		}
	} : r;
}
function normalizeInitialPolicySet(n) {
	if (n === void 0) return;
	if (n === "any") return n;
	if (!Array.isArray(n)) return [];
	let r = [];
	for (let t of n) {
		if (typeof t != "string") return [];
		try {
			r.push(canonicalizeOid(t));
		} catch {
			return [];
		}
	}
	return r.includes(t$1.anyPolicy) ? "any" : r;
}
function validateInitialNameConstraintsInput(e) {
	let t = validateInitialNameConstraintSubtrees(e.permittedSubtrees, "permittedSubtrees");
	if (!t.ok) return t;
	let n = validateInitialNameConstraintSubtrees(e.excludedSubtrees, "excludedSubtrees");
	return n.ok ? {
		ok: !0,
		value: {
			...e.maxNameConstraintChecks === void 0 ? {} : { maxNameConstraintChecks: e.maxNameConstraintChecks },
			...t.value === void 0 ? {} : { permittedSubtrees: t.value },
			...n.value === void 0 ? {} : { excludedSubtrees: n.value }
		}
	} : n;
}
function validateInitialNameConstraintSubtrees(e, t) {
	if (e === void 0) return { ok: !0 };
	if (!Array.isArray(e)) return invalidInitialNameConstraintsFailure(t);
	let n = [];
	for (let t of e) {
		let e = describeInvalidInitialNameConstraintForm(t);
		if (e !== void 0) return invalidInitialNameConstraintsFailure(e);
		let r = toAsciiInitialNameConstraint(t);
		if (r === void 0) return invalidInitialNameConstraintsFailure(t.base.type);
		n.push(r);
	}
	return {
		ok: !0,
		value: n
	};
}
/**
* RFC 9549 §1, RFC 9598 §6 and RFC 4985 §3: a DNS or mail domain constraint, or
* the Name of a SRVName constraint, in A-labels.
*/
function toAsciiInitialNameConstraint(e) {
	let { base: t } = e;
	if (t.type !== "dns" && t.type !== "email" && t.type !== "srv") return e;
	let r = t.type === "srv" ? normalizeLabelSeparators(t.value) : t.value, i = unconvertedConstraintPrefix(t.type, r), a = r.slice(i.length);
	if (t.type !== "srv" && a.endsWith(".")) return;
	let o = t.type === "srv" && a.length === 0 ? void 0 : domainToAscii(a, "lookup");
	if (o !== void 0 && !o.ok) return;
	let l = `${i}${o?.value ?? ""}`;
	if (!(!/^[\x20-\x7e]*$/.test(l) || t.type === "srv" && parseSrvNameRestriction(l) === void 0)) return {
		...e,
		base: {
			...t,
			value: l
		}
	};
}
/** The leading `.` of a domain constraint, or the `_Service` label of a SRVName constraint with its dot. */
function unconvertedConstraintPrefix(e, t) {
	if (e !== "srv") return t.startsWith(".") ? "." : "";
	if (!t.startsWith("_")) return "";
	let n = t.indexOf(".");
	return n < 0 ? t : t.slice(0, n + 1);
}
function describeInvalidInitialNameConstraintForm(e) {
	if (!isRecord(e)) return "invalid subtree";
	let t = e.base;
	if (!isRecord(t) || typeof t.type != "string") return "invalid subtree";
	switch (t.type) {
		case "dns": return typeof t.value == "string" ? void 0 : t.type;
		case "uri": return typeof t.value == "string" && parseUriNameConstraint(t.value) !== void 0 ? void 0 : t.type;
		case "email": return typeof t.value == "string" && !t.value.includes("@") ? void 0 : t.type;
		case "srv": return typeof t.value == "string" && t.value.length > 0 ? void 0 : t.type;
		case "directoryName": return typeof t.derHex == "string" ? void 0 : t.type;
		case "ip": return t.addressBytes instanceof Uint8Array && t.maskBytes instanceof Uint8Array ? void 0 : t.type;
		default: return t.type;
	}
}
function invalidInitialNameConstraintsFailure(e) {
	return failure("unsupported_initial_name_constraints", "initial name constraints use unsupported or malformed forms", void 0, detail({ actual: e }));
}
function isRecord(e) {
	return typeof e == "object" && !!e;
}
// ../../dist/verify/path/issuer.js
/**
* Issuer checks shared by candidate search and path validation.
*
* @module
*/
/** Returns `true` if `at` falls within the certificate's notBefore/notAfter window (inclusive). */
function isWithinValidity(e, t) {
	return e.notBefore.getTime() <= t.getTime() && t.getTime() <= e.notAfter.getTime();
}
/** Describes a date in ISO format, or `'<invalid date>'` if invalid. */
function describeDateTime(e) {
	return Number.isNaN(e.getTime()) ? "<invalid date>" : e.toISOString();
}
function authorityKeyIdentifierMismatch(e, t) {
	return e.authorityKeyIdentifier !== void 0 && t.subjectKeyIdentifier !== void 0 && e.authorityKeyIdentifier !== t.subjectKeyIdentifier;
}
/** Verifies that `certificate` was signed by `issuer`'s public key. */
function verifyCertificateSignature(e, t, n = _$1) {
	return verifyWithIssuerKey(e, t, n);
}
/** Verifies that `certificate` was signed by a bare trust anchor's key. */
function verifyTrustAnchorSignature(e, t, n = _$1) {
	return verifyWithIssuerKey(e, t, n);
}
function verifyWithIssuerKey(t, n, r) {
	return signatureCheck(() => verifySignedDataDetailed(t.signatureAlgorithmOid, t.signatureAlgorithmParametersDer, n.publicKeyAlgorithmOid, n.publicKeyParametersOid, n.subjectPublicKeyInfoDer, t.signatureValue, t.signatureValueUnusedBits, t.tbsCertificateDer, r));
}
/** Runs `verify` as a path check, reporting a runtime failure as `signature_invalid` and a decoding limit as `limit_exceeded`. */
async function signatureCheck(e) {
	let r;
	try {
		r = await e();
	} catch (e) {
		let r = decodeRefusalOf(e, i);
		if (r === void 0) throw e;
		return {
			ok: !1,
			code: r.code,
			reason: r.message
		};
	}
	return !r.ok && r.code === "verification_error" ? {
		ok: !1,
		code: "signature_invalid",
		reason: r.reason
	} : r;
}
/** The real signature checks, falling back to caller verifiers for algorithms WebCrypto cannot run. */
function signatureChecksWith(e) {
	return {
		certificate: (t, n, r) => verifyCertificateSignature(t, n, {
			verifiers: e,
			...r !== void 0 && { workingParameters: r }
		}),
		trustAnchor: (t, n) => verifyTrustAnchorSignature(t, n, { verifiers: e }),
		inheritsParameters: (t, n) => e.has(t.signatureAlgorithmOid) && explicitParameters(n.publicKeyAlgorithmParametersDer) === void 0
	};
}
// ../../dist/verify/path/working-key.js
/**
* RFC 5280 working key initialization and parameter inheritance along a path.
*
* @module
*/
/** The working key a trust anchor initializes (RFC 5280 §6.1.2 (g)-(i)). */
function anchorWorkingKey(n) {
	return {
		algorithmOid: n.publicKeyAlgorithmOid,
		parametersDer: explicitParameters(spkiAlgorithmParametersDer(n.subjectPublicKeyInfoDer))
	};
}
/**
* The working key of `path.chain[index]` along a validated path: its own key
* parameters, or those it inherits from the root or bare anchor above it.
*/
function pathWorkingKey(e, t) {
	let n = e.chain[t], r = e.chain[e.chain.length - 1];
	if (n === void 0 || r === void 0) throw Error(`no certificate at path index ${t}`);
	return {
		algorithmOid: n.publicKeyAlgorithmOid,
		parametersDer: pathWorkingParameters(e)(t)
	};
}
/** The working key a certificate used as trust anchor initializes. */
function certificateWorkingKey(e) {
	return {
		algorithmOid: e.publicKeyAlgorithmOid,
		parametersDer: explicitParameters(e.publicKeyAlgorithmParametersDer)
	};
}
/**
* RFC 5280 §6.1.4 (e)-(f): the working parameters after processing `path` from
* index `firstProcessed` down to `issuerIndex`, starting from `start`. A
* certificate with its own parameters sets them. One without keeps the working
* parameters when its algorithm matches and clears them when it differs.
*/
function workingParametersAt(e, n, r, i) {
	let { algorithmOid: a, parametersDer: o } = i;
	for (let i = r; i >= n; --i) {
		let n = e[i];
		if (n === void 0) return;
		let r = explicitParameters(n.publicKeyAlgorithmParametersDer);
		r === void 0 ? n.publicKeyAlgorithmOid !== a && (o = void 0) : o = r, a = n.publicKeyAlgorithmOid;
	}
	return o;
}
/**
* RFC 5280 §6.1.2 (g)-(i) and §6.1.4 (e)-(f) along `chain`: the working key
* parameters for the issuer at each index. The terminal certificate or the bare
* anchor initializes them.
*/
function pathWorkingParameters(e) {
	let { chain: t } = e, n = t[t.length - 1];
	if (e.anchorCertificateInChain === !1 || n === void 0) {
		let n = e.trustAnchor === void 0 ? {
			algorithmOid: "",
			parametersDer: void 0
		} : anchorWorkingKey(e.trustAnchor);
		return (e) => workingParametersAt(t, e, t.length - 1, n);
	}
	let r = certificateWorkingKey(n);
	return (e) => workingParametersAt(t, e, t.length - 2, r);
}
// ../../dist/verify/path/search.js
/**
* Depth-first path search with ranked issuers, bounded retries and diagnostic rebasing.
*
* @module
*/
/** The real signature checks, used unless a caller injects its own. */
const p$1 = signatureChecksWith(/* @__PURE__ */ new Map());
const m = {
	"specific-failure": 3,
	"untrusted-anchor": 2,
	"missing-issuer": 1,
	none: 0
};
function isMoreSignificant(e, t) {
	let n = m[e.kind], r = m[t.kind];
	return n === r ? e.path.length > t.path.length : n > r;
}
/**
* Moves a diagnostic recorded below the certificate at `nodeIndex` onto a new
* prefix ending at that same certificate. A suffix that repeats a certificate
* of the new prefix cannot form a path, so only the prefix is reported.
*/
function rebaseDiagnostic(e, t, n) {
	let r = e.path.slice(t + 1), i = new Set(n.map((e) => fingerprint(e)));
	if (r.some((e) => i.has(fingerprint(e)))) return {
		kind: "none",
		path: n
	};
	let a = [...n, ...r], o = n.length - 1 - t;
	switch (e.kind) {
		case "none":
		case "untrusted-anchor": return {
			kind: e.kind,
			path: a
		};
		case "missing-issuer": return {
			kind: "missing-issuer",
			path: a,
			missingIssuerAt: e.missingIssuerAt + o
		};
		case "specific-failure": return {
			kind: "specific-failure",
			path: a,
			failure: e.failure.index === void 0 ? e.failure : {
				...e.failure,
				index: e.failure.index + o
			}
		};
		default: throw Error(`unreachable diagnostic ${String(e)}`);
	}
}
/**
* Depth-first chain search from leaf to root. Tries all issuer candidates,
* checking validity, CA constraints, AKI, pathLength, and signatures at each
* step. Returns the first fully anchored path or the deepest partial path
* with the best failure encountered.
*/
async function buildChainInternal(t, n, r, i, o, d, m = p$1, h = e, distrust = () => Promise.resolve(void 0)) {
	let g, _ = [...n, ...r], v = /* @__PURE__ */ new Map(), y = /* @__PURE__ */ new Map(), b = new Set(r.map((e) => fingerprint(e))), x = /* @__PURE__ */ new Map();
	for (let e of i) {
		let t = canonicalDnKey(e.subject), n = x.get(t);
		n === void 0 ? x.set(t, [e]) : n.push(e);
	}
	let S = { current: {
		kind: "none",
		path: [t]
	} }, C = /* @__PURE__ */ new Map(), w = [], T = /* @__PURE__ */ new Map(), E = {
		remaining: h,
		exhausted: !1
	}, D = /* @__PURE__ */ new Map();
	_.forEach((e, t) => {
		let n = canonicalDnKey(e.subject), r = v.get(n);
		r === void 0 ? v.set(n, [e]) : r.push(e), y.set(fingerprint(e), t);
	});
	let O = fingerprint(t), k = await search(t, [t], /* @__PURE__ */ new Set([O]), 0, []);
	if (k !== void 0) return {
		chain: k,
		foundTrustedRoot: !0,
		...g === void 0 ? { anchorCertificateInChain: !0 } : {
			anchorCertificateInChain: !1,
			trustAnchor: g
		}
	};
	let A = S.current;
	if (E.exhausted) return {
		chain: A.path,
		foundTrustedRoot: !1,
		failure: d.failure("path_building_limit_exceeded", "path building stopped at its work limit", void 0, d.detail({
			expected: `at most ${h} issuer and trust-anchor checks`,
			actual: "limit reached before a trusted path was found"
		}))
	};
	switch (A.kind) {
		case "specific-failure": return {
			chain: A.path,
			foundTrustedRoot: !1,
			failure: A.failure
		};
		case "missing-issuer": return {
			chain: A.path,
			foundTrustedRoot: !1,
			missingIssuerAt: A.missingIssuerAt
		};
		case "untrusted-anchor":
		case "none": return {
			chain: A.path,
			foundTrustedRoot: !1
		};
		default: throw Error(`unreachable diagnostic ${String(A)}`);
	}
	async function search(e, t, n, r, i) {
		if (E.exhausted) return;
		let a = await distrust(e.subjectPublicKeyInfoDer);
		if (a !== void 0) {
			recordFailure(d.failure("public_key_distrusted", "certificate public key is explicitly distrusted", t.length - 1, d.detail({
				subjectCommonName: e.subject.values.commonName,
				actual: a
			})), t);
			return;
		}
		let o = await terminateAtAnchor(e, t, i);
		return o === "open" ? await searchIssuers(e, t, n, r, i) : o;
	}
	/** Ends the path at a root or a bare trust anchor, or reports `'open'` to keep searching. */
	async function terminateAtAnchor(e, t, n) {
		if (b.has(fingerprint(e)) && await verifyInheritedLinks(t, n, certificateWorkingKey(e), t.length - 2)) return t;
		let r = await matchTrustAnchor(e, x, d, t.length - 1, {
			verifyAnchor: verifyAnchorOnce,
			charge: chargeBudget,
			distrust,
			completesPath: (e) => verifyInheritedLinks(t, n, anchorWorkingKey(e), t.length - 1)
		});
		if (!E.exhausted) return r.matched ? (g = r.anchor, t) : (r.failure !== void 0 && recordFailure(r.failure, t), "open");
	}
	/**
	* Searches the issuers of `current`. A subtree that carries deferred links
	* depends on the path below it, so it skips the dead-end memo.
	*/
	async function searchIssuers(e, t, n, r, i) {
		let a = i.length === 0 ? `${fingerprint(e)}:${r}` : void 0, o = a === void 0 ? void 0 : C.get(a);
		if (o !== void 0) {
			consider(rebaseDiagnostic(o.diagnostic, o.nodeIndex, t));
			return;
		}
		let s = { best: {
			kind: "none",
			path: t
		} };
		w.push(s);
		try {
			let a = await searchBelow(e, t, n, r, i);
			if (a !== void 0) return a;
		} finally {
			w.pop();
		}
		a !== void 0 && C.set(a, {
			diagnostic: s.best,
			nodeIndex: t.length - 1
		});
	}
	/**
	* Verifies the deferred links of a completed path once its trust anchor fixes
	* the working key. `pending` holds the index of each certificate whose issuer
	* key inherits its parameters.
	*/
	async function verifyInheritedLinks(t, n, r, i) {
		for (let a of n) {
			let n = t[a], o = t[a + 1];
			if (n === void 0 || o === void 0) return !1;
			let s = workingParametersAt(t, a + 1, i, r), c = signatureResultFailure(await verifyOnce(`c:${fingerprint(n)}:${toHex(o.subjectPublicKeyInfoDer)}:${s === void 0 ? "-" : toHex(s)}`, () => m.certificate(n, o, { parametersDer: s })), n, o, a, d);
			if (c !== void 0) return recordFailure(c, t), !1;
		}
		return !0;
	}
	async function searchBelow(e, t, n, r, i) {
		let a = !1;
		for (let o of issuerCandidates(e)) {
			if (!chargeBudget()) return;
			if (!isIssuerOf(o, e)) continue;
			a = !0;
			let s = fingerprint(o);
			if (n.has(s)) continue;
			let c = await searchIssuerCandidate(e, o, s, t, n, r, i);
			if (c !== void 0) return c;
			if (E.exhausted) return;
		}
		a ? consider({
			kind: "none",
			path: t
		}) : recordMissingIssuers(e, t);
	}
	/** Yields the issuer bucket for `current`: AKI matches first, then roots, then input order. */
	function* issuerCandidates(e) {
		let t = canonicalDnKey(e.issuer), n = D.get(t);
		n === void 0 && (n = rankBucket(v.get(t) ?? [], y, b), D.set(t, n));
		let r = e.authorityKeyIdentifier;
		if (r === void 0) yield* n.ordered;
		else {
			yield* n.bySubjectKeyIdentifier.get(r) ?? [];
			for (let e of n.ordered) e.subjectKeyIdentifier !== r && (yield e);
		}
	}
	function recordMissingIssuers(e, t) {
		isSelfIssued(e) ? consider({
			kind: "untrusted-anchor",
			path: t
		}) : t.length > 1 && consider({
			kind: "missing-issuer",
			path: t,
			missingIssuerAt: t.length - 1
		});
	}
	async function searchIssuerCandidate(e, t, n, r, i, a, s) {
		let c = m.inheritsParameters(e, t), l = await evaluateIssuerCandidate(e, t, r, a, o, d, c ? deferSignature : verifySignatureOnce);
		if (!l.ok) {
			recordFailure(l.failure, r);
			return;
		}
		let u = new Set(i);
		return u.add(n), await search(t, [...r, t], u, l.nextCaBelowCount, c ? [...s, r.length - 1] : s);
	}
	function deferSignature() {
		return Promise.resolve({
			ok: !0,
			valid: !0
		});
	}
	function chargeBudget() {
		return E.remaining === 0 ? (E.exhausted = !0, !1) : (--E.remaining, !0);
	}
	function verifySignatureOnce(t, n) {
		return verifyOnce(`c:${fingerprint(t)}:${toHex(n.subjectPublicKeyInfoDer)}`, () => m.certificate(t, n));
	}
	function verifyAnchorOnce(t, n) {
		let r = `${n.publicKeyAlgorithmOid}:${n.publicKeyParametersOid ?? ""}:${toHex(n.subjectPublicKeyInfoDer)}`;
		return verifyOnce(`a:${fingerprint(t)}:${r}`, () => m.trustAnchor(t, n));
	}
	/** One signature check per distinct certificate-and-key pair for the whole search. */
	function verifyOnce(e, t) {
		let n = T.get(e);
		return n === void 0 && (n = t(), T.set(e, n)), n;
	}
	function consider(e) {
		isMoreSignificant(e, S.current) && (S.current = e);
		for (let t of w) isMoreSignificant(e, t.best) && (t.best = e);
	}
	function recordFailure(e, t) {
		consider({
			kind: "specific-failure",
			path: t,
			failure: e
		});
	}
}
/** Applies issuer constraints and signature verification to one path candidate. */
async function evaluateIssuerCandidate(e, t, n, r, i, a, o) {
	let s = evaluateIssuerConstraints(e, t, n, r, i, a);
	if (!s.ok) return s;
	let c = signatureResultFailure(await o(e, t), e, t, n.length - 1, a);
	return c === void 0 ? s : {
		ok: !1,
		failure: c
	};
}
/** The path failure for a signature check of `current` under `issuer`, if it did not pass. */
function signatureResultFailure(e, t, n, r, i) {
	if (!e.ok) return i.failure(e.code, e.reason, r, i.detail({
		subjectCommonName: t.subject.values.commonName,
		issuerCommonName: n.subject.values.commonName,
		actual: e.reason
	}));
	if (!e.valid) return i.failure("signature_invalid", "certificate signature does not verify", r, i.detail({
		subjectCommonName: t.subject.values.commonName,
		issuerCommonName: n.subject.values.commonName
	}));
}
function evaluateIssuerConstraints(e, t, i, a, o, s) {
	return isWithinValidity(t, o) ? t.basicConstraints?.ca === !0 ? evaluateIssuerKeyConstraints(e, t, i, a, s) : {
		ok: !1,
		failure: s.failure("ca_required", "issuer must be a CA certificate", i.length, s.detail({ subjectCommonName: t.subject.values.commonName }))
	} : {
		ok: !1,
		failure: s.failure("certificate_expired", "certificate not valid at requested time", i.length, s.detail({
			subjectCommonName: t.subject.values.commonName,
			expected: describeDateTime(o),
			actual: `${describeDateTime(t.notBefore)}..${describeDateTime(t.notAfter)}`
		}))
	};
}
function evaluateIssuerKeyConstraints(e, n, r, i, a) {
	if (n.keyUsage !== void 0 && !n.keyUsage.flags.includes("keyCertSign")) return {
		ok: !1,
		failure: a.failure("key_cert_sign_required", "issuer missing keyCertSign", r.length, a.detail({ subjectCommonName: n.subject.values.commonName }))
	};
	if (authorityKeyIdentifierMismatch(e, n)) return {
		ok: !1,
		failure: a.failure("authority_key_identifier_mismatch", "authorityKeyIdentifier does not match issuer subjectKeyIdentifier", r.length - 1, a.detail({
			subjectCommonName: e.subject.values.commonName,
			issuerCommonName: n.subject.values.commonName,
			expected: n.subjectKeyIdentifier,
			actual: e.authorityKeyIdentifier
		}))
	};
	let s = i + +(e.basicConstraints?.ca === !0 && !isSelfIssued(e) && r.length > 1), c = n.basicConstraints?.pathLength;
	return isNonNegativeInteger(c) && s > c ? {
		ok: !1,
		failure: a.failure("path_length_exceeded", "path length constraint exceeded", r.length, a.detail({
			subjectCommonName: n.subject.values.commonName,
			expected: String(c),
			actual: String(s)
		}))
	} : {
		ok: !0,
		nextCaBelowCount: s
	};
}
/** Orders one subject bucket once, roots first and then input order, and indexes it by SKI. */
function rankBucket(e, t, n) {
	let r = [...e].sort((e, r) => {
		let i = fingerprint(e), a = fingerprint(r), o = compareBooleans(n.has(i), n.has(a));
		return o === 0 ? (t.get(i) ?? 2 ** 53 - 1) - (t.get(a) ?? 2 ** 53 - 1) : o;
	}), i = /* @__PURE__ */ new Map();
	for (let e of r) {
		let t = e.subjectKeyIdentifier;
		if (t === void 0) continue;
		let n = i.get(t);
		n === void 0 ? i.set(t, [e]) : n.push(e);
	}
	return {
		ordered: r,
		bySubjectKeyIdentifier: i
	};
}
/** Sort comparator: `true` sorts before `false`. Returns -1, 0, or 1. */
function compareBooleans(e, t) {
	return e === t ? 0 : e ? -1 : 1;
}
/** Returns `true` if `issuer`'s subject DN semantically matches `child`'s issuer DN (RFC 5280 §7.1). */
function isIssuerOf(e, t) {
	return compareDistinguishedNames(t.issuer, e.subject);
}
async function matchTrustAnchor(e, n, r, i, { verifyAnchor: a, charge: o, distrust: s, completesPath: c }) {
	let l = n.get(canonicalDnKey(e.issuer));
	if (l === void 0) return { matched: !1 };
	let f;
	for (let n of l) {
		if (!o()) return { matched: !1 };
		if (authorityKeyIdentifierMismatch(e, n) || !compareDistinguishedNames(e.issuer, n.subject)) continue;
		let l = await s(n.subjectPublicKeyInfoDer);
		if (l !== void 0) {
			f = r.failure("public_key_distrusted", "bare trust anchor public key is explicitly distrusted", void 0, r.detail({ actual: l }));
			continue;
		}
		let u = await a(e, n);
		if (!u.ok) f ??= r.failure(u.code, u.reason, i, r.detail({
			subjectCommonName: e.subject.values.commonName,
			actual: u.reason
		}));
		else if (!u.valid) f === void 0 && (f = r.failure("signature_invalid", "certificate signature does not verify", i, r.detail({
			subjectCommonName: e.subject.values.commonName,
			actual: "certificate signature does not verify"
		})));
		else if (await c(n)) return {
			matched: !0,
			anchor: n
		};
	}
	return f === void 0 ? { matched: !1 } : {
		matched: !1,
		failure: f
	};
}
/** Cache for computed fingerprints to avoid repeated toHex() calls. */
const h = /* @__PURE__ */ new WeakMap();
/** Returns a hex fingerprint of the certificate's raw DER, used for cycle detection and dedup. */
function fingerprint(t) {
	let n = h.get(t);
	return n === void 0 && (n = toHex(t.der), h.set(t, n)), n;
}
// ../../dist/verify/path/validation.js
/**
* Validate a supplied certificate chain, its constraints and leaf purpose.
*
* @module
*/
/**
* OIDs of extensions this verifier processes during path validation.
* Per RFC 5280 §6.1, certificates with unrecognized critical extensions
* that are not in this set must be rejected.
*/
const T = /* @__PURE__ */ new Set([
	t$1.basicConstraints,
	t$1.keyUsage,
	t$1.extendedKeyUsage,
	t$1.subjectAltName,
	t$1.issuerAltName,
	t$1.nameConstraints,
	t$1.authorityKeyIdentifier,
	t$1.subjectKeyIdentifier,
	t$1.authorityInfoAccess,
	t$1.cRLDistributionPoints,
	t$1.certificatePolicies,
	t$1.policyMappings,
	t$1.policyConstraints,
	t$1.inhibitAnyPolicy,
	t$1.noRevAvail
]);
/**
* Validates a pre-built certificate chain for time, constraints, policy, and
* optionally leaf purpose. Wrap the result of {@linkcode buildCandidatePath}.
*/
async function validateCandidatePath(n$11) {
	let r = normalizeValidationChain(n$11.chain);
	if (!r.ok) {
		let { error: n$10, index: i } = r, a = decodeRefusalOf(n$10, n);
		return verifyFailureResult(a === void 0 ? failure("malformed", "certificate input is malformed", i, detail({ actual: n$10 instanceof Error ? n$10.message : "certificate input is malformed" })) : failure(a.code, a.message, i, detail({ actual: a.message })));
	}
	let i = await validateCandidatePathRaw({
		...n$11,
		chain: r.chain
	});
	return i.ok ? validateCandidatePathSuccessResult(i.policyValidation) : verifyFailureResult(i);
}
/**
* Validates a pre-built candidate path: time window, critical extensions,
* inter-certificate signatures, CA/keyUsage/AKI constraints, pathLength,
* policy processing, name constraints, and leaf purpose checks.
*
* Construction authenticates the final certificate against a trusted root
* or bare anchor. Here we recheck signatures between adjacent certificates.
*/
async function validateCandidatePathRaw(e) {
	let t = createSpkiDistrustCheck(e.distrustedSpkiSha256);
	if (e.distrustedSpkiSha256?.length && e.anchorCertificateInChain === !1 && e.trustAnchor === void 0) throw RangeError("trustAnchor is required to check distrust on a path with a bare anchor");
	let n = e.chain, i = await validatePathDistrust(e, t);
	if (i !== void 0) return i;
	let a = e.at ?? /* @__PURE__ */ new Date(), o = buildValidationState(e, n.length);
	if (!o.ok) return o;
	let s = n[0];
	if (s === void 0) return failure("issuer_not_found", "chain is empty", 0);
	let c = resolveSignatureVerifiers(e.signatureVerifiers), u = pathWorkingParameters(e), d = await validateSelfSignedLeafAllowed(s, n.length, e, {
		verifiers: c,
		workingParameters: { parametersDer: u(0) }
	});
	if (d !== void 0) return d;
	let m = await validatePathCertificates(n, a, e.rejectOversizedDisplayText === !0, c, u);
	if (m !== void 0) return m;
	let h = validatePathLengthConstraints(n);
	if (h !== void 0) return h;
	let g = validatePolicyAndNameConstraints(n, o.value, e.anchorCertificateInChain ?? !0);
	return g.ok ? validateLeaf(s, e, g.policyValidation) : g;
}
/** Checks signed certificate SPKIs and the separately supplied bare anchor. */
async function validatePathDistrust(e, t) {
	if (e.distrustedSpkiSha256?.length) {
		for (let [n, r] of e.chain.entries()) {
			let e;
			try {
				e = parseCertificateDerOrThrow(r.der);
			} catch (e) {
				return {
					...certificateSourceFailure(e, void 0),
					index: n
				};
			}
			let i = await t(e.subjectPublicKeyInfoDer);
			if (i !== void 0) return failure("public_key_distrusted", "certificate public key is explicitly distrusted", n, detail({
				subjectCommonName: e.subject.values.commonName,
				actual: i
			}));
		}
		if (e.trustAnchor !== void 0) {
			let n = await t(e.trustAnchor.subjectPublicKeyInfoDer);
			if (n !== void 0) return failure("public_key_distrusted", "bare trust anchor public key is explicitly distrusted", void 0, detail({ actual: n }));
		}
	}
}
/**
* RFC 5280 §3.2 makes a self-issued certificate self-signed only when the
* public key it binds verifies its signature, with the parameters its path
* gives that key (RFC 5280 §6.1.4 (e)).
*/
async function validateSelfSignedLeafAllowed(e, t, n, r) {
	if (t !== 1 || !isSelfIssued(e) || n.allowSelfSignedLeaf === !0) return;
	let i = await verifyCertificateSignature(e, e, r);
	if (i.ok && i.valid) return failure("self_signed_leaf_not_allowed", "self-signed leaf not allowed", 0, detail({ subjectCommonName: e.subject.values.commonName }));
}
/** Validates every certificate and issuer relationship in a candidate path. */
async function validatePathCertificates(e, t, n, r, i) {
	for (let a = 0; a < e.length; a += 1) {
		let o = e[a];
		if (o === void 0) return failure("issuer_not_found", "chain element missing", a);
		let s = validateCertificateAtPathIndex(o, a, t);
		if (s !== void 0) return s;
		if (n) {
			let e = validateDisplayTextAtPathIndex(o, a);
			if (e !== void 0) return e;
		}
		let c = await validatePathIssuerAtIndex(e, o, a, r, i);
		if (c !== void 0) return c;
	}
}
/** RFC 5280 §4.2.1.4 bounds a DisplayText at 200 characters; PKITS 4.8.19 lets the application reject a longer explicitText. */
function validateDisplayTextAtPathIndex(e, t) {
	for (let n of e.certificatePolicies ?? []) for (let r of n.policyQualifiers ?? []) {
		if (r.type !== "userNotice") continue;
		let i = [[
			"explicitText",
			"explicitText",
			r.oversizedExplicitText
		], [
			"noticeRefOrganization",
			"noticeRef organization",
			r.noticeRef?.oversizedOrganization
		]];
		for (let [r, a, o] of i) if (o !== void 0) return failure("display_text_oversized", `certificate policy ${n.policyIdentifier} carries a user notice ${a} of ${String(o.characters)} characters`, t, detail({
			subjectCommonName: e.subject.values.commonName,
			expected: String(o.limit),
			actual: String(o.characters),
			userNoticeField: r
		}));
	}
}
async function validatePathIssuerAtIndex(e, t, n, r, i) {
	if (n === e.length - 1) return;
	let a = e[n + 1];
	return a === void 0 ? failure("issuer_not_found", "issuer missing", n) : await validateIssuerAtPathIndex(t, a, n, r, i(n + 1));
}
/** Counts non-self-issued CA certificates in positions 1..(index-1) for pathLength checking. */
function countCaCertificatesBelowParsed(e, t) {
	let n = 0;
	for (let r = 1; r < t; r += 1) {
		let t = e[r];
		t?.basicConstraints?.ca === !0 && !isSelfIssued(t) && (n += 1);
	}
	return n;
}
function validatePathLengthConstraints(e) {
	for (let t = 1; t < e.length; t += 1) {
		let n = e[t];
		if (n === void 0) return failure("issuer_not_found", "chain element missing", t);
		let r = countCaCertificatesBelowParsed(e, t), i = n.basicConstraints?.pathLength;
		if (isNonNegativeInteger(i) && r > i) return pathLengthExceededFailure(n, t, i, r);
	}
}
function pathLengthExceededFailure(e, t, n, r) {
	return failure("path_length_exceeded", "path length constraint exceeded", t, detail({
		subjectCommonName: e.subject.values.commonName,
		expected: String(n),
		actual: String(r)
	}));
}
function validatePolicyAndNameConstraints(e, t, n) {
	let r = evaluatePolicyChain(e, t.policy, n);
	if (!r.ok) return failure(r.error.code, r.error.message, 0, detail({
		expected: r.error.details?.expected,
		actual: r.error.details?.actual
	}));
	let i = evaluateNameConstraints(e, t.nameConstraints, n);
	return i.ok ? {
		ok: !0,
		policyValidation: r.value
	} : i;
}
function validateCertificateAtPathIndex(e, t, n) {
	if (!isWithinValidity(e, n)) return failure("certificate_expired", "certificate not valid at requested time", t, detail({
		subjectCommonName: e.subject.values.commonName,
		expected: describeDateTime(n),
		actual: `${describeDateTime(e.notBefore)}..${describeDateTime(e.notAfter)}`
	}));
	let r = validateCriticalExtensions(e, t);
	if (r !== void 0) return r;
	let i = findNoRevAvailConflict(e);
	return i === void 0 ? validateEcDomainParametersAtPathIndex(e, t) : failure("no_rev_avail_conflict", `certificate carries noRevAvail with ${i}`, t, detail({
		subjectCommonName: e.subject.values.commonName,
		actual: i
	}));
}
/**
* RFC 9608 §3: a relying party MUST consider a certificate carrying noRevAvail
* invalid when it also asserts cA, points at a CRL, or names an OCSP responder.
*/
function findNoRevAvailConflict(e) {
	if (e.noRevAvail === !0) {
		if (e.basicConstraints?.ca === !0) return "basicConstraints cA TRUE";
		if (e.crlDistributionPoints !== void 0) return "cRLDistributionPoints";
		if (e.extensions.some((e) => e.oid === t$1.freshestCRL)) return "freshestCRL";
		if (e.authorityInfoAccess?.some((e) => e.method === "ocsp") === !0) return "an id-ad-ocsp authorityInfoAccess entry";
	}
}
/**
* RFC 5480 §2.1.1 admits only the namedCurve alternative of ECParameters, and
* requires clients to reject a certificate whose elliptic curve domain
* parameters are not present.
*/
function validateEcDomainParametersAtPathIndex(e, t) {
	if (e.publicKeyAlgorithmOid === t$1.ecPublicKey && e.publicKeyParametersOid === void 0) return failure("ec_domain_parameters_missing", "elliptic curve public key carries no namedCurve domain parameters", t, detail({
		subjectCommonName: e.subject.values.commonName,
		expected: "namedCurve OBJECT IDENTIFIER",
		actual: e.publicKeyAlgorithmParametersDer === void 0 ? "absent" : `tag 0x${(e.publicKeyAlgorithmParametersDer[0] ?? 0).toString(16).padStart(2, "0")}`
	}));
}
async function validateIssuerAtPathIndex(e, t, n, r, i) {
	if (!compareDistinguishedNames(e.issuer, t.subject)) return failure("issuer_not_found", "issuer distinguished name does not match the candidate issuer subject", n, detail({
		subjectCommonName: e.subject.values.commonName,
		issuerCommonName: t.subject.values.commonName
	}));
	let a = await verifyCertificateSignature(e, t, {
		verifiers: r,
		workingParameters: { parametersDer: i }
	});
	return a.ok ? a.valid ? validateIssuerConstraintsAtPathIndex(e, t, n) : failure("signature_invalid", "certificate signature does not verify", n, detail({
		subjectCommonName: e.subject.values.commonName,
		issuerCommonName: t.subject.values.commonName
	})) : failure(a.code, a.reason, n, detail({
		subjectCommonName: e.subject.values.commonName,
		issuerCommonName: t.subject.values.commonName,
		actual: a.reason
	}));
}
function validateIssuerConstraintsAtPathIndex(e, t, n) {
	if (t.basicConstraints?.ca !== !0) return failure("ca_required", "issuer must be a CA certificate", n + 1, detail({ subjectCommonName: t.subject.values.commonName }));
	if (t.keyUsage !== void 0 && !t.keyUsage.flags.includes("keyCertSign")) return failure("key_cert_sign_required", "issuer missing keyCertSign", n + 1, detail({ subjectCommonName: t.subject.values.commonName }));
	if (authorityKeyIdentifierMismatch(e, t)) return failure("authority_key_identifier_mismatch", "authorityKeyIdentifier does not match issuer subjectKeyIdentifier", n, detail({
		subjectCommonName: e.subject.values.commonName,
		issuerCommonName: t.subject.values.commonName,
		expected: t.subjectKeyIdentifier,
		actual: e.authorityKeyIdentifier
	}));
}
/** Enforces purpose-specific constraints on the leaf certificate (CA flag or EKU). */
function validateLeaf(e, t, n) {
	let r = t.purpose;
	if (r !== void 0) {
		if (r === "ca") {
			if (e.basicConstraints?.ca !== !0) return failure("ca_required", "leaf is not a CA certificate", 0, detail({ subjectCommonName: e.subject.values.commonName }));
		} else if (e.extendedKeyUsage !== void 0 && !e.extendedKeyUsage.includes(r)) return failure("extended_key_usage_invalid", `leaf missing EKU ${r}`, 0, detail({
			subjectCommonName: e.subject.values.commonName,
			expected: r,
			actual: e.extendedKeyUsage.map(formatEku).join(",")
		}));
	}
	return {
		ok: !0,
		policyValidation: n
	};
}
function validateCriticalExtensions(e, t) {
	for (let { critical: r, oid: i } of e.extensions) {
		if (!r) continue;
		let a = i === t$1.subjectAltName ? e.subjectAltNames?.find(isUninterpretedGeneralName) : void 0;
		if (!(a === void 0 && T.has(i))) return failure("unrecognized_critical_extension", a === void 0 ? `certificate contains unrecognized critical extension ${i}` : `cannot process ${a.type} in critical subjectAltName (${i})`, t, detail({
			subjectCommonName: e.subject.values.commonName,
			actual: i,
			unprocessedSubjectAltNameType: a?.type
		}));
	}
}
function isUninterpretedGeneralName(e) {
	switch (e.type) {
		case "srv": return parsePresentedSrvName(asciiLowercase(e.value)) === void 0;
		case "smtpUtf8Mailbox": return presentedSmtpUtf8MailboxDomain(e.value) === void 0;
		case "dns":
		case "ip":
		case "email":
		case "uri":
		case "directoryName":
		case "registeredID": return !1;
		case "otherName":
		case "upn":
		case "krb5PrincipalName":
		case "x400Address":
		case "ediPartyName":
		case "unknown": return !0;
	}
}
/** Wraps a policy outcome into the validate-candidate-path success result shape. */
function validateCandidatePathSuccessResult(e) {
	return {
		ok: !0,
		value: { policyValidation: e }
	};
}
/** Formats an EKU value as a human-readable string (name or raw OID). */
function formatEku(e) {
	return typeof e == "string" ? e : e.value;
}
// ../../dist/verify/path.js
/**
* Build and validate certification paths for end certificates and delegated signers.
*
* @module
*/
/** Build and validate one path with the same evaluation time in both phases. */
async function verifyPath(e) {
	let t = e.at ?? /* @__PURE__ */ new Date(), n = await buildCandidatePath({
		...e,
		at: t
	});
	if (!n.ok) return n;
	let r = await validateCandidatePath({
		chain: n.value.chain,
		anchorCertificateInChain: n.value.anchorCertificateInChain,
		...n.value.trustAnchor !== void 0 && { trustAnchor: n.value.trustAnchor },
		...e.distrustedSpkiSha256 !== void 0 && { distrustedSpkiSha256: e.distrustedSpkiSha256 },
		...e.signatureVerifiers !== void 0 && { signatureVerifiers: e.signatureVerifiers },
		at: t,
		...e.purpose !== void 0 && { purpose: e.purpose },
		...copyValidationInputs(e),
		...e.allowSelfSignedLeaf !== void 0 && { allowSelfSignedLeaf: e.allowSelfSignedLeaf },
		...e.rejectOversizedDisplayText !== void 0 && { rejectOversizedDisplayText: e.rejectOversizedDisplayText }
	});
	return r.ok ? {
		ok: !0,
		value: {
			...n.value,
			policyValidation: r.value.policyValidation
		}
	} : r;
}
/**
* Builds a signature-verified path from a leaf certificate to a trusted root.
*
* Parses the supplied certificates, walks the issuer chain, and returns the
* first path whose links pass. Each link checks the signature, the issuer's
* validity period, CA and keyCertSign constraints, path length, and key
* identifiers. {@linkcode validateCandidatePath} checks the leaf's validity
* period, unrecognized critical extensions, certificate policies, name
* constraints, and leaf purpose. The all-in-one
* {@linkcode verifyCertificateChain} also checks service identity and
* revocation.
*
* @example
* ```ts
* import { buildCandidatePath } from 'micro509';
*
* const result = await buildCandidatePath({
*   leaf: leafPem,
*   intermediates: [intermediatePem],
*   roots: [rootPem],
* });
* if (result.ok) {
*   console.log('path length:', result.value.chain.length);
* }
* ```
*/
async function buildCandidatePath(e) {
	let t = await buildCandidatePathRaw(e);
	return t.ok ? t : verifyFailureResult(t);
}
/**
* Search checks each candidate issuer before following its link.
* Leaf validity, certificate policies and name constraints are checked
* separately by {@linkcode validateCandidatePath}.
*/
async function buildCandidatePathRaw(i) {
	assertPathBuildingChecks(i.maxPathBuildingChecks);
	let o = createSpkiDistrustCheck(i.distrustedSpkiSha256), u = signatureChecksWith(resolveSignatureVerifiers(i.signatureVerifiers)), d;
	try {
		d = loadSingleCertificate(i.leaf);
	} catch (e) {
		return certificateSourceFailure(e, void 0);
	}
	let f = loadCertificatePool(i.intermediates ?? [], "intermediates");
	if (!f.ok) return f;
	let p = loadCertificatePool(i.roots, "roots");
	if (!p.ok) return p;
	let m = i.trustAnchors ?? [], h = i.at ?? /* @__PURE__ */ new Date(), g = await buildChainInternal(d, f.certificates, p.certificates, m, h, {
		failure,
		detail
	}, u, i.maxPathBuildingChecks, o), _ = g.chain;
	if (!g.foundTrustedRoot) return g.failure === void 0 ? g.missingIssuerAt === void 0 ? failure("no_trusted_root", "no trusted root found", void 0, detail({ chainCommonNames: _.map((e) => e.subject.values.commonName ?? "<unnamed>") })) : failure("issuer_not_found", "issuer certificate not found", g.missingIssuerAt, buildFailureDetails(_, g.missingIssuerAt)) : g.failure;
	let v = _[_.length - 1];
	return v === void 0 ? failure("no_trusted_root", "no trusted root found") : {
		ok: !0,
		value: {
			leaf: d,
			chain: _,
			root: v,
			...g.trustAnchor === void 0 ? { anchorCertificateInChain: !0 } : {
				anchorCertificateInChain: !1,
				trustAnchor: g.trustAnchor
			}
		}
	};
}
/** Parses exactly one certificate from a PEM/DER source. Throws if the source contains zero or multiple certificates. */
function loadSingleCertificate(e) {
	let t = parseCertificatesFromSource(e), n = t[0];
	if (n === void 0) throw Error("No certificate found");
	if (t.length !== 1) throw Error("Expected a single certificate source");
	return n;
}
function loadCertificatePool(e, n) {
	let r = [];
	for (let [i, a] of e.entries()) try {
		r.push(...parseCertificatesFromSource(a));
	} catch (e) {
		return certificateSourceFailure(e, {
			kind: n,
			position: i
		});
	}
	return {
		ok: !0,
		certificates: r
	};
}
/** Constructs failure details with subject/issuer CNs and full chain CN list. */
function buildFailureDetails(e, t) {
	let r = e[t];
	return detail({
		subjectCommonName: r?.subject.values.commonName,
		issuerCommonName: r?.issuer.values.commonName,
		chainCommonNames: e.map((e) => e.subject.values.commonName ?? "<unnamed>")
	});
}
// ../../dist/revocation/ocsp/responder.js
/**
* Resolve an OCSP signer, validate any delegated path and enforce responder authorization.
*
* @module
*/
function ocspKeyOf(e) {
	return e.kind === "certificate" ? e.certificate : e.trustAnchor;
}
function ocspCertificateOf(e) {
	return e.kind === "certificate" ? e.certificate : void 0;
}
/** Re-parses OCSP validation certificates and resolves the response signer. */
async function normalizeOcspValidationInput(t, r, i) {
	let o;
	try {
		o = r.kind === "certificate" ? {
			kind: "certificate",
			certificate: normalizeCertificate(r.certificate)
		} : r;
	} catch (t) {
		let r = decodeRefusalOf(t, n);
		return r === void 0 ? validateOcspResponseFailureResult("malformed", "issuer certificate input is malformed") : validateOcspResponseFailureResult(r.code, r.message);
	}
	try {
		let e = (t.trustedOcspResponders ?? []).map(normalizeCertificate), n = await resolveOcspResponderCertificate(t, r, i, e);
		return {
			ok: !0,
			parsedResponse: i,
			issuer: o,
			trustedResponders: e,
			signer: n === void 0 ? o : {
				kind: "certificate",
				certificate: normalizeCertificate(n)
			}
		};
	} catch (t) {
		let r = decodeRefusalOf(t, n);
		return r === void 0 ? validateOcspResponseFailureResult("malformed", "OCSP responder certificate input is malformed") : validateOcspResponseFailureResult(r.code, r.message);
	}
}
/**
* Selects the responder certificate from explicit, embedded, trusted, or issuer
* inputs. `undefined` means the bare trust anchor issuer signed the response
* with its own key.
*/
async function resolveOcspResponderCertificate(e, t, n, r) {
	let i = e.responderCertificate ?? await findMatchingOcspResponderCertificate(n.certificates, n.responderId) ?? await findMatchingOcspResponderCertificate(r, n.responderId);
	if (i !== void 0) return i;
	if (t.kind === "certificate") return n.certificates?.[0] ?? t.certificate;
	let a = n.responderId;
	return a === void 0 || await matchesOcspResponderId(a, t.trustAnchor) ? void 0 : n.certificates?.[0];
}
async function classifyOcspResponder(e, t, n, r, i, a) {
	if (r.kind === "trust_anchor" || isOcspIssuer(r.certificate, n)) return {
		kind: "issuer",
		signer: r
	};
	let o = r.certificate;
	return i.some((e) => isSameOcspCertificate(o, e)) ? {
		kind: "trusted",
		certificate: o
	} : {
		kind: "delegated",
		certificate: o,
		path: await validateDelegatedResponderPath(e, t, n, o, a)
	};
}
/**
* The key parameters a responder's signature verifies with: the issuer's
* working key, a trusted responder's own or inherited parameters, or those its
* delegated path gives it.
*/
function responderWorkingParameters(e, t) {
	return e.kind === "issuer" ? t.parametersDer : e.kind === "delegated" && e.path.ok ? e.path.parametersDer : workingParametersAt([e.certificate], 0, 0, t);
}
async function validateOcspResponderAuthorization(e, t, n, r) {
	let i = await validateOcspResponderIdBinding(t.responderId, n.kind === "issuer" ? ocspKeyOf(n.signer) : n.certificate);
	if (!i.ok) return i;
	if (n.kind !== "delegated") return;
	if (!n.path.ok) return n.path;
	let a = await validateDelegatedOcspResponder(e, n.path.issuer, n.certificate, {
		...r,
		issuerWorkingKey: n.path.issuerWorkingKey
	});
	if (a !== void 0) return a;
	for (let t of n.path.caCertificates) {
		let n = await checkDelegatedResponderRevocation(t.certificate, t.issuer, e, {
			...r,
			issuerWorkingKey: t.issuerWorkingKey
		});
		if (!n.ok) return n;
	}
}
/**
* Whether `signer` is the issuer itself: the issuer certificate, or a
* certificate carrying the bare trust anchor's name and key.
*/
function isOcspIssuer(e, t) {
	return t.kind === "certificate" ? isSameOcspCertificate(e, t.certificate) : carriesTrustAnchorKey(e, t.trustAnchor);
}
/**
* Validates a delegated responder's certification path below `issuer`, which
* starts from the issuer's working key (RFC 5280 §6.1.4 (e)), and returns the
* parameters that path gives the responder's key.
*/
async function validateDelegatedResponderPath(e, t, n, r, i) {
	let o = i.issuerWorkingKey, s = e.allowChainedResponderCertificate === !0;
	if (!s && !isDirectlyIssuedByOcspIssuer(r, ocspKeyOf(n))) return validateOcspResponseFailureResult("responder_chain_invalid", "Delegated OCSP responder must be directly issued by issuer certificate");
	let c = await verifyPath({
		leaf: r.der,
		intermediates: s ? buildOcspResponderIntermediates(t.certificates, r, ocspCertificateOf(n)) : [],
		...delegatedPathStart(n, o),
		...e.at === void 0 ? {} : { at: e.at },
		...e.signatureVerifiers !== void 0 && { signatureVerifiers: e.signatureVerifiers },
		...i.distrustedSpkiSha256 !== void 0 && { distrustedSpkiSha256: i.distrustedSpkiSha256 }
	});
	if (!c.ok) return validateOcspResponseFailureResult("responder_chain_invalid", "OCSP responder certificate chain does not validate");
	let [l, ...u] = responderPathLinks(c.value, n, o);
	return {
		ok: !0,
		parametersDer: pathWorkingKey(c.value, 0).parametersDer,
		issuer: l?.issuer ?? n,
		issuerWorkingKey: l?.issuerWorkingKey ?? o,
		caCertificates: u
	};
}
/**
* Each certificate of a delegated responder's validated path below the OCSP
* issuer, with the next certificate as its issuer and the OCSP issuer above
* the last.
*/
function responderPathLinks(e, t, n) {
	return (e.anchorCertificateInChain ? e.chain.slice(0, -1) : e.chain).map((r, i) => {
		let a = e.chain[i + 1];
		return a === void 0 ? {
			certificate: r,
			issuer: t,
			issuerWorkingKey: n
		} : {
			certificate: r,
			issuer: {
				kind: "certificate",
				certificate: a
			},
			issuerWorkingKey: pathWorkingKey(e, i + 1)
		};
	});
}
/**
* Where a delegated responder's path starts: the issuer certificate as root,
* or trust anchor information carrying the issuer's working key when the
* issuer inherits its parameters or is a bare anchor.
*/
function delegatedPathStart(e, t) {
	if (e.kind === "trust_anchor") return {
		roots: [],
		trustAnchors: [e.trustAnchor]
	};
	let n = certificateWorkingKey(e.certificate).parametersDer, i = t.parametersDer;
	return i === void 0 || n !== void 0 && bytesEqual(n, i) ? { roots: [e.certificate.der] } : {
		roots: [],
		trustAnchors: [withWorkingParameters(trustAnchorFromCertificate(e.certificate), i)]
	};
}
/** The ocspSigning and revocation checks on a delegated responder whose path validated. */
async function validateDelegatedOcspResponder(e, t, n, r) {
	if (n.extendedKeyUsage === void 0 || !n.extendedKeyUsage.includes("ocspSigning")) return validateOcspResponseFailureResult("ocsp_signing_missing", "Delegated OCSP responder lacks ocspSigning EKU");
	let i = await checkDelegatedResponderRevocation(n, t, e, r);
	return i.ok ? void 0 : i;
}
/** Searches embedded certificates for one whose subject or key hash matches the responder ID. */
async function findMatchingOcspResponderCertificate(e, t) {
	if (e !== void 0 && t !== void 0) {
		for (let n of e) if (await matchesOcspResponderId(t, n)) return n;
	}
}
/** Verifies that the signer certificate matches the response's responder ID (byName or byKeyHash). */
async function validateOcspResponderIdBinding(e, t) {
	return e === void 0 || await matchesOcspResponderId(e, t) ? { ok: !0 } : e.type === "byName" ? validateOcspResponseFailureResult("responder_id_mismatch", "OCSP responder certificate subject does not match responderID byName") : validateOcspResponseFailureResult("responder_id_mismatch", "OCSP responder certificate public key does not match responderID byKeyHash");
}
/** Returns `true` if the certificate matches the responder ID (subject name or key hash). */
async function matchesOcspResponderId(e, n) {
	return e.type === "byName" ? compareOcspResponderNames(e.name, n.subject) : toHex(await hashOcspPublicKey("SHA-1", n.subjectPublicKeyInfoDer)) === e.keyHashHex;
}
/** Identity check — same serial, issuer, subject, and SPKI. */
function isSameOcspCertificate(e, t) {
	return e.serialNumberHex === t.serialNumberHex && compareDistinguishedNames(e.issuer, t.issuer) && compareDistinguishedNames(e.subject, t.subject) && e.subjectPublicKeyInfoDer.length === t.subjectPublicKeyInfoDer.length && e.subjectPublicKeyInfoDer.every((e, n) => e === t.subjectPublicKeyInfoDer[n]);
}
/** Returns `true` if `signer` was directly issued by `issuer` (name + AKI match). */
function isDirectlyIssuedByOcspIssuer(e, t) {
	return !(!compareDistinguishedNames(e.issuer, t.subject) || e.authorityKeyIdentifier !== void 0 && t.subjectKeyIdentifier !== void 0 && e.authorityKeyIdentifier !== t.subjectKeyIdentifier);
}
/** Filters embedded certificates to produce an intermediate chain (excluding signer and issuer). */
function buildOcspResponderIntermediates(e, t, n) {
	if (e === void 0) return [];
	let r = [];
	for (let i of e) isSameOcspCertificate(i, t) || n !== void 0 && isSameOcspCertificate(i, n) || r.push(i.der);
	return r;
}
/** RDN-by-RDN responder name comparison with RFC 4518 string prep. */
function compareOcspResponderNames(e, t) {
	if (e.rdns.length !== t.rdns.length) return !1;
	for (let n = 0; n < e.rdns.length; n += 1) {
		let r = e.rdns[n], i = t.rdns[n];
		if (r === void 0 || i === void 0 || !compareOcspRelativeDistinguishedNames(r, i)) return !1;
	}
	return !0;
}
/** Set-equality comparison for RDN attribute sets (order-independent). */
function compareOcspRelativeDistinguishedNames(e, t) {
	if (e.attributes.length !== t.attributes.length) return !1;
	let n = Array.from({ length: t.attributes.length }, () => !1);
	for (let r of e.attributes) {
		let e = !1;
		for (let i = 0; i < t.attributes.length; i += 1) {
			let a = t.attributes[i];
			if (!(a === void 0 || n[i]) && compareOcspNameAttributeValue(r, a)) {
				n[i] = !0, e = !0;
				break;
			}
		}
		if (!e) return !1;
	}
	return !0;
}
/** Compares two name attributes with RFC 4518 string prep for directory-string types. */
function compareOcspNameAttributeValue(e, t) {
	if (e.oid !== t.oid) return !1;
	if (isOcspDirectoryStringTag(e.valueTag) && isOcspDirectoryStringTag(t.valueTag)) {
		let n = prepareOcspNameCompareString(e.value), r = prepareOcspNameCompareString(t.value);
		return n === void 0 || r === void 0 ? !1 : n === r;
	}
	return e.valueTag === t.valueTag && e.value === t.value;
}
/** Returns `true` for UTF8String (0x0c) and PrintableString (0x13). */
function isOcspDirectoryStringTag(e) {
	return e === 12 || e === 19;
}
/** NFKC-normalises, lowercases, trims, and collapses whitespace for RFC 4518 name comparison. */
function prepareOcspNameCompareString(e) {
	let t = e.normalize("NFKC");
	if (!/[^\P{Cc}\t\n\r]/u.test(t)) return t.toLowerCase().trim().replace(/\s+/gu, " ");
}
// ../../dist/revocation/ocsp/response.js
/**
* Read OCSP responses, signed ResponseData and embedded certificates.
*
* @module
*/
/** Throwing core for {@linkcode parseOcspResponseDer}. */
function parseOcspResponseDerOrThrow(r) {
	let o = readSequenceChildren(r, { maxDepth: 64 });
	if (o.length < 1 || o.length > 2) throw Error("Malformed OCSP response");
	let l = requireElement(o[0], "responseStatus");
	if (l.tag !== 10) throw Error("responseStatus must use ENUMERATED");
	let u = ocspResponseStatusFromCode(decodeNonNegativeIntegerNumber(l.value, "OCSP responseStatus")), d = o[1];
	if (d === void 0) return {
		der: new Uint8Array(r),
		responseStatus: u
	};
	if (d.tag !== 160) throw Error("Malformed OCSP response");
	let h = childrenOf(r, d), g = requireElement(h[0], "responseBytes");
	if (h.length !== 1 || g.tag !== 48) throw Error("Malformed OCSP response");
	let _ = childrenOf(r, g);
	if (_.length !== 2) throw Error("responseBytes must contain responseType and response");
	let v = requireElement(_[0], "responseType"), y = requireElement(_[1], "response");
	if (y.tag !== 4) throw Error("response must use OCTET STRING");
	let b = decodeObjectIdentifier(v.value);
	if (b !== t$1.ocspBasicResponse) return {
		der: new Uint8Array(r),
		responseStatus: u,
		responseTypeOid: b
	};
	let x = y.value, S = readSequenceChildren(x);
	if (S.length < 3 || S.length > 4) throw Error("Malformed BasicOCSPResponse");
	let C = requireElement(S[0], "responseData"), w = requireElement(S[1], "signatureAlgorithm"), T = requireElement(S[2], "signatureValue"), E = S[3];
	if (E !== void 0 && E.tag !== 160) throw Error("Malformed BasicOCSPResponse");
	let D = childrenOf(x, w), { oid: O, parametersDer: k } = encodedAlgorithmIdentifier(x, decodeAlgorithmFields(D, "signatureAlgorithm OID")), A = x.slice(C.start - C.headerLength, C.end), j = parseSignedOcspResponseData(A);
	return {
		der: new Uint8Array(r),
		responseStatus: u,
		responseTypeOid: b,
		responseDataDer: A,
		responderId: j.responderId,
		signatureAlgorithmOid: O,
		...k === void 0 ? {} : { signatureAlgorithmParametersDer: k },
		signatureAlgorithmName: describeSignatureAlgorithm(O, k),
		...signatureBits(T),
		producedAt: j.producedAt,
		responses: j.responses,
		...j.nonce === void 0 ? {} : { nonce: j.nonce },
		...E?.tag === 160 ? { certificates: parseEmbeddedCertificates(x, E) } : {}
	};
}
/**
* Decodes a PEM-encoded OCSP response (`-----BEGIN OCSP RESPONSE-----`).
*
* @example
* ```ts
* import { parseOcspResponsePemOrThrow } from 'micro509';
*
* const resp = parseOcspResponsePemOrThrow(pemString);
* if (resp.responseStatus === 'successful') {
*   for (const entry of resp.responses ?? []) {
*     console.log(entry.certId.serialNumberHex, entry.certStatus);
*   }
* }
* ```
*/
function parseOcspResponsePemOrThrow(e) {
	return parseOcspResponseDerOrThrow(pemDecodeOrThrow("OCSP RESPONSE", e));
}
/**
* Decodes a DER-encoded OCSP response into a structured {@linkcode ParsedOcspResponse}.
*
* Returns a typed failure (`code: 'malformed'`) on malformed input. For the
* throwing form use {@linkcode parseOcspResponseDerOrThrow}.
*/
function parseOcspResponseDer(e) {
	try {
		return successResult(parseOcspResponseDerOrThrow(e));
	} catch (e) {
		return rethrowIfInvariant(e), decodeFailureResult(e, n, "Malformed OCSP response");
	}
}
/**
* Decodes a PEM-encoded OCSP response (`-----BEGIN OCSP RESPONSE-----`).
*
* Returns a typed failure (`code: 'malformed'`) on malformed input. For the
* throwing form use {@linkcode parseOcspResponsePemOrThrow}.
*/
function parseOcspResponsePem(e) {
	try {
		return successResult(parseOcspResponsePemOrThrow(e));
	} catch (e) {
		return rethrowIfInvariant(e), decodeFailureResult(e, n, "Malformed OCSP response");
	}
}
/** Accepts PEM, DER, or already-parsed OCSP response and returns a parsed response. */
function normalizeOcspResponse(e) {
	if (typeof e == "string") return parseOcspResponsePemOrThrow(e);
	if (e instanceof Uint8Array) return parseOcspResponseDerOrThrow(e);
	if (hasReparseableOcspResponseShape(e)) return parseOcspResponseDerOrThrow(new Uint8Array(e.der));
	throw Error("OCSP response input is malformed");
}
function parseSignedOcspResponseData(e) {
	let t = readSequenceChildren(e);
	if (t.length < 3 || t.length > 5) throw Error("Malformed OCSP responseData");
	let r = 0;
	if (t[r]?.tag === 160) {
		let a = requireElement(t[r], "version"), o = childrenOf(e, a), c = requireElement(o[0], "version");
		if (o.length !== 1 || c.tag !== 2) throw Error("version must use INTEGER");
		if (decodeNonNegativeIntegerNumber(c.value, "OCSP response version") !== 0) throw Error("Unsupported OCSP response version");
		r += 1;
	}
	let a = parseOcspResponderId(e, requireElement(t[r], "responderID"));
	r += 1;
	let c = requireElement(t[r], "producedAt"), l = requireElement(t[r + 1], "responses");
	if (l.tag !== 48) throw Error("responses must use SEQUENCE");
	if (childrenOf(e, l).length === 0) throw Error("responses must not be empty");
	let u = t[r + 2];
	if (u !== void 0 && u.tag !== 161 || t.length !== r + 2 + (u === void 0 ? 0 : 1)) throw Error("Malformed OCSP responseData");
	let d = u === void 0 ? void 0 : parseOcspNonceFromExtensions(e, u), p = childrenOf(e, l).map((t) => parseSingleResponse(e, t));
	return assertUniqueOcspResponseCertIds(p), {
		responderId: a,
		producedAt: parseTime(c),
		responses: p,
		...d === void 0 ? {} : { nonce: d }
	};
}
/** Decodes a SingleResponse from its ASN.1 element within the ResponseData. */
function parseSingleResponse(e, t) {
	let r = childrenOf(e, t);
	if (r.length < 3 || r.length > 5) throw Error("Malformed OCSP SingleResponse");
	let i = requireElement(r[0], "certId"), a = requireElement(r[1], "certStatus"), c = requireElement(r[2], "thisUpdate"), l = 3, u = r[l]?.tag === 160 ? r[l] : void 0;
	u !== void 0 && (validateOcspSingleResponseNextUpdate(e, u), l += 1);
	let d = r[l];
	if (d !== void 0 && d.tag !== 161 || r.length !== l + (d === void 0 ? 0 : 1)) throw Error("Malformed OCSP SingleResponse");
	return {
		certId: parseOcspCertId(e.slice(i.start - i.headerLength, i.end)),
		thisUpdate: parseTime(c),
		...parseOcspSingleResponseNextUpdate(e, u),
		...parseOcspCertStatusFields(e, a)
	};
}
function parseOcspSingleResponseNextUpdate(e, t) {
	return t === void 0 ? {} : { nextUpdate: parseTime(requireElement(childrenOf(e, t)[0], "nextUpdate")) };
}
function parseOcspCertStatusFields(e, t) {
	if (t.tag === 128) {
		if (t.value.length !== 0) throw Error("OCSP good certStatus must be empty");
		return { certStatus: "good" };
	}
	if (t.tag === 130) {
		if (t.value.length !== 0) throw Error("OCSP unknown certStatus must be empty");
		return { certStatus: "unknown" };
	}
	if (t.tag !== 161) throw Error(`Unsupported OCSP certStatus tag: ${String(t.tag)}`);
	let r = childrenOf(e, t);
	if (r.length < 1 || r.length > 2) throw Error("Malformed OCSP revoked certStatus");
	return {
		certStatus: "revoked",
		revokedAt: parseTime(requireElement(r[0], "revocationTime")),
		...parseOcspRevocationReason(e, r[1])
	};
}
function parseOcspRevocationReason(e, t) {
	if (t === void 0) return {};
	if (t.tag !== 160) throw Error("Malformed OCSP revoked certStatus");
	let i = childrenOf(e, t), a = requireElement(i[0], "revocationReason");
	if (i.length !== 1 || a.tag !== 10) throw Error("revocationReason must use ENUMERATED");
	return { revocationReasonCode: decodeNonNegativeIntegerBigInt(a.value, "OCSP revocationReason") };
}
/** Decodes a ResponderID from its context-tagged ASN.1 element (byName [1] or byKeyHash [2]). */
function parseOcspResponderId(e, t) {
	switch (t.tag) {
		case 162: {
			let r = childrenOf(e, t);
			if (r.length !== 1) throw Error("ResponderID byKey must wrap exactly one OCTET STRING");
			let i = requireElement(r[0], "ResponderID byKey");
			if (i.tag !== 4) throw Error("ResponderID byKey must wrap an OCTET STRING");
			if (i.value.length !== i$1["SHA-1"].bytes) throw Error("ResponderID byKey must be a 20-byte SHA-1 KeyHash");
			return {
				type: "byKeyHash",
				keyHashHex: toHex(i.value)
			};
		}
		case 161:
			if (childrenOf(e, t).length !== 1) throw Error("ResponderID byName must wrap exactly one Name");
			return {
				type: "byName",
				name: parseResponderName(e, requireElement(childrenOf(e, t)[0], "ResponderID byName"))
			};
		default: throw Error(`Unsupported OCSP responderID tag: ${String(t.tag)}`);
	}
}
/** Decodes a Name SEQUENCE from the ResponderID byName form. */
function parseResponderName(e, t) {
	if (t.tag !== 48) throw Error("ResponderID byName must use Name SEQUENCE");
	return readName(e, t);
}
/** Decodes the optional `certs [0]` field from a BasicOCSPResponse. */
function parseEmbeddedCertificates(e, t) {
	let r = [], i = childrenOf(e, t)[0];
	if (i === void 0 || i.tag !== 48) throw Error("Malformed BasicOCSPResponse certs");
	let a = i.start;
	for (; a < i.end;) {
		let t = readElement(e, a);
		r.push(parseCertificateDerOrThrow(e.slice(a, t.end))), a = t.end;
	}
	return r;
}
/** Maps an integer response-status code to its {@linkcode OcspResponseStatus} string. */
function ocspResponseStatusFromCode(e) {
	switch (e) {
		case 0: return "successful";
		case 1: return "malformedRequest";
		case 2: return "internalError";
		case 3: return "tryLater";
		case 5: return "sigRequired";
		case 6: return "unauthorized";
		default: throw Error(`Unsupported OCSP responseStatus value: ${String(e)}`);
	}
}
function hasReparseableOcspResponseShape(e) {
	return "der" in e && e.der instanceof Uint8Array;
}
function assertUniqueOcspResponseCertIds(e) {
	let t = /* @__PURE__ */ new Set();
	for (let n of e) {
		let e = serializeCertId(n.certId);
		if (t.has(e)) throw Error("Duplicate OCSP response CertID");
		t.add(e);
	}
}
function validateOcspSingleResponseNextUpdate(e, t) {
	let r = childrenOf(e, t), i = requireElement(r[0], "nextUpdate");
	if (r.length !== 1 || i.tag !== 23 && i.tag !== 24) throw Error("nextUpdate must wrap exactly one time value");
}
// ../../dist/revocation/ocsp/signature.js
/**
* Verify signatures over the original OCSP ResponseData using the resolved key.
*
* @module
*/
/**
* Verifies the OCSP response signature against the given signer certificate.
*
* Does **not** check responder binding, freshness, or nonce — use
* {@linkcode validateOcspResponse} for full validation.
*/
async function verifyOcspResponseSignature(e, t, r = {}) {
	return await verifyOcspResponseSignatureWith(e, t, callerVerification(r.signatureVerifiers));
}
async function verifyOcspResponseSignatureWith(e, n$6, i) {
	let s;
	try {
		s = normalizeOcspResponse(e);
	} catch (e) {
		let n$5 = decodeRefusalOf(e, n);
		return n$5 === void 0 ? verifyOcspResponseFailureResult("malformed", "OCSP response signed content is malformed") : verifyOcspResponseFailureResult(n$5.code, n$5.message);
	}
	if (s.responseDataDer === void 0 || s.signatureAlgorithmOid === void 0 || s.signatureValue === void 0) return verifyOcspResponseFailureResult("signature_invalid", "OCSP response is not signed");
	let c;
	try {
		c = normalizeCertificate(n$6);
	} catch (e) {
		let n$7 = decodeRefusalOf(e, n);
		return n$7 === void 0 ? verifyOcspResponseFailureResult("malformed", "OCSP signer certificate input is malformed") : verifyOcspResponseFailureResult(n$7.code, n$7.message);
	}
	return await verifyOcspResponseSignatureByKey(s, c, i);
}
/** Verifies the signature of a parsed OCSP response with `signer`'s public key. */
async function verifyOcspResponseSignatureByKey(n$9, i, a) {
	if (n$9.responseDataDer === void 0 || n$9.signatureAlgorithmOid === void 0 || n$9.signatureValue === void 0) return verifyOcspResponseFailureResult("signature_invalid", "OCSP response is not signed");
	let o;
	try {
		o = await verifySignedDataDetailed(n$9.signatureAlgorithmOid, n$9.signatureAlgorithmParametersDer, i.publicKeyAlgorithmOid, i.publicKeyParametersOid, i.subjectPublicKeyInfoDer, n$9.signatureValue, n$9.signatureValueUnusedBits ?? 0, n$9.responseDataDer, a);
	} catch (e) {
		let n$8 = decodeRefusalOf(e, n);
		return n$8 === void 0 ? verifyOcspResponseFailureResult("signature_invalid", "OCSP response signature verification failed") : verifyOcspResponseFailureResult(n$8.code, n$8.message);
	}
	return o.ok ? o.valid ? {
		ok: !0,
		value: n$9
	} : verifyOcspResponseFailureResult("signature_invalid", "OCSP response signature does not verify") : o.code === "verification_error" ? verifyOcspResponseFailureResult("signature_invalid", "OCSP response signature verification failed") : verifyOcspResponseFailureResult("signature_invalid", "OCSP response signature uses unsupported algorithm parameters");
}
/** Builds a `VerifyOcspResponseSignatureFailureResult`. */
function verifyOcspResponseFailureResult(e, t) {
	return failureResult(e, t);
}
// ../../dist/revocation/ocsp/validate.js
/**
* Coordinate OCSP signature, responder, freshness and request coverage checks.
*
* @module
*/
/**
* Full OCSP response validation: response status check, signature verification,
* responder ID binding (byName or byKeyHash), delegated-responder chain and
* ocspSigning EKU checks, `producedAt`/`thisUpdate`/`nextUpdate` freshness,
* nonce match, and request-coverage completeness.
*
* @example
* ```ts
* import { validateOcspResponse } from 'micro509';
*
* const result = await validateOcspResponse({
*   response: ocspResponseDer,
*   issuerCertificate: caPem,
*   request: ocspRequestDer,
* });
* if (result.ok) {
*   const entry = result.value.responses?.[0];
*   console.log(entry?.certStatus); // 'good' | 'revoked' | 'unknown'
* }
* ```
*/
async function validateOcspResponse(e) {
	return await validateOcspResponseWith(e, { verifiers: resolveSignatureVerifiers(e.signatureVerifiers) });
}
/**
* {@linkcode validateOcspResponse} with resolved caller verifiers and the
* issuer's working key.
*
* @internal
*/
async function validateOcspResponseWith(e, t) {
	return await validateOcspResponseBy(e, {
		kind: "certificate",
		certificate: e.issuerCertificate
	}, t);
}
/**
* {@linkcode validateOcspResponse} for a certificate that `issuer` issued,
* which may be a bare trust anchor.
*
* @internal
*/
async function validateOcspResponseBy(n$2, i, s) {
	let y = {
		...n$2,
		at: n$2.at ?? /* @__PURE__ */ new Date()
	};
	assertCrlMaxAge(y.responderRevocationCrlMaxAgeMs), assertClockSkew(y.clockSkewMs);
	let b;
	try {
		b = normalizeOcspResponse(y.response);
	} catch (n$1) {
		let r = decodeRefusalOf(n$1, n);
		return r === void 0 ? validateOcspResponseFailureResult("malformed", "OCSP response signed content is malformed") : validateOcspResponseFailureResult(r.code, r.message);
	}
	if (b.responseStatus !== "successful") return validateOcspResponseFailureResult("response_status_invalid", `OCSP response status is ${b.responseStatus}`);
	let x = await normalizeOcspValidationInput(y, i, b);
	if (!x.ok) return x;
	let { issuer: S, trustedResponders: C, signer: w } = x, T = s.issuerWorkingKey ?? (S.kind === "certificate" ? certificateWorkingKey(S.certificate) : anchorWorkingKey(S.trustAnchor)), E = {
		...s,
		issuerWorkingKey: T,
		deltaBudget: s.deltaBudget ?? { remaining: 32 }
	}, D = await classifyOcspResponder(y, b, S, w, C, E), O = await verifyOcspResponseSignatureByKey(b, ocspKeyOf(w), {
		verifiers: s.verifiers,
		workingParameters: { parametersDer: responderWorkingParameters(D, T) }
	});
	if (!O.ok) return validateOcspResponseFailureResult(O.code, O.message);
	let k = await validateOcspResponderAuthorization(y, b, D, E);
	if (k !== void 0) return k;
	let A = y.at ?? /* @__PURE__ */ new Date(), j = y.clockSkewMs ?? 0, M = await validateOcspResponseFreshness(b, certIdIssuerKey(S), {
		at: A,
		skew: j,
		profile: y.profile ?? "rfc6960"
	});
	if (M !== void 0) return M;
	if (hasDuplicateOcspResponseCertificateSerial(b.responses ?? [])) return validateOcspResponseFailureResult("signature_invalid", "OCSP response contains multiple status entries for the same certificate");
	if (y.request !== void 0) {
		let e = validateOcspRequestCoverage(y.request, b);
		if (e !== void 0) return e;
	}
	return {
		ok: !0,
		value: b
	};
}
function validateOcspRequestCoverage(n$4, r) {
	let o;
	try {
		o = normalizeOcspRequest(n$4);
	} catch (n$3) {
		let r = decodeRefusalOf(n$3, n);
		return r === void 0 ? validateOcspResponseFailureResult("malformed", "OCSP request input is malformed") : validateOcspResponseFailureResult(r.code, r.message);
	}
	return o.nonce !== void 0 && o.nonce !== r.nonce ? validateOcspResponseFailureResult("nonce_mismatch", "OCSP response nonce does not match request nonce") : validateOcspRequestIdCoverage(new Set(o.requests.map((e) => serializeCertId(e))), new Set((r.responses ?? []).map((e) => serializeCertId(e.certId))), r.responses ?? []);
}
function validateOcspRequestIdCoverage(e, t, n) {
	for (let t of n) if (!e.has(serializeCertId(t.certId))) return validateOcspResponseFailureResult("request_mismatch", "OCSP response includes a certId not present in request");
	for (let n of e) if (!t.has(n)) return validateOcspResponseFailureResult("request_mismatch", "OCSP response does not cover every requested certId");
}
function hasDuplicateOcspResponseCertificateSerial(e) {
	let t = /* @__PURE__ */ new Set();
	for (let n of e) {
		let e = n.certId.serialNumberHex.toLowerCase();
		if (t.has(e)) return !0;
		t.add(e);
	}
	return !1;
}
// ../../dist/revocation/evidence/context.js
/**
* Track issuer working keys, signer status and evidence limits for one validated chain.
*
* @module
*/
/**
* Parses a certificate from various source formats, returning undefined on failure.
*/
function parseCertificateSafe(e) {
	try {
		return parseCertificateFromSource(e);
	} catch {
		return;
	}
}
/**
* Compares two certificates by DER bytes for identity.
* Reference equality fails when same cert is parsed from different sources.
*/
function sameCertificate(e, t) {
	if (e.der.length !== t.der.length) return !1;
	for (let n = 0; n < e.der.length; n++) if (e.der[n] !== t.der[n]) return !1;
	return !0;
}
/** Caller verification for a signature by `signer`, with its working key parameters. */
function signerVerification(e, t) {
	return {
		verifiers: e.verifiers,
		workingParameters: { parametersDer: t.kind === "trust_anchor" ? anchorWorkingKey(t.trustAnchor).parametersDer : e.workingKeyOf(t.certificate).parametersDer }
	};
}
/**
* Working keys along `chain`: a member inherits key parameters from the members
* above it (RFC 5280 §6.1.4 (e)); any other certificate keeps its own.
*/
function chainWorkingKeys(e, t) {
	let n = e[e.length - 1];
	return (r) => {
		let o = e.findIndex((e) => sameCertificate(e, r));
		return n === void 0 || o < 0 ? certificateWorkingKey(r) : {
			algorithmOid: r.publicKeyAlgorithmOid,
			parametersDer: t === void 0 ? workingParametersAt(e, o, e.length - 2, certificateWorkingKey(n)) : workingParametersAt(e, o, e.length - 1, t)
		};
	};
}
/** A cache key for a certificate: its DER, so two certificates never share one. */
function certCacheKey(e) {
	return toHex(e.der);
}
function evidenceParseError(t, r) {
	return {
		kind: "parse_error",
		code: decodeRefusalOf(t, n)?.code ?? "malformed",
		message: t instanceof Error ? t.message : r
	};
}
/** Returns the later of two evidence timestamps, tolerating an empty accumulator. */
function laterEvidenceDate(e, t) {
	return e === void 0 || t.getTime() > e.getTime() ? t : e;
}
/**
* The signer validation state shared by every certificate check of one
* {@linkcode checkChainRevocation} call, with its delta CRL budget and the
* caller's distrust list as it stood when the call began.
*/
function signerValidationContext(e, t) {
	let { chain: n, policy: i } = e, a = /* @__PURE__ */ new Map(), o = chainWorkingKeys(n, e.trustAnchor === void 0 ? void 0 : anchorWorkingKey(e.trustAnchor));
	return {
		cache: /* @__PURE__ */ new Map(),
		chain: n,
		crls: e.crls ?? [],
		extraCertificates: e.extraCertificates ?? [],
		at: e.at,
		crlMaxAgeMs: i?.crlMaxAgeMs,
		clockSkewMs: i?.clockSkewMs,
		unrecognizedReasonCode: i?.unrecognizedReasonCode ?? "revoked",
		crlSignerSelfEvidence: i?.crlSignerSelfEvidence ?? "delegated",
		unreadSupersededDeltaCrls: i?.unreadSupersededDeltaCrls ?? "indeterminate",
		signatureVerifiers: e.signatureVerifiers,
		distrustedSpkiSha256: e.distrustedSpkiSha256 === void 0 ? void 0 : [...e.distrustedSpkiSha256],
		verifiers: t,
		deltaBudget: { remaining: 32 },
		workingKeyOf: (e) => a.get(certCacheKey(e)) ?? o(e),
		pathKeys: a,
		pathIssuers: /* @__PURE__ */ new Map(),
		trustAnchor: e.trustAnchor
	};
}
// ../../dist/revocation/evidence/crl-signer.js
function sameIssuer(e, t) {
	return e.kind === "certificate" && t.kind === "certificate" ? sameCertificate(e.certificate, t.certificate) : e.kind === "trust_anchor" && t.kind === "trust_anchor" && e.trustAnchor === t.trustAnchor;
}
/** `certificate` as an issuer: the bare trust anchor when it carries the anchor's name and key. */
function issuerOf(e, t) {
	return t !== void 0 && carriesTrustAnchorKey(e, t) ? {
		kind: "trust_anchor",
		trustAnchor: t
	} : {
		kind: "certificate",
		certificate: e
	};
}
/**
* Yields every certificate that could have signed the given CRL, AKI/SKI
* matches before DN matches. All candidates are returned so a certificate whose
* subject DN collides with the genuine CRL issuer cannot shadow it: each is
* tried against the CRL signature and its own path to the trust anchor.
*/
function findIndirectCrlIssuers(e, t, n) {
	let r = [];
	for (let e of t) {
		let t = parseCertificateSafe(e);
		t !== void 0 && r.push(t);
	}
	let i = [...r, ...n], s = [], push = (e) => {
		s.some((t) => sameCertificate(t, e)) || s.push(e);
	};
	if (e.authorityKeyIdentifier !== void 0) for (let t of i) t.subjectKeyIdentifier !== void 0 && e.authorityKeyIdentifier.toLowerCase() === t.subjectKeyIdentifier.toLowerCase() && push(t);
	for (let t of i) e.issuer.derHex === t.subject.derHex && push(t);
	return s;
}
/**
* RFC 5280 §6.3.3(f): confirms the CRL issuer certificate has a valid
* certification path to the same trust anchor as the certificate under test. A
* signer already inside the validated chain is authorized by construction. The
* path check runs without revocation to avoid unbounded recursion.
*/
async function crlSignerChainsToAnchor(e, t, n, r, i) {
	if (e.kind === "trust_anchor") return !0;
	let s = e.certificate;
	if (t.some((e) => sameCertificate(e, s))) return !0;
	if (i.trustAnchor !== void 0) return await chainsToBareAnchor(s, t, n, r, i.trustAnchor, i);
	let c = t[t.length - 1];
	if (c === void 0) return !1;
	let l = [], addCandidate = (e) => {
		sameCertificate(e, s) || sameCertificate(e, c) || l.some((t) => sameCertificate(t, e)) || l.push(e);
	};
	for (let e = 0; e < t.length - 1; e += 1) {
		let n = t[e];
		n !== void 0 && addCandidate(n);
	}
	for (let e of n) {
		let t = parseCertificateSafe(e);
		t !== void 0 && addCandidate(t);
	}
	let d = await verifyPath({
		leaf: s.der,
		intermediates: l.map((e) => e.der),
		roots: [c.der],
		at: r,
		...signerPathOptions(i)
	});
	return d.ok && recordPathKeys(d.value, i), d.ok;
}
/**
* Remembers the working key (RFC 5280 §6.1.4 (e)) and the issuer that a
* signer's validated path gives each of its certificates outside the checked
* chain.
*/
function recordPathKeys(e, t) {
	e.chain.forEach((n, r) => {
		if (t.chain.some((e) => sameCertificate(e, n))) return;
		let a = certCacheKey(n);
		t.pathKeys.set(a, pathWorkingKey(e, r));
		let s = e.chain[r + 1];
		s === void 0 ? e.anchorCertificateInChain || t.pathIssuers.set(a, {
			kind: "trust_anchor",
			trustAnchor: e.trustAnchor
		}) : t.pathIssuers.set(a, issuerOf(s, t.trustAnchor));
	});
}
/**
* {@linkcode crlSignerChainsToAnchor} below a bare trust anchor: every chain
* certificate is a candidate intermediate, and the anchor ends the path.
*/
async function chainsToBareAnchor(e, t, n, r, i, a) {
	let s = [];
	for (let r of [...t, ...n.flatMap(parsedOrEmpty)]) !sameCertificate(r, e) && !s.some((e) => sameCertificate(e, r)) && s.push(r);
	let c = await verifyPath({
		leaf: e.der,
		intermediates: s.map((e) => e.der),
		roots: [],
		trustAnchors: [i],
		at: r,
		...signerPathOptions(a)
	});
	return c.ok && recordPathKeys(c.value, a), c.ok;
}
/** The caller's verifiers and distrust for a signer's certification path. */
function signerPathOptions(e) {
	return {
		...e.signatureVerifiers !== void 0 && { signatureVerifiers: e.signatureVerifiers },
		...e.distrustedSpkiSha256 !== void 0 && { distrustedSpkiSha256: e.distrustedSpkiSha256 }
	};
}
function parsedOrEmpty(e) {
	let t = parseCertificateSafe(e);
	return t === void 0 ? [] : [t];
}
/**
* Validates that a CRL signer certificate is not revoked.
* Uses memoization to avoid redundant checks and detect cycles.
*/
async function validateCrlSigner(e, t) {
	if (e.kind === "trust_anchor") return "resolved-valid";
	let n = e.certificate, r = certCacheKey(n), a = t.cache.get(r);
	if (a === "visiting") return "resolved-indeterminate";
	if (a !== void 0) return a;
	if (t.cache.set(r, "visiting"), t.chain.some((e) => sameCertificate(e, n))) return t.cache.set(r, "resolved-valid"), "resolved-valid";
	let s = t.pathIssuers.get(r);
	if (s === void 0) return t.cache.set(r, "resolved-indeterminate"), "resolved-indeterminate";
	let l = revocationSkipReason(n) === void 0 ? await checkSignerRevocation(n, s, t) : "resolved-valid", u = l === "resolved-valid" ? statusBelow(await validateCrlSigner(s, t)) : l;
	return t.cache.set(r, u), u;
}
/**
* A good or exempt signer's status once its issuer's is known: RFC 5280
* §6.3.3 (f) validates the whole path of a CRL issuer, so an issuer that is
* not known good leaves the signer indeterminate. RFC 9608 §4 exempts only the
* certificate carrying noRevAvail or id-pkix-ocsp-nocheck.
*/
function statusBelow(e) {
	return e === "resolved-valid" ? "resolved-valid" : "resolved-indeterminate";
}
/**
* Checks if a CRL signer certificate is revoked by examining available CRLs.
* Recursively validates the CRL signer of any CRL used to check revocation.
*/
async function checkSignerRevocation(e, i, a) {
	let o = /* @__PURE__ */ new Set(), s = !1, c = distinctSignedCrls(a.crls.flatMap((e) => {
		try {
			return [normalizeCrl(e)];
		} catch {
			return [];
		}
	})), l = c.filter((e) => e.baseCrlNumber !== void 0);
	for (let t of c) {
		if (t.baseCrlNumber !== void 0) continue;
		let n = await checkSignerAgainstCrlAuthorities(e, i, t, l, a);
		if (n.kind === "revoked") return "resolved-revoked";
		if (n.kind === "unrecognized_reason" || n.kind === "unsettled_delta") s = !0;
		else for (let e of n.reasons) o.add(e);
	}
	return s ? "resolved-indeterminate" : coversAllDistributionPointReasons(o) ? "resolved-valid" : "resolved-indeterminate";
}
const p = {
	kind: "reasons",
	reasons: []
};
/**
* Evaluates one CRL against a signer with each key that may have signed it:
* the signer's issuer, then an indirect CRL issuer whose path validates, the
* signer itself included. The first key whose check yields evidence settles
* the CRL.
*/
async function checkSignerAgainstCrlAuthorities(e, t, n, r, i) {
	for (let a of collectCrlSignerCandidates(n, t, i.extraCertificates, i.chain, i.trustAnchor)) {
		if (!sameIssuer(a, t) && !await crlSignerChainsToAnchor(a, i.chain, i.extraCertificates, i.at, i)) continue;
		let o = await checkSignerAgainstCrl(e, a, n, r, i);
		if (o.kind !== "reasons" || o.reasons.length > 0) return o;
	}
	return p;
}
/**
* Evaluates one CRL against a signer. A CRL that does not parse or does not
* apply yields no evidence. Its `good` needs a CRL signer known good, and its
* revocation one not known revoked. A CRL the signer itself signed vouches
* for it as `crlSignerSelfEvidence` allows.
*/
async function checkSignerAgainstCrl(t, n, r, i, a) {
	let c = await checkCertificateRevocationAgainstCrlsBy(t, r, i, n, {
		at: a.at,
		...a.crlMaxAgeMs === void 0 ? {} : { maxAgeMs: a.crlMaxAgeMs },
		...a.clockSkewMs === void 0 ? {} : { clockSkewMs: a.clockSkewMs },
		unrecognizedReasonCode: a.unrecognizedReasonCode,
		unreadSupersededDeltaCrls: a.unreadSupersededDeltaCrls
	}, signerVerification(a, n), [a.deltaBudget]);
	if (c.kind === "unsettled") return { kind: "unsettled_delta" };
	let l = c.result;
	if (!l.ok) return l.code === "reason_code_unrecognized" ? { kind: "unrecognized_reason" } : p;
	let u = n.kind === "certificate" && sameCertificate(n.certificate, t);
	if (u && a.crlSignerSelfEvidence === "delegated" && !delegatesOwnStatus(t)) return l.value.status === "revoked" ? { kind: "revoked" } : p;
	let d = u ? "resolved-valid" : await validateCrlSigner(n, a);
	return l.value.status === "revoked" ? d === "resolved-revoked" ? p : { kind: "revoked" } : d === "resolved-valid" ? {
		kind: "reasons",
		reasons: l.value.coveredReasons
	} : p;
}
/** Whether `signer`'s cRLDistributionPoints names `signer` itself as cRLIssuer. */
function delegatesOwnStatus(e) {
	let t = e.subject.derHex.toLowerCase();
	return (e.crlDistributionPoints ?? []).some((e) => e.crlIssuer?.some((e) => e.type === "directoryName" && e.derHex.toLowerCase() === t) === !0);
}
/** The direct issuer first, then deduplicated indirect CRL-issuer candidates. */
function collectCrlSignerCandidates(e, t, n, r, i) {
	let a = [t], push = (e) => {
		a.some((t) => sameIssuer(t, e)) || a.push(e);
	};
	for (let t of findIndirectCrlIssuers(e, n, r)) push(issuerOf(t, i));
	return i !== void 0 && compareDistinguishedNames(e.issuer, i.subject) && push({
		kind: "trust_anchor",
		trustAnchor: i
	}), a;
}
// ../../dist/revocation/evidence/crl.js
/** The certificate that signed CRL or OCSP evidence, for its `source`. */
function signerCertificateOf(e) {
	return e.kind === "certificate" ? { signerCertificate: e.certificate } : {};
}
/** Builds the `revoked` CertificateRevocationStatus for a CRL hit. */
function buildCrlRevokedStatus(e, t, n, r, i) {
	return {
		certificate: e,
		status: "revoked",
		source: {
			kind: "crl",
			...signerCertificateOf(t),
			thisUpdate: n
		},
		revocationInfo: {
			revocationDate: r,
			...i === void 0 ? {} : { reason: i }
		}
	};
}
/**
* Runs each candidate signer through the full pipeline for one base CRL:
* signature/applicability, RFC 5280 §6.3.3(f) path to the anchor, then signer
* revocation. A candidate that verifies the signature but fails a later step
* does not shadow a subsequent usable signer, so the search continues. A
* revocation stands from a signer whose own status is indeterminate, while
* `good` needs a signer known good. Returns a revoked status when one is
* found; otherwise records good or diagnostic evidence into `state`.
*/
async function resolveBaseCrlAgainstSigners(t) {
	let { cert: n, baseCrl: r, deltaCrls: i, issuer: a, extraCertificates: o, chain: s, at: f, crlMaxAgeMs: p, clockSkewMs: m, unrecognizedReasonCode: h, signerCtx: g, state: _ } = t;
	for (let t of collectCrlSignerCandidates(r, a, o, s, g.trustAnchor)) {
		let a = await crlSignerChainsToAnchor(t, s, o, f, g), l = signerVerification(g, t);
		if (!a) {
			_.sawCrlSignerNotAuthorized ||= (await authenticateCrl(r, t, l)).ok;
			continue;
		}
		let v = await checkCrlAgainstDeltaCandidates({
			cert: n,
			baseCrl: r,
			deltaCrls: i,
			candidate: t,
			at: f,
			crlMaxAgeMs: p,
			clockSkewMs: m,
			unrecognizedReasonCode: h,
			unreadSupersededDeltaCrls: g.unreadSupersededDeltaCrls,
			budgets: [g.deltaBudget],
			state: _,
			verification: l
		});
		if (v.kind === "unusable_base") continue;
		let y = settleCrlSignerCandidate(n, t, v, await validateCrlSigner(t, g), _);
		if (y.kind === "done") return y.status;
	}
}
const f = { kind: "next" };
/**
* Settles one authorized signer candidate's outcome for a base CRL by the
* signer's own status. A revocation stands from a signer whose status is
* indeterminate, while `good` needs a signer known good.
*/
function settleCrlSignerCandidate(e, t, n, r, i) {
	if (r === "resolved-revoked") return i.sawCrlSignerRevoked = !0, f;
	let a = revokedCrlStatus(e, t, n);
	return r === "resolved-indeterminate" ? (i.sawCrlSignerIndeterminate = !0, a === void 0 ? f : {
		kind: "done",
		status: a
	}) : (n.kind === "reason_code_unrecognized" ? i.sawUnrecognizedReasonCode = !0 : n.kind === "delta_unusable" ? i.sawDeltaCrlUnusable = !0 : n.kind === "retry_limit" ? i.sawDeltaCrlRetryLimit = !0 : n.checked.value.status === "good" && recordGoodCrlEvidence(i, t, n.crlThisUpdate, n.checked.value.coveredReasons), {
		kind: "done",
		status: a
	});
}
/** The revoked status `resolved` reports for `cert`, signed by `signer`. */
function revokedCrlStatus(e, t, n) {
	return n.kind === "checked" && n.checked.value.status === "revoked" ? buildCrlRevokedStatus(e, t, n.crlThisUpdate, n.checked.value.revocationDate, n.checked.value.reasonCode) : void 0;
}
/**
* Evaluates revocation status for a single certificate using available CRLs.
* Returns both status and any execution errors encountered.
*
* Tries the chain issuer first; if that fails, searches extraCertificates
* and chain for an indirect CRL issuer that matches the CRL's AKI or issuer DN.
*
* Also validates that CRL signers are not revoked (RFC 5280 §6.3.3).
*/
async function evaluateCrlEvidence(e, t, r, o) {
	let { crls: s = [], extraCertificates: c = [], chain: l = [], at: u = /* @__PURE__ */ new Date() } = r, d = {
		executionErrors: [],
		coveredReasons: /* @__PURE__ */ new Set(),
		sawCrlSignerRevoked: !1,
		sawCrlSignerIndeterminate: !1,
		sawCrlSignerNotAuthorized: !1,
		sawStaleCrl: !1,
		sawDeltaCrlUnusable: !1,
		sawDeltaCrlRetryLimit: !1,
		sawUnrecognizedReasonCode: !1,
		sawGood: !1
	}, f = parseCrlEvidenceSources(s, d.executionErrors), p = distinctSignedCrls(f.filter((t) => t.baseCrlNumber === void 0 && isCrlApplicableTo(e, t))), m = distinctSignedCrls(f.filter((e) => e.baseCrlNumber !== void 0)), h = r.policy?.crlMaxAgeMs, g = r.policy?.clockSkewMs;
	for (let n of p) {
		let i = await resolveBaseCrlAgainstSigners({
			cert: e,
			baseCrl: n,
			deltaCrls: m,
			issuer: t,
			extraCertificates: c,
			chain: l,
			at: u,
			crlMaxAgeMs: h,
			clockSkewMs: g,
			unrecognizedReasonCode: r.policy?.unrecognizedReasonCode ?? "revoked",
			signerCtx: o,
			state: d
		});
		if (i !== void 0) return {
			status: i,
			executionErrors: d.executionErrors
		};
	}
	let _ = blockingCrlIndeterminateReasons(d);
	return _.length > 0 ? {
		status: {
			certificate: e,
			status: "indeterminate",
			indeterminateReasons: _
		},
		executionErrors: d.executionErrors
	} : d.sawGood && d.freshestGood !== void 0 ? coversAllDistributionPointReasons(d.coveredReasons) ? {
		status: {
			certificate: e,
			status: "good",
			source: {
				kind: "crl",
				...signerCertificateOf(d.freshestGood.signer),
				thisUpdate: d.freshestGood.thisUpdate
			}
		},
		executionErrors: d.executionErrors
	} : {
		status: {
			certificate: e,
			status: "indeterminate",
			indeterminateReasons: ["reason_coverage_incomplete"]
		},
		executionErrors: d.executionErrors
	} : {
		status: {
			certificate: e,
			status: "indeterminate",
			indeterminateReasons: [crlUnavailableReason(d)]
		},
		executionErrors: d.executionErrors
	};
}
/** CRL conditions that keep the status indeterminate despite `good` evidence. */
function blockingCrlIndeterminateReasons(e) {
	return [
		...e.sawDeltaCrlUnusable ? ["delta_crl_unusable"] : [],
		...e.sawDeltaCrlRetryLimit ? ["delta_crl_retry_limit_exceeded"] : [],
		...e.sawUnrecognizedReasonCode ? ["crl_reason_code_unrecognized"] : []
	];
}
/** Most specific indeterminate reason when no CRL yielded a usable verdict. */
function crlUnavailableReason(e) {
	return e.sawCrlSignerRevoked ? "crl_signer_revoked" : e.sawCrlSignerNotAuthorized ? "crl_signer_not_authorized" : e.sawCrlSignerIndeterminate ? "crl_signer_indeterminate" : e.sawStaleCrl ? "crl_expired" : "no_applicable_crl";
}
/** Parses complete and delta CRL evidence while retaining source provenance. */
function parseCrlEvidenceSources(e, t) {
	let n = [];
	for (let i of e) try {
		n.push(normalizeCrl(i));
	} catch (e) {
		t.push(evidenceParseError(e, "CRL parse failed"));
	}
	return n;
}
/**
* Checks `baseCrl`, signed by `candidate`, and its delta CRLs through
* {@linkcode checkCertificateRevocationAgainstCrlsBy}, which every CRL
* consumer shares, and maps the outcome to the chain's evidence.
*/
async function checkCrlAgainstDeltaCandidates(e) {
	let { cert: n, baseCrl: r, deltaCrls: i, candidate: a, at: o, crlMaxAgeMs: c, clockSkewMs: l, unrecognizedReasonCode: u, unreadSupersededDeltaCrls: d, budgets: f, state: p, verification: m } = e, h = await checkCertificateRevocationAgainstCrlsBy(n, r, i, a, {
		at: o,
		...c === void 0 ? {} : { maxAgeMs: c },
		...l === void 0 ? {} : { clockSkewMs: l },
		unrecognizedReasonCode: u,
		unreadSupersededDeltaCrls: d
	}, m, f);
	if (h.kind === "unsettled") return h.reason === "retry_limit" ? { kind: "retry_limit" } : { kind: "delta_unusable" };
	let g = h.result;
	return g.ok ? {
		kind: "checked",
		checked: g,
		crlThisUpdate: h.deltaCrl === void 0 ? r.thisUpdate : laterEvidenceDate(r.thisUpdate, h.deltaCrl.thisUpdate)
	} : (g.code === "stale_crl" && (p.sawStaleCrl = !0), g.code === "reason_code_unrecognized" ? { kind: "reason_code_unrecognized" } : { kind: "unusable_base" });
}
function recordGoodCrlEvidence(e, t, n, r) {
	e.sawGood = !0, (e.freshestGood === void 0 || n.getTime() > e.freshestGood.thisUpdate.getTime()) && (e.freshestGood = {
		signer: t,
		thisUpdate: n
	});
	for (let t of r) e.coveredReasons.add(t);
}
// ../../dist/revocation/evidence/ocsp.js
/** Parses an OCSP response from PEM string or DER bytes. */
function parseOcspResponseFromSource(e) {
	return typeof e == "string" ? parseOcspResponsePemOrThrow(e) : parseOcspResponseDerOrThrow(e);
}
/** Parses one OCSP source and locates the entry for the certificate under evaluation. */
function findApplicableOcspResponse(e, n) {
	let r;
	try {
		r = parseOcspResponseFromSource(e);
	} catch (e) {
		return {
			kind: "parse_error",
			error: evidenceParseError(e, "OCSP response parse failed")
		};
	}
	let i = findOcspEntry(r, n);
	return i === void 0 ? { kind: "not_applicable" } : {
		kind: "applicable",
		parsed: r,
		entry: i
	};
}
/** Builds a definitive OCSP-revoked status from a validated response entry. */
function buildOcspRevokedStatus(e, t, n, r) {
	return {
		certificate: e,
		status: "revoked",
		source: {
			kind: "ocsp",
			thisUpdate: t
		},
		revocationInfo: {
			revocationDate: n,
			...r === void 0 ? {} : { reason: r }
		}
	};
}
/** Classifies one fully validated OCSP entry for aggregation. */
function classifyValidatedOcspEntry(t, n, r) {
	if (n.certStatus === "good") return {
		kind: "good",
		thisUpdate: n.thisUpdate
	};
	if (n.certStatus === "unknown") return { kind: "unknown" };
	let i = revocationReasonFromCode(n.revocationReasonCode);
	if (r === "reject" && typeof i == "object") return { kind: "unrecognized_reason" };
	let a = buildOcspRevokedStatus(t, n.thisUpdate, n.revokedAt, i);
	return i === "certificateHold" ? {
		kind: "hold",
		evidence: {
			status: a,
			thisUpdate: n.thisUpdate
		}
	} : {
		kind: "revoked",
		status: a
	};
}
/** Builds the definitive OCSP-good result or the accumulated indeterminate result. */
function finalizeOcspEvidence(e, t, n, r) {
	return t === void 0 ? (n.size === 0 && n.add("no_applicable_ocsp"), {
		status: {
			certificate: e,
			status: "indeterminate",
			indeterminateReasons: [...n]
		},
		executionErrors: r
	}) : {
		status: {
			certificate: e,
			status: "good",
			source: {
				kind: "ocsp",
				thisUpdate: t
			}
		},
		executionErrors: r
	};
}
/** Maps a {@linkcode validateOcspResponse} failure code to an indeterminate reason. */
function ocspIndeterminateReasonFromFailure(e) {
	switch (e) {
		case "stale_response": return "ocsp_response_expired";
		case "next_update_missing": return "ocsp_next_update_missing";
		case "responder_id_mismatch":
		case "responder_chain_invalid":
		case "ocsp_signing_missing": return "ocsp_responder_not_authorized";
		case "responder_revoked": return "ocsp_responder_revoked";
		case "signature_invalid":
		case "responder_revocation_unknown":
		case "malformed":
		case "unsupported":
		case "limit_exceeded": return "ocsp_responder_indeterminate";
		case "response_status_invalid":
		case "issuer_mismatch":
		case "nonce_mismatch":
		case "request_mismatch": return "no_applicable_ocsp";
		default: throw Error(`Unhandled ValidateOcspResponse failure code: ${String(e)}`);
	}
}
/** Validation failures worth retrying with an explicit responder certificate. */
const d = /* @__PURE__ */ new Set([
	"signature_invalid",
	"responder_id_mismatch",
	"responder_chain_invalid",
	"ocsp_signing_missing",
	"malformed",
	"unsupported",
	"limit_exceeded"
]);
/** The {@linkcode validateOcspResponse} options that a chain's `policy` sets. */
function ocspPolicyOptions(e) {
	return {
		...e?.ocspResponderRevocation === void 0 ? {} : { responderRevocationPolicy: e.ocspResponderRevocation },
		...e?.crlMaxAgeMs === void 0 ? {} : { responderRevocationCrlMaxAgeMs: e.crlMaxAgeMs },
		...e?.clockSkewMs === void 0 ? {} : { clockSkewMs: e.clockSkewMs },
		...e?.ocspProfile === void 0 ? {} : { profile: e.ocspProfile },
		...e?.unrecognizedReasonCode === void 0 ? {} : { responderRevocationUnrecognizedReasonCode: e.unrecognizedReasonCode },
		...e?.unreadSupersededDeltaCrls === void 0 ? {} : { responderRevocationUnreadSupersededDeltaCrls: e.unreadSupersededDeltaCrls }
	};
}
/**
* Validates an OCSP response, retrying with caller-provided extra certificates
* as explicit responder certificates when embedded discovery fails.
*/
async function validateOcspResponseWithResponderFallback(e, t, n, a, o, s) {
	let f = {
		verifiers: s.verifiers,
		issuerWorkingKey: n.kind === "certificate" ? s.workingKeyOf(n.certificate) : anchorWorkingKey(n.trustAnchor),
		deltaBudget: s.deltaBudget,
		...s.distrustedSpkiSha256 !== void 0 && { distrustedSpkiSha256: s.distrustedSpkiSha256 }
	}, p = a.trustedOcspResponders?.filter((e) => {
		let t = parseCertificateSafe(e.issuerCertificate);
		return t === void 0 ? !1 : n.kind === "certificate" ? sameCertificate(t, n.certificate) : carriesTrustAnchorKey(t, n.trustAnchor);
	}).map((e) => e.responderCertificate), m = n.kind === "certificate" ? n : {
		...n,
		certificateIssuer: t.issuer
	}, h = {
		at: o,
		...p === void 0 ? {} : { trustedOcspResponders: p },
		...ocspPolicyOptions(a.policy),
		...a.crls === void 0 ? {} : { responderRevocationCrls: a.crls },
		...a.signatureVerifiers === void 0 ? {} : { signatureVerifiers: a.signatureVerifiers }
	}, g = await validateOcspResponseBy({
		response: e,
		...h
	}, m, f);
	if (g.ok || !d.has(g.code)) return g;
	for (let t of a.extraCertificates ?? []) {
		let n = parseCertificateSafe(t);
		if (n === void 0) continue;
		let i = await validateOcspResponseBy({
			response: e,
			...h,
			responderCertificate: n
		}, m, f);
		if (i.ok || !d.has(i.code)) return i;
	}
	return g;
}
/**
* Evaluates OCSP evidence for a single certificate (RFC 6960).
*
* Every response is fully validated — signature, responder binding and
* authorization, and freshness — via {@linkcode validateOcspResponse} before
* its status entry is trusted. Issuer binding of each CertID is enforced by
* the validator, so a serial-number match on a validated response is
* sufficient to attribute the entry to `cert`.
*/
async function evaluateOcspEvidence(e, t, n, r) {
	let { ocspResponses: i = [], at: a = /* @__PURE__ */ new Date() } = n, o = [], s = {
		reasons: /* @__PURE__ */ new Set(),
		sawUnrecognizedReason: !1
	};
	for (let c of i) {
		let i = findApplicableOcspResponse(c, e);
		if (i.kind === "parse_error") {
			o.push(i.error);
			continue;
		}
		if (i.kind === "not_applicable") continue;
		let l = await validateOcspResponseWithResponderFallback(i.parsed, e, t, n, a, r);
		if (!l.ok) {
			s.reasons.add(ocspIndeterminateReasonFromFailure(l.code));
			continue;
		}
		let u = classifyValidatedOcspEntry(e, i.entry, n.policy?.unrecognizedReasonCode ?? "revoked");
		if (u.kind === "revoked") return {
			status: u.status,
			executionErrors: o
		};
		recordOcspEvidence(s, u);
	}
	return settleOcspEvidence(e, s, o);
}
function recordOcspEvidence(e, t) {
	t.kind === "good" ? e.freshestGoodThisUpdate = laterEvidenceDate(e.freshestGoodThisUpdate, t.thisUpdate) : t.kind === "hold" ? (e.freshestHold === void 0 || t.evidence.thisUpdate.getTime() > e.freshestHold.thisUpdate.getTime()) && (e.freshestHold = t.evidence) : t.kind === "unrecognized_reason" ? e.sawUnrecognizedReason = !0 : e.reasons.add("ocsp_status_unknown");
}
/** The OCSP verdict once no response revoked the certificate outright. */
function settleOcspEvidence(e, t, n) {
	if (t.sawUnrecognizedReason) return t.reasons.add("ocsp_reason_code_unrecognized"), finalizeOcspEvidence(e, void 0, t.reasons, n);
	let { freshestGoodThisUpdate: r, freshestHold: i } = t;
	return i !== void 0 && (r === void 0 || r.getTime() <= i.thisUpdate.getTime()) ? {
		status: i.status,
		executionErrors: n
	} : finalizeOcspEvidence(e, r, t.reasons, n);
}
// ../../dist/revocation/chain.js
/**
* Walk a validated chain, combine CRL and OCSP findings, and apply the caller's revocation policy.
*
* @module
*/
/** Indeterminate reasons that keep other evidence from settling the status as `good`. */
const u = /* @__PURE__ */ new Set([
	"delta_crl_unusable",
	"delta_crl_retry_limit_exceeded",
	"crl_reason_code_unrecognized",
	"ocsp_reason_code_unrecognized"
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
async function evaluateCertificateRevocation(e, t, i, a) {
	let o = i.policy?.prefer ?? "best-available", s = await evaluateOcspEvidence(e, t, i, a), c = await evaluateCrlEvidence(e, t, i, a), l = [...s.executionErrors, ...c.executionErrors], d = o === "crl" ? [c, s] : o === "ocsp" ? [s, c] : [s, c].sort((e, t) => (t.status.source?.thisUpdate?.getTime() ?? 0) - (e.status.source?.thisUpdate?.getTime() ?? 0)), f = d.find((e) => e.status.status === "revoked");
	if (f !== void 0) return {
		status: f.status,
		executionErrors: l
	};
	let p = d.find((e) => e.status.status === "good"), m = [c, s].some((e) => e.status.indeterminateReasons?.some((e) => u.has(e)));
	if (p !== void 0 && !m) return {
		status: p.status,
		executionErrors: l
	};
	let h = /* @__PURE__ */ new Set();
	for (let e of d) for (let t of e.status.indeterminateReasons ?? []) h.add(t);
	return {
		status: {
			certificate: e,
			status: "indeterminate",
			indeterminateReasons: [...h]
		},
		executionErrors: l
	};
}
/**
* @throws RangeError when `trustAnchor` did not issue the last certificate of
* `chain`, or that certificate is the anchor's own.
*/
function assertIssuedByTrustAnchor(e, t) {
	let n = e[e.length - 1];
	if (t !== void 0 && n !== void 0) {
		if (carriesTrustAnchorKey(n, t)) throw RangeError("chain ends with the trust anchor certificate; omit it or trustAnchor");
		if (!compareDistinguishedNames(n.issuer, t.subject)) throw RangeError("trustAnchor does not name the issuer of the last chain certificate");
	}
}
/** The issuer of `chain[index]`: the next chain certificate, or the bare anchor above the last. */
function issuerAt(e, t, n) {
	let r = e[t + 1];
	return r === void 0 ? n === void 0 ? void 0 : {
		kind: "trust_anchor",
		trustAnchor: n
	} : {
		kind: "certificate",
		certificate: r
	};
}
/**
* Each certificate of `chain` that has an issuer, with that issuer. Without
* `trustAnchor` the last certificate is the anchor and has none.
*/
function certificatesWithIssuers(e, t) {
	return e.flatMap((n, r) => {
		let i = issuerAt(e, r, t);
		return i === void 0 ? [] : [{
			cert: n,
			issuer: i
		}];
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
async function checkChainRevocation(e) {
	return await checkChainRevocationAt({
		...e,
		at: e.at ?? /* @__PURE__ */ new Date()
	});
}
/** {@linkcode checkChainRevocation} with its evaluation time resolved once for every check. */
async function checkChainRevocationAt(n) {
	let { chain: r, policy: s } = n;
	assertCrlMaxAge(s?.crlMaxAgeMs), assertClockSkew(s?.clockSkewMs);
	let l = resolveSignatureVerifiers(n.signatureVerifiers);
	createSpkiDistrustCheck(n.distrustedSpkiSha256), assertIssuedByTrustAnchor(r, n.trustAnchor);
	let u = s?.mode ?? "hard-fail";
	if (r.length === 0) return {
		ok: !0,
		value: {
			decision: "allow",
			summary: {
				revokedCertificates: [],
				indeterminateCertificates: []
			},
			certificates: []
		}
	};
	let d = signerValidationContext(n, l), f = [], p = [], m = [], h = [];
	for (let { cert: e, issuer: t } of certificatesWithIssuers(r, n.trustAnchor)) {
		let r = revocationSkipReason(e);
		if (r !== void 0) {
			f.push({
				certificate: e,
				status: "skipped",
				skipReason: r
			});
			continue;
		}
		let { status: a, executionErrors: o } = await evaluateCertificateRevocation(e, t, n, d);
		f.push(a), h.push(...o), a.status === "revoked" ? p.push(e) : a.status === "indeterminate" && m.push(e);
	}
	let g = p.length > 0, _ = m.length > 0;
	return {
		ok: !0,
		value: {
			decision: g || _ && u === "hard-fail" ? "deny" : "allow",
			summary: {
				revokedCertificates: p,
				indeterminateCertificates: m
			},
			certificates: f,
			...h.length > 0 ? { executionErrors: h } : {}
		}
	};
}
export { checkCertificateRevocationAgainstCrlsBy as A, normalizeCrl as B, parseOcspRequestDerOrThrow as C, encodeOcspCertId as D, encodeOcspNonceExtensions as E, validateCertificateRevocationList as F, e$1 as G, parseCertificateRevocationListDerOrThrow as H, verifyCertificateRevocationListSignature as I, revocationReasonFromCode as K, normalizeCertificate as L, signedCrlKey as M, checkCertificateRevocationAgainstCrl as N, findOcspEntry as O, isCertificateRevoked as P, assertClockSkew as R, parseOcspRequestDer as S, parseOcspRequestPemOrThrow as T, parseCertificateRevocationListPem as U, parseCertificateRevocationListDer as V, parseCertificateRevocationListPemOrThrow as W, carriesTrustAnchorKey as _, parseOcspResponseDer as a, reparseCertificateForTrust as b, parseOcspResponsePemOrThrow as c, validateCandidatePath as d, copyValidationInputs as f, verifyFailureResult as g, failure as h, verifyOcspResponseSignature as i, distinctSignedCrls as j, hashOcspPublicKey as k, buildCandidatePath as l, detail as m, validateOcspResponse as n, parseOcspResponseDerOrThrow as o, isRecord as p, coversAllDistributionPointReasons as q, validateOcspResponseWith as r, parseOcspResponsePem as s, checkChainRevocation as t, verifyPath as u, trustAnchorFromCertificate as v, parseOcspRequestPem as w, hasOcspNoCheckExtension as x, normalizeValidationChain as y, assertCrlMaxAge as z };
