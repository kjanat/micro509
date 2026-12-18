import { i as indexedMicro509Error, l as successResult, o as micro509Error, r as indexedErrorResult, s as n, t as errorResult } from "./result-7929c1dd.js";
import { at as decodeRefusalOf } from "./asn1-af62fcb0.js";
import { t as bytesEqual } from "./bytes-ec139519.js";
import { Gt as referenceDomainToAscii, Ot as hostportHost, Tt as parsePresentedSrvName, Vt as parseIpAddressToBytes, Wt as presentedDomainToAscii, kt as uriAuthorityHost, zt as decodeIpAddress } from "./read-853b1222.js";
import { n as callerVerification } from "./sig-verify-6aac2613.js";
import { n as verifySignedDataDetailed } from "./verify-b282fb19.js";
import { R as assertClockSkew, _ as carriesTrustAnchorKey, b as reparseCertificateForTrust, f as copyValidationInputs, g as verifyFailureResult, h as failure$1, m as detail, p as isRecord, t as checkChainRevocation, u as verifyPath, y as normalizeValidationChain, z as assertCrlMaxAge } from "./chain-bd739556.js";
import { i as parseCertificateSigningRequestPemOrThrow, n as parseCertificateSigningRequestDerOrThrow } from "./read-2d32b5e8.js";
// ../../dist/verify/eku.js
/**
* Extended key usage checks on a verified chain.
*
* @module
*/
/**
* Standalone EKU check against a verified certificate chain.
* Validates that the leaf has the requested purpose and that
* intermediate CA EKU constraints (if present) permit it.
*
* @example
* ```ts
* import { checkExtendedKeyUsage } from 'micro509';
*
* const result = checkExtendedKeyUsage(chain, 'serverAuth');
* if (!result.ok) {
*   console.error(result.error.code, result.error.message);
* }
* ```
*/
function checkExtendedKeyUsage(n$5, r) {
	let a = normalizeValidationChain(n$5);
	if (!a.ok) {
		let n$4 = decodeRefusalOf(a.error, n);
		return n$4 === void 0 ? ekuCheckFailureResult("malformed", "certificate input is malformed", a.index) : ekuCheckFailureResult(n$4.code, n$4.message, a.index);
	}
	let o = a.chain, s = o[0];
	if (s === void 0) return ekuCheckFailureResult("leaf_eku_missing", "chain is empty", 0);
	if (s.extendedKeyUsage !== void 0 && !s.extendedKeyUsage.includes(r)) return ekuCheckFailureResult("leaf_eku_missing", `leaf certificate does not include EKU ${r}`, 0);
	for (let e = 1; e < o.length; e += 1) {
		let t = o[e];
		if (t !== void 0 && t.extendedKeyUsage !== void 0 && !t.extendedKeyUsage.includes(r)) return ekuCheckFailureResult("intermediate_eku_constraint", `intermediate CA at index ${String(e)} constrains EKU and does not include ${r}`, e);
	}
	return {
		ok: !0,
		value: void 0
	};
}
/** Constructs an EKU check failure result at the given chain index. */
function ekuCheckFailureResult(e, t, i) {
	let a = {
		ok: !1,
		...indexedMicro509Error(e, t, i),
		index: i
	};
	return indexedErrorResult(a);
}
// ../../dist/verify/identity.js
/**
* Service-identity matching (RFC 9525), with opt-in CN fallback from the
* obsoleted RFC 6125 §6.4.4.
*
* Compares a reference identifier (hostname, IP, URI, SRV name) against the
* presented identifiers in a certificate's SAN extension, with optional
* common-name fallback for DNS names.
*
* @module
*/
/**
* Checks whether a certificate covers the requested service identity.
*
* Delegates to {@linkcode matchCertificateServiceIdentity} — this overload
* accepts a single options object.
*
* @example
* ```ts
* const result = matchServiceIdentity({
*   certificate: parsed,
*   serviceIdentity: { type: 'dns', value: 'example.com' },
* });
* if (!result.ok) console.error(result.error.message);
* ```
*/
function matchServiceIdentity(e) {
	return matchCertificateServiceIdentity(e.certificate, e.serviceIdentity);
}
/**
* Compares a reference identifier against a certificate's SAN entries.
*
* Supports DNS (with wildcard matching), IP, URI-ID, and SRV-ID.
* For DNS, optionally falls back to subject CN when no SAN of a supported type is present.
*
* @example
* ```ts
* const result = matchCertificateServiceIdentity(parsed, {
*   type: 'ip',
*   value: '192.168.1.1',
* });
* ```
*
* @example
* ```ts
* const result = matchCertificateServiceIdentity(parsed, {
*   type: 'dns',
*   value: 'mail.example.com',
*   allowCommonNameFallback: true,
* });
* ```
*/
function matchCertificateServiceIdentity(t, n$3) {
	let r;
	try {
		r = reparseCertificateForTrust(t);
	} catch (t) {
		let n$2 = decodeRefusalOf(t, n);
		return n$2 === void 0 ? failure("malformed", "certificate input is malformed") : failure(n$2.code, n$2.message);
	}
	switch (n$3.type) {
		case "dns": return matchDnsServiceIdentity(r, n$3);
		case "ip": return matchIpServiceIdentity(r, n$3);
		case "uri": return matchScopedServiceIdentity(r, n$3, {
			parse: tryParseUriServiceIdentity,
			sanType: "uri",
			missingMessage: "URI-ID not present in SAN",
			serviceMismatchMessage: "URI scheme not present in SAN",
			domainMismatchMessage: "URI host not present in SAN"
		});
		case "srv": return matchScopedServiceIdentity(r, n$3, {
			parse: tryParseSrvServiceIdentity,
			sanType: "srv",
			missingMessage: "SRV-ID not present in SAN",
			serviceMismatchMessage: "SRV service not present in SAN",
			domainMismatchMessage: "SRV domain not present in SAN"
		});
		default: return failure("unsupported_service_identity_type", "Unsupported service identity type");
	}
}
/** Matches a DNS service identity against SANs and the explicitly enabled CN fallback. */
function matchDnsServiceIdentity(e, t) {
	if (typeof t.value != "string") return malformedServiceIdentityFailure(e, "dns", t.value);
	let n = t.value, r = e.subjectAltNames?.filter((e) => e.type === "dns") ?? [];
	return r.some((e) => matchesDnsName(e.value, n)) ? success() : matchDnsFallback(e, n, r, t.allowCommonNameFallback === !0);
}
function matchDnsFallback(e, t, n, r) {
	let i = presentedDnsIdentifierTypes(e);
	return r && i.length > 0 ? failure("common_name_fallback_suppressed", "DNS name not present in SAN; CN fallback suppressed because supported SAN identifiers exist", details(e.subject.values.commonName, t, n.map((e) => e.value).join(","), {
		presentedIdentifierTypes: i,
		commonNameFallbackReason: "suppressed_by_presented_identifier"
	})) : n.length > 0 ? failure("subject_alt_name_mismatch", "DNS name not present in SAN", details(e.subject.values.commonName, t, n.map((e) => e.value).join(","))) : r ? matchCommonNameFallback(e, t) : failure("subject_alt_name_mismatch", "DNS name not present in SAN", details(e.subject.values.commonName, t, "", { commonNameFallbackReason: "disabled" }));
}
function matchCommonNameFallback(e, t) {
	let n = e.subject.values.commonName;
	return n !== void 0 && matchesDnsName(n, t) ? success() : failure("subject_alt_name_mismatch", "DNS name not present in SAN or CN", details(n, t, n ?? "", { commonNameFallbackReason: n === void 0 ? "common_name_missing" : "common_name_mismatch" }));
}
function matchIpServiceIdentity(e, t) {
	if (typeof t.value != "string") return malformedServiceIdentityFailure(e, "ip", t.value);
	let n = tryParsePresentedIpAddress(t.value);
	return n === void 0 ? malformedServiceIdentityFailure(e, "ip", t.value) : matchParsedIpServiceIdentity(e, n);
}
function matchParsedIpServiceIdentity(e, n) {
	let r = decodeIpAddress(n), a = e.subjectAltNames?.filter((e) => e.type === "ip") ?? [], o = [];
	for (let s of a) {
		let a = tryParsePresentedIpAddress(s.value);
		if (a === void 0) return failure("subject_alt_name_mismatch", "IP address SAN is malformed", details(e.subject.values.commonName, r, `ip:${s.value}`));
		if (o.push(decodeIpAddress(a)), bytesEqual(a, n)) return success();
	}
	return failure("subject_alt_name_mismatch", "IP address not present in SAN", details(e.subject.values.commonName, r, o.join(",")));
}
function matchScopedServiceIdentity(e, t, n) {
	if (typeof t.value != "string") return malformedServiceIdentityFailure(e, t.type, t.value);
	let r = n.parse(t.value, "reference");
	if (r === void 0) return malformedServiceIdentityFailure(e, t.type, t.value);
	let i = e.subjectAltNames?.filter((e) => isScopedSubjectAltName(e, n.sanType)) ?? [], a = i.flatMap((e) => {
		let t = n.parse(e.value, "presented");
		return t === void 0 || t.serviceType !== r.serviceType ? [] : [t];
	});
	return a.some((e) => matchesServiceHost(e.host, r.host)) ? success() : scopedServiceIdentityFailure(e, r, i, a, n);
}
function isScopedSubjectAltName(e, t) {
	return e.type === t;
}
function scopedServiceIdentityFailure(e, t, n, r, i) {
	return r.length > 0 ? failure("subject_alt_name_mismatch", i.domainMismatchMessage, details(e.subject.values.commonName, serviceHostText(t.host), r.map((e) => serviceHostText(e.host)).join(","))) : n.length > 0 ? failure("service_identity_mismatch", i.serviceMismatchMessage, details(e.subject.values.commonName, t.serviceType, n.flatMap((e) => serviceTypeFromSanValue(e.value, i.parse)).join(","))) : failure("subject_alt_name_mismatch", i.missingMessage, details(e.subject.values.commonName, serviceHostText(t.host), ""));
}
function serviceTypeFromSanValue(e, t) {
	let n = t(e, "presented");
	return n === void 0 ? [] : [n.serviceType];
}
/** Compares a presented DNS identifier (possibly wildcarded) against a reference name. */
function matchesDnsName(e, t) {
	let n = normalizeDnsPattern(e), r = tryNormalizeDnsName(t);
	if (r === void 0) return !1;
	if (!n.includes("*")) return n === r;
	if (!n.startsWith("*.")) return !1;
	let i = n.slice(1);
	if (!r.endsWith(i)) return !1;
	let a = r.slice(0, r.length - i.length);
	return a.length > 0 && !a.includes(".");
}
/**
* Lowercases the ASCII letters of a presented DNS identifier and nothing else:
* RFC 9549 §2.3 compares DNS names by a case-insensitive exact match, so no
* percent-decoding, IPv4 parsing or IDNA mapping applies to what the
* certificate presents.
*/
function normalizeDnsPattern(e) {
	return e.replace(/[A-Z]/g, (e) => e.toLowerCase());
}
/**
* RFC 9525 §6.3: a reference domain name in A-labels, lowercased. Returns
* `undefined` for a name with URI delimiters or one that is not valid IDNA2008.
*/
function tryNormalizeDnsName(e) {
	if (!(e.length === 0 || /[/:?#@[\]]/.test(e))) return referenceDomainToAscii(e);
}
/** RFC 9525 §6.3 compares domain names and §6.4 compares IP addresses by their octets. */
function matchesServiceHost(e, n) {
	return e.type === "ip" ? n.type === "ip" && bytesEqual(e.bytes, n.bytes) : n.type === "dns" && matchesDnsName(e.name, n.name);
}
function serviceHostText(e) {
	return e.type === "ip" ? decodeIpAddress(e.bytes) : e.name;
}
/** Returns which SAN types (dns, uri, srv) the certificate presents, used for CN-fallback suppression. */
function presentedDnsIdentifierTypes(e) {
	let t = e.subjectAltNames ?? [], n = [];
	for (let e of [
		"dns",
		"uri",
		"srv"
	]) t.some((t) => t.type === e) && n.push(e);
	return n;
}
/** RFC 9525 §6.2: a URI-ID's scheme and the host of its authority, or of a SIP URI. */
function tryParseUriServiceIdentity(e, t) {
	let n = e.indexOf(":");
	if (n <= 0 || !/^[A-Za-z][A-Za-z0-9+.-]*$/.test(e.slice(0, n))) return;
	let r = e.slice(0, n).toLowerCase(), i = r === "sip" || r === "sips", a = uriServiceHost(i ? sipUriHost(e.slice(n + 1), t) : uriAuthorityHost(e, t), t === "presented" && !i);
	return a === void 0 ? void 0 : {
		serviceType: r,
		host: a
	};
}
/** RFC 3261 §25.1 userinfo without its "@": a non-empty user and an optional password. */
const m = /^(?:[A-Za-z0-9\-_.!~*'()&=+$,;?/]|%[0-9A-Fa-f]{2})+(?::(?:[A-Za-z0-9\-_.!~*'()&=+$,]|%[0-9A-Fa-f]{2})*)?$/;
const h = /^(?:;(?:[A-Za-z0-9\-_.!~*'()[\]/:&+$]|%[0-9A-Fa-f]{2})+(?:=(?:[A-Za-z0-9\-_.!~*'()[\]/:&+$]|%[0-9A-Fa-f]{2})+)?)*$/;
const g = /^(?:\?(?:[A-Za-z0-9\-_.!~*'()[\]/?:+$]|%[0-9A-Fa-f]{2})+=(?:[A-Za-z0-9\-_.!~*'()[\]/?:+$]|%[0-9A-Fa-f]{2})*(?:&(?:[A-Za-z0-9\-_.!~*'()[\]/?:+$]|%[0-9A-Fa-f]{2})+=(?:[A-Za-z0-9\-_.!~*'()[\]/?:+$]|%[0-9A-Fa-f]{2})*)*)?$/;
const _ = /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)*[a-z](?:[a-z0-9-]*[a-z0-9])?$/i;
/**
* RFC 3261 §25.1: the only "@" a SIP URI may hold ends its userinfo, and its
* hostport is a hostname or IP address with no escaped octets and a port of at
* least one digit. The uri-parameters and headers after it follow their
* grammar, with every "%" opening an escaped octet (§19.1.2), and no parameter
* name appears twice (§19.1.1). RFC 5922 §7.1 forbids accepting a presented
* SIP URI with a userpart as a SIP domain identity.
*/
function sipUriHost(e, t) {
	let n = e.indexOf("@"), r = e.slice(n + 1), i = r.split(/[;?]/, 1)[0] ?? "", a = r.slice(i.length), s = a.includes("?") ? a.indexOf("?") : a.length, c = a.slice(0, s);
	if (n >= 0 && t === "presented" || n >= 0 && !m.test(e.slice(0, n)) || !h.test(c) || !g.test(a.slice(s)) || hasRepeatedParameter(c) || i.includes("%") || i.endsWith(":")) return { type: "invalid" };
	let l = hostportHost(i, t);
	return l.type === "ip" || l.type === "dns" && _.test(l.name) ? l : { type: "invalid" };
}
/** RFC 3261 §19.1.4 compares parameter names without regard to case. */
function hasRepeatedParameter(e) {
	let t = e.split(";").slice(1).map((e) => (e.split("=", 1)[0] ?? "").toLowerCase());
	return new Set(t).size !== t.length;
}
/**
* RFC 9525 §6.3: a presented wildcard is the whole left-most label of the
* domain name. RFC 5922 §7.2 prohibits wildcards for SIP domains.
*/
function uriServiceHost(e, t) {
	switch (e.type) {
		case "dns":
		case "ip": return e;
		case "regName": {
			let r = t && e.value.startsWith("*.") ? presentedDomainToAscii(e.value.slice(2)) : void 0;
			return r === void 0 ? void 0 : {
				type: "dns",
				name: `*.${r}`
			};
		}
		case "absent":
		case "invalid": return;
		default: throw Error(`Unhandled UriHost type: ${String(e)}`);
	}
}
/**
* RFC 4985 §2 `_Service.Name`. RFC 9525 §6.3 lets a presented Name open with
* a `*` label.
*/
function tryParseSrvServiceIdentity(e, t) {
	if (!e.startsWith("_")) return;
	let n = e.indexOf(".");
	if (n <= 1 || n === e.length - 1) return;
	let r = e.slice(n + 1), i = t === "presented" && r.startsWith("*."), a = tryNormalizeDnsName(i ? r.slice(2) : r), o = a === void 0 ? void 0 : parsePresentedSrvName(`${e.slice(0, n).toLowerCase()}.${a}`);
	return o === void 0 ? void 0 : {
		serviceType: o.service.slice(1),
		host: {
			type: "dns",
			name: i ? `*.${o.name}` : o.name
		}
	};
}
/** Constructs a failure result with the given error code and diagnostic details. */
function failure(e, t, n) {
	let r = {
		ok: !1,
		...micro509Error(e, t, n)
	};
	return errorResult(r);
}
/** Constructs a success result indicating the identity matched. */
function success() {
	return successResult(void 0);
}
function malformedServiceIdentityFailure(e, t, n) {
	let r = typeof n == "string" ? n : "<malformed>";
	return failure("malformed", "service identity input is malformed", details(e.subject.values.commonName, `${t}:${r}`, t));
}
function tryParsePresentedIpAddress(e) {
	try {
		return parseIpAddressToBytes(e);
	} catch {
		return;
	}
}
/** Assembles failure detail fields, merging optional CN-fallback and identifier-type info. */
function details(e, t, n, r) {
	return {
		...e === void 0 ? {} : { subjectCommonName: e },
		expected: t,
		actual: n,
		...r?.presentedIdentifierTypes === void 0 ? {} : { presentedIdentifierTypes: r.presentedIdentifierTypes },
		...r?.commonNameFallbackReason === void 0 ? {} : { commonNameFallbackReason: r.commonNameFallbackReason }
	};
}
// ../../dist/verify/model.js
/**
* Discriminant for every failure a verify operation can produce.
*
* - `no_trusted_root` — chain could not be anchored to any root or {@linkcode TrustAnchor}.
* - `issuer_not_found` — an intermediate's issuer was not in the candidate set, or its issuer DN does not match the candidate issuer's subject DN.
* - `signature_invalid` — a certificate's signature failed cryptographic verification.
* - `certificate_expired` — a certificate's notBefore/notAfter window excludes the validation time.
* - `ca_required` — an issuer lacks `basicConstraints.ca = true`.
* - `key_cert_sign_required` — an issuer has keyUsage but omits `keyCertSign`.
* - `path_length_exceeded` — the number of CA certificates below an issuer exceeds its pathLength.
* - `path_building_limit_exceeded` — candidate-path construction exceeded its bounded work limits.
* - `authority_key_identifier_mismatch` — a certificate's AKI does not match the issuer's SKI.
* - `extended_key_usage_invalid` — the leaf certificate lacks the required EKU for the requested purpose.
* - `subject_alt_name_mismatch` — no SAN entry matches the requested service identity.
* - `common_name_fallback_suppressed` — CN fallback was attempted but suppressed (SAN present or disabled).
* - `self_signed_leaf_not_allowed` — the leaf is self-signed and `allowSelfSignedLeaf` was not set.
* - `unrecognized_critical_extension` — a certificate contains a critical extension the verifier cannot process.
* - `no_rev_avail_conflict` — a certificate carries noRevAvail alongside a CA basicConstraints, cRLDistributionPoints, freshestCRL, or an id-ad-ocsp authorityInfoAccess entry (RFC 9608 §3).
* - `display_text_oversized` — under `rejectOversizedDisplayText`, a certificate's user notice `explicitText` or `noticeRef` organization exceeds the 200 characters of RFC 5280 §4.2.1.4.
* - `intermediate_eku_constraint` — an intermediate CA's EKU set does not include the required purpose.
* - `explicit_policy_required` — `requireExplicitPolicy` was set but no acceptable policy was found.
* - `initial_policy_set_not_satisfied` — the chain's policies do not intersect `initialPolicySet`.
* - `unsupported_initial_name_constraints` — caller-supplied initial name constraints use unsupported or malformed forms.
* - `unsupported_name_constraints` — a certificate's nameConstraints use an unsupported form.
* - `name_constraints_violated` — a subject name violates a permitted/excluded subtree.
* - `unsupported_signature_algorithm_parameters` — the signature algorithm uses unrecognized parameters.
* - `ec_domain_parameters_missing` — an elliptic curve public key carries no namedCurve domain parameters.
* - `public_key_distrusted` — a certificate or bare trust anchor uses an explicitly distrusted SHA-256 SPKI.
* - `certificate_revoked` — revocation evidence confirms a chain certificate is revoked.
* - `revocation_indeterminate` — revocation status could not be determined under a hard-fail policy.
* - `malformed` — a certificate source does not decode as a certificate, or the leaf source holds other than exactly one.
* - `unsupported` — a certificate source holds a construct micro509 does not decode (see `ParseCertificateErrorCode`).
* - `limit_exceeded` — name checks exceeded their comparison budget or a certificate source exceeded a decoding limit (see `ParseCertificateErrorCode`).
*/
const e = /* @__PURE__ */ "no_trusted_root.issuer_not_found.signature_invalid.certificate_expired.ca_required.key_cert_sign_required.path_length_exceeded.path_building_limit_exceeded.authority_key_identifier_mismatch.extended_key_usage_invalid.subject_alt_name_mismatch.common_name_fallback_suppressed.self_signed_leaf_not_allowed.unrecognized_critical_extension.no_rev_avail_conflict.display_text_oversized.intermediate_eku_constraint.explicit_policy_required.initial_policy_set_not_satisfied.unsupported_initial_name_constraints.unsupported_name_constraints.name_constraints_violated.unsupported_signature_algorithm_parameters.ec_domain_parameters_missing.public_key_distrusted.certificate_revoked.revocation_indeterminate.malformed.unsupported.limit_exceeded".split(".");
// ../../dist/verify/workflow.js
/**
* Builds a certification path with {@linkcode buildCandidatePath}, then
* checks time, constraints, policy and purpose with {@linkcode validateCandidatePath}.
* If configured, service identity matching follows path validation and
* revocation checking runs last.
*
* Success authenticates the certification path of `leaf`. Authenticating a
* remote peer also takes the transport's proof that the peer holds the leaf's
* private key: pass the certificate the handshake authenticated as `leaf`,
* the rest of the peer's chain as `intermediates`, and apply authorization to
* `value.leaf`.
*
* @example
* ```ts
* import { verifyCertificateChain } from 'micro509';
*
* const result = await verifyCertificateChain({
*   leaf: serverCertPem,
*   intermediates: [intermediatePem],
*   roots: [rootCaPem],
*   purpose: 'serverAuth',
*   serviceIdentity: { type: 'dns', value: 'example.com' },
* });
* if (!result.ok) {
*   console.error(result.error.code, result.error.message);
* }
* ```
*/
async function verifyCertificateChain(e) {
	let { serviceIdentity: t, revocation: i, ...a } = {
		...e,
		at: e.at ?? /* @__PURE__ */ new Date()
	};
	a.distrustedSpkiSha256 !== void 0 && (a.distrustedSpkiSha256 = [...a.distrustedSpkiSha256]), assertCrlMaxAge(i?.policy?.crlMaxAgeMs), assertClockSkew(i?.policy?.clockSkewMs);
	let o = await verifyPath(a);
	if (!o.ok) return o;
	if (t !== void 0) {
		let e = validateServiceIdentity(o.value.leaf, t);
		if (!e.ok) return verifyFailureResult(e);
	}
	if (i !== void 0) {
		let e = await validateVerifiedChainRevocation(o.value, i, a);
		if (e !== void 0) return e;
	}
	return o;
}
/**
* The bare anchor that issued the last certificate of `path`. A path that ends
* with the anchor's own certificate has none: that certificate is the anchor,
* which revocation checking leaves out.
*/
function revocationTrustAnchor(e) {
	let t = e.chain[e.chain.length - 1];
	if (e.trustAnchor !== void 0 && t !== void 0) return carriesTrustAnchorKey(t, e.trustAnchor) ? void 0 : e.trustAnchor;
}
/** Applies optional revocation evidence to an otherwise verified certificate chain. */
async function validateVerifiedChainRevocation(e, n, r) {
	let { distrustedSpkiSha256: i } = r, a = revocationTrustAnchor(e), o = await checkChainRevocation({
		chain: e.chain,
		...a !== void 0 && { trustAnchor: a },
		...n.crls === void 0 ? {} : { crls: n.crls },
		...n.ocspResponses === void 0 ? {} : { ocspResponses: n.ocspResponses },
		...n.extraCertificates === void 0 ? {} : { extraCertificates: n.extraCertificates },
		...n.trustedOcspResponders === void 0 ? {} : { trustedOcspResponders: n.trustedOcspResponders },
		...n.policy === void 0 ? {} : { policy: n.policy },
		...r.at === void 0 ? {} : { at: r.at },
		...r.signatureVerifiers === void 0 ? {} : { signatureVerifiers: r.signatureVerifiers },
		...i === void 0 ? {} : { distrustedSpkiSha256: i }
	});
	return o.value.decision === "deny" ? revocationFailureResult(o.value) : void 0;
}
function revocationFailureResult(e) {
	let t = e.summary.revokedCertificates[0];
	if (t !== void 0) return verifyFailureResult(failure$1("certificate_revoked", `certificate revoked: ${t.subject.values.commonName ?? "unknown"}`, revocationFailureIndex(e, "revoked"), detail({ subjectCommonName: t.subject.values.commonName })));
	let n = e.summary.indeterminateCertificates[0], r = e.certificates.find((e) => e.status === "indeterminate")?.indeterminateReasons;
	return verifyFailureResult(failure$1("revocation_indeterminate", `revocation status indeterminate: ${n?.subject.values.commonName ?? "unknown"}`, revocationFailureIndex(e, "indeterminate"), detail({
		subjectCommonName: n?.subject.values.commonName,
		actual: r?.join(", ")
	})));
}
/** Revocation evaluates each non-anchor chain certificate in path order. */
function revocationFailureIndex(e, t) {
	let n = e.certificates.findIndex((e) => e.status === t);
	return n < 0 ? void 0 : n;
}
/** Extracts defined optional fields from a base input for safe forwarding. */
function baseChainInput(e) {
	return {
		leaf: e.leaf,
		roots: e.roots,
		...e.intermediates !== void 0 && { intermediates: e.intermediates },
		...e.trustAnchors !== void 0 && { trustAnchors: e.trustAnchors },
		...e.at !== void 0 && { at: e.at },
		...e.maxPathBuildingChecks !== void 0 && { maxPathBuildingChecks: e.maxPathBuildingChecks },
		...e.distrustedSpkiSha256 !== void 0 && { distrustedSpkiSha256: e.distrustedSpkiSha256 },
		...e.signatureVerifiers !== void 0 && { signatureVerifiers: e.signatureVerifiers },
		...copyValidationInputs(e)
	};
}
/**
* Validates a certificate chain for TLS server use:
* chain verification + `serverAuth` EKU (leaf + intermediate propagation)
* + DNS/IP identity matching.
*
* @example
* ```ts
* import { validateForTlsServer } from 'micro509';
*
* const result = await validateForTlsServer({
*   leaf: serverCertPem,
*   roots: [rootCaPem],
*   serviceIdentity: { type: 'dns', value: 'example.com' },
* });
* if (result.ok) {
*   console.log('valid for', result.value.leaf.subject.values.commonName);
* }
* ```
*/
async function validateForTlsServer(e) {
	let t = await verifyChainForExtendedKeyUsageProfile(e, "serverAuth");
	if (!t.ok) return t;
	if (e.serviceIdentity !== void 0) {
		let n = validateServiceIdentity(t.value.leaf, e.serviceIdentity);
		if (!n.ok) return verifyFailureResult(n);
	}
	return t;
}
/**
* Validates a certificate chain for TLS client use:
* chain verification + `clientAuth` EKU (leaf + intermediate propagation).
*
* @example
* ```ts
* import { validateForTlsClient } from 'micro509';
*
* const result = await validateForTlsClient({
*   leaf: clientCertPem,
*   roots: [rootCaPem],
* });
* ```
*/
function validateForTlsClient(e) {
	return verifyChainForExtendedKeyUsageProfile(e, "clientAuth");
}
/**
* Validates a certificate chain for code signing:
* chain verification + `codeSigning` EKU (leaf + intermediate propagation).
*
* @example
* ```ts
* import { validateForCodeSigning } from 'micro509';
*
* const result = await validateForCodeSigning({
*   leaf: codeSigningCertPem,
*   roots: [rootCaPem],
* });
* ```
*/
function validateForCodeSigning(e) {
	return verifyChainForExtendedKeyUsageProfile(e, "codeSigning");
}
/**
* Validates a certificate chain for CA use:
* chain verification + `basicConstraints.ca` check on the leaf.
*
* @example
* ```ts
* import { validateForCa } from 'micro509';
*
* const result = await validateForCa({
*   leaf: intermediateCertPem,
*   roots: [rootCaPem],
* });
* ```
*/
function validateForCa(e) {
	return verifyCertificateChain({
		...baseChainInput(e),
		purpose: "ca"
	});
}
/** Matches the leaf's SAN against the requested service identity. */
function validateServiceIdentity(e, t) {
	let n = validateServiceIdentityInput(t);
	if (!n.ok) return n;
	let r = matchServiceIdentity({
		certificate: reparseCertificateForTrust(e),
		serviceIdentity: t
	});
	if (r.ok) return { ok: !0 };
	let i = r.error;
	return i.code === "service_identity_mismatch" ? {
		ok: !1,
		code: "subject_alt_name_mismatch",
		message: i.message,
		index: 0,
		...i.details === void 0 ? {} : { details: i.details }
	} : i.code !== "subject_alt_name_mismatch" && i.code !== "common_name_fallback_suppressed" && i.code !== "malformed" && i.code !== "unsupported" && i.code !== "limit_exceeded" ? failure$1("subject_alt_name_mismatch", "service identity input is malformed", 0, detail({
		expected: t.value,
		actual: i.code
	})) : {
		ok: !1,
		code: i.code,
		message: i.message,
		index: 0,
		...i.details === void 0 ? {} : { details: i.details }
	};
}
function validateServiceIdentityInput(t) {
	if (!isRecord(t)) return failure$1("malformed", "service identity input is malformed", 0);
	if (t.type !== "dns" && t.type !== "ip" && t.type !== "uri" && t.type !== "srv") return failure$1("malformed", "service identity input is malformed", 0, detail({ actual: String(t.type) }));
	if (typeof t.value != "string") return failure$1("malformed", "service identity input is malformed", 0, detail({ actual: t.type }));
	if (t.type === "ip") try {
		parseIpAddressToBytes(t.value);
	} catch {
		return failure$1("malformed", "service identity input is malformed", 0, detail({
			expected: t.value,
			actual: "ip"
		}));
	}
	return { ok: !0 };
}
/** Applies an EKU check to a successfully verified chain and maps failures to verify error codes. */
function applyEkuCheck(e, t) {
	let n = checkExtendedKeyUsage(e.value.chain, t);
	return n.ok ? e : verifyFailureResult(failure$1(n.code === "leaf_eku_missing" ? "extended_key_usage_invalid" : "intermediate_eku_constraint", n.message, n.index));
}
/** Verifies a chain then checks that all certificates permit the given EKU purpose. */
async function verifyChainForExtendedKeyUsageProfile(e, t) {
	let n = await verifyCertificateChain(baseChainInput(e));
	return n.ok ? applyEkuCheck(n, t) : n;
}
// ../../dist/verify/csr.js
/**
* PKCS#10 certificate signing request verification.
*
* @module
*/
/**
* Verifies the self-signature of a PKCS#10 certificate signing request.
*
* Parses the CSR from PEM or DER, then checks that its signature is valid
* against its own embedded public key.
*
* @example
* ```ts
* import { verifyCertificateSigningRequest } from 'micro509';
*
* const result = await verifyCertificateSigningRequest(csrPem);
* if (result.ok) {
*   console.log('subject:', result.value.subject.values.commonName);
* }
* ```
*/
async function verifyCertificateSigningRequest(i, a = {}) {
	let l = callerVerification(a.signatureVerifiers), u;
	try {
		u = typeof i == "string" ? parseCertificateSigningRequestPemOrThrow(i) : parseCertificateSigningRequestDerOrThrow(new Uint8Array(i));
	} catch (e) {
		let n$1 = decodeRefusalOf(e, n);
		return n$1 === void 0 ? verifyRequestFailureResult("malformed", "certificate request input is malformed", detail({ actual: e instanceof Error ? e.message : "certificate request input is malformed" })) : verifyRequestFailureResult(n$1.code, n$1.message, detail({ actual: n$1.message }));
	}
	let d = await verifySignedDataDetailed(u.signatureAlgorithmOid, u.signatureAlgorithmParametersDer, u.publicKeyAlgorithmOid, u.publicKeyParametersOid, u.subjectPublicKeyInfoDer, u.signatureValue, u.signatureValueUnusedBits, u.certificationRequestInfoDer, l);
	return d.ok ? d.valid ? {
		ok: !0,
		value: u
	} : verifyRequestFailureResult("signature_invalid", "certificate request signature does not verify", detail({ subjectCommonName: u.subject.values.commonName })) : verifyRequestFailureResult(d.code === "verification_error" ? "signature_invalid" : d.code, d.reason, detail({
		subjectCommonName: u.subject.values.commonName,
		actual: d.reason
	}));
}
/** Constructs a CSR verification failure result. */
function verifyRequestFailureResult(e, t, n) {
	let r = {
		ok: !1,
		...micro509Error(e, t, n)
	};
	return errorResult(r);
}
export { validateForTlsServer as a, matchCertificateServiceIdentity as c, validateForTlsClient as i, matchServiceIdentity as l, validateForCa as n, verifyCertificateChain as o, validateForCodeSigning as r, e as s, verifyCertificateSigningRequest as t, checkExtendedKeyUsage as u };
