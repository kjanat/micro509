import { $ as tlvParts, E as concatBytes, J as sequenceParts, K as readSequenceChildren, T as byteLength, V as optionalBytesEqual, _ as requireElement, ct as throwDecodeRefusal, it as decodeFailureResult, l as decodeNonNegativeIntegerNumber, n as checkStrictDer, r as childrenOf, st as rethrowDecodeRefusal, t as canonicalizeOid } from "./asn1-CXeQseYf.js";
import { Ft as t } from "./keys-DMC5SkgG.js";
import { c as rethrowIfInvariant, l as successResult, n as failureResult, s as n } from "./result-C9WPk47A.js";
import { K as encodeExtensionParts, _ as parseCertificateDerOrThrow, it as readRawExtensions, z as embeddedSctEntries } from "./parse-DJgOdwqx.js";
// ../../dist/x509/fowl.js
/**
* Opt-in FOWL extraction, pinned to draft-davidben-lamps-turducken-certs-03.
* The two draft identifiers and the reconstruction rules may change together.
*
* @module
*/
const C = Object.freeze([
	t.subjectKeyIdentifier,
	t.keyUsage,
	t.subjectAltName,
	t.subjectDirectoryAttributes,
	t.basicConstraints,
	t.nameConstraints,
	t.extendedKeyUsage,
	t.subjectInfoAccess,
	t.cabfOrganizationIdentifier
]);
function raw(e, t) {
	return e.subarray(t.start - t.headerLength, t.end);
}
function requireStrictDer(e) {
	let n = checkStrictDer(e);
	if (n === "unsupported" && throwDecodeRefusal("unsupported", "FOWL input uses an encoding micro509 cannot validate"), n === "malformed") throw Error("Malformed DER in FOWL input");
}
/** The ordinary parser has checked the certificate. Read exact TLVs for the draft's splice. */
function outerFields(e, t$1) {
	let r = e.extensions.at(-1);
	if (e.version !== 3 || r?.oid !== t.embeddedSctCtV1) return;
	let { der: a } = e, [o, s] = readSequenceChildren(a);
	if (o?.tag !== 48 || !s) throw Error("Malformed outer certificate");
	requireStrictDer(a);
	let c = childrenOf(a, o);
	if (c.length !== 8) return;
	let l = requireElement(c[7], "extensions"), f = readRawExtensions(l.value), [p, h, g, _, v, y, b] = c.map((e) => raw(a, e));
	if (optionalBytesEqual(g, raw(a, s))) return {
		version: requireElement(p, "version"),
		issuerFields: [
			requireElement(h, "serial"),
			requireElement(g, "signature"),
			requireElement(_, "issuer")
		],
		shared: [
			requireElement(v, "validity"),
			requireElement(y, "subject"),
			requireElement(b, "SPKI")
		],
		minimumCommon: f.slice(0, -1).findLastIndex((e) => t$1.has(e.oid)) + 1,
		extensions: f,
		extensionDer: l.value,
		scts: r.valueDer
	};
}
function alternateParts(e, t$2, n) {
	let i = readSequenceChildren(t$2), [a, o, s, c, l, u] = i;
	if (i.length !== 6 || a?.tag !== 2 || o?.tag !== 48 || s?.tag !== 48 || c?.tag !== 2 || l?.tag !== 48 || u?.tag !== 3) return;
	requireStrictDer(t$2);
	let h = decodeNonNegativeIntegerNumber(c.value), g = e.extensions[h]?.offset;
	if (h < e.minimumCommon || g === void 0 || readRawExtensions(raw(t$2, l)).some((e) => n.has(e.oid))) return;
	let _ = e.extensionDer.subarray(e.extensions[0]?.offset, g), v = e.extensionDer.subarray(g, e.extensions.at(-1)?.offset), y = sequenceParts([
		...e.issuerFields,
		raw(t$2, c),
		...sequenceParts([v])
	]), S = encodeExtensionParts(t.outerCertificateBinding, y), C = sequenceParts([
		_,
		l.value,
		...S
	]), w = raw(t$2, o), T = sequenceParts([
		e.version,
		raw(t$2, a),
		w,
		raw(t$2, s),
		...e.shared,
		...tlvParts(163, C)
	]);
	return sequenceParts([
		...T,
		w,
		raw(t$2, u)
	]);
}
function extract(e, t, n$2, r) {
	let i = n$2 - e.length;
	i < 0 && throwDecodeRefusal("limit_exceeded", "Outer certificate exceeds the FOWL byte limit");
	let a = outerFields(parseCertificateDerOrThrow(e), r);
	if (!a) return [];
	let u = [], d = 0;
	for (let e of embeddedSctEntries(a.scts)) {
		let n$1 = new DataView(e.buffer, e.byteOffset, e.byteLength);
		if (!(e.length < 2 || n$1.getUint16(0) !== 16040) && (d++, d > t && throwDecodeRefusal("limit_exceeded", "Too many FOWL candidates"), !(e.length <= 4 || n$1.getUint16(2) !== e.length - 4))) try {
			let t = alternateParts(a, e.subarray(4), r);
			if (!t) continue;
			i -= byteLength(t), i < 0 && throwDecodeRefusal("limit_exceeded", "FOWL extraction exceeds the byte limit"), u.push(parseCertificateDerOrThrow(concatBytes(t)));
		} catch (e) {
			rethrowIfInvariant(e), rethrowDecodeRefusal(e, n);
		}
	}
	return u;
}
/**
* Reconstruct unverified alternate certificates from a DER or parsed outer certificate.
* Experimental, pinned to [FOWL draft 03](https://www.ietf.org/archive/id/draft-davidben-lamps-turducken-certs-03.html#section-5).
*
* Only the received DER is authoritative. A missing or non-final SCT list yields no
* candidates. Malformed list framing fails the call. An individually malformed or
* policy-forbidden entry is skipped. Limits and unsupported encodings fail the
* whole call without partial output, even when encountered in a forbidden entry.
*
* No signature, trust, time or revocation checks are made. Validate each target
* independently. Keep the received DER separately for transport bindings.
*/
function extractAlternateCertificates(t, n$3 = {}) {
	if (typeof n$3 != "object" || !n$3 || Array.isArray(n$3)) return failureResult("invalid_options", "Expected FOWL extraction options");
	let { maxCandidates: r = 8, maxBytes: i = 1048576, forbiddenIssuerExtensionOids: o = C } = n$3;
	if (!Number.isSafeInteger(r) || r < 0 || !Number.isSafeInteger(i) || i < 1 || !Array.isArray(o)) return failureResult("invalid_options", "Invalid FOWL limits or issuer extension policy");
	let s = /* @__PURE__ */ new Set();
	try {
		for (let t of o) s.add(canonicalizeOid(t));
	} catch {
		return failureResult("invalid_options", "Invalid issuer extension OID");
	}
	try {
		let e = t instanceof Uint8Array ? t : t?.der;
		return e instanceof Uint8Array ? successResult(extract(e, r, i, s)) : failureResult("malformed", "Expected an outer certificate with DER bytes");
	} catch (e) {
		return rethrowIfInvariant(e), decodeFailureResult(e, n, "Malformed FOWL input");
	}
}
export { C as FOWL_FORBIDDEN_ISSUER_EXTENSION_OIDS, extractAlternateCertificates };
