import { K as readSequenceChildren, _ as requireElement, ot as i, r as childrenOf, st as rethrowDecodeRefusal, u as decodeObjectIdentifier } from "./asn1-af62fcb0.js";
// ../../dist/internal/asn1/algorithm-identifier.js
/** AlgorithmIdentifier structure, independent of algorithm support and parameter policy. @module */
/** Read the fields after the enclosing protocol has applied its own framing checks. */
function decodeAlgorithmFields(e, r) {
	let i = requireElement(e[0], r);
	return {
		oid: decodeObjectIdentifier(i.value),
		parameters: e[1]
	};
}
/** Validate a framed AlgorithmIdentifier body, retaining the caller's offsets and diagnostic label. */
function algorithmIdentifierFields(e, t) {
	if (e.length === 0 || e.length > 2) throw Error(`Malformed ${t ?? "AlgorithmIdentifier"}`);
	if (e[0]?.tag !== 6) throw Error(t === void 0 ? "AlgorithmIdentifier algorithm must use OBJECT IDENTIFIER" : `Malformed ${t}`);
	return decodeAlgorithmFields(e, "algorithm OID");
}
/** Read a tagged sequence without applying algorithm-specific parameter rules. */
function readAlgorithmIdentifier(t, n) {
	if (n.tag !== 48) throw Error("AlgorithmIdentifier must use SEQUENCE");
	return algorithmIdentifierFields(childrenOf(t, n));
}
/** Preserve the full parameter TLV for signature comparison and verification. */
function encodedAlgorithmIdentifier(e, { oid: t, parameters: n }) {
	return n === void 0 ? { oid: t } : {
		oid: t,
		parametersDer: e.slice(n.start - n.headerLength, n.end)
	};
}
// ../../dist/internal/asn1/spki.js
/** SubjectPublicKeyInfo framing shared by key import, certificate decoding and key identifiers. @module */
/** Retain both encoded elements so each consumer can enforce its own key and padding requirements. */
function spkiFields(t) {
	if (t.length !== 2) throw Error("SubjectPublicKeyInfo must contain algorithm and subjectPublicKey");
	let n = requireElement(t[0], "SPKI algorithm");
	if (n.tag !== 48) throw Error("SubjectPublicKeyInfo algorithm must use SEQUENCE");
	return {
		algorithm: n,
		subjectPublicKey: requireElement(t[1], "subjectPublicKey BIT STRING")
	};
}
/** Project the algorithm from an encoded key without importing it or interpreting the parameters. */
function spkiAlgorithm(e) {
	return readSequenceChildren(e)[0];
}
/**
* Read the parameter TLV for working keys and caller verifiers. These callers
* need a view of the second field even when the algorithm is unknown. Malformed
* sequences have no parameters, while decoding limits still propagate.
*/
function spkiAlgorithmParametersDer(e) {
	try {
		let t = spkiAlgorithm(e);
		if (t === void 0) return;
		let n = e.subarray(t.start - t.headerLength, t.end), [, i] = readSequenceChildren(n);
		return i === void 0 ? void 0 : n.subarray(i.start - i.headerLength, i.end);
	} catch (e) {
		rethrowDecodeRefusal(e, i);
		return;
	}
}
/** Hash and comparison inputs omit the BIT STRING unused-bits octet and retain the original payload. */
function publicKeyPayload(e, t) {
	if (e?.tag !== 3) throw Error(t);
	return e.value.slice(1);
}
export { algorithmIdentifierFields as a, readAlgorithmIdentifier as c, spkiFields as i, spkiAlgorithm as n, decodeAlgorithmFields as o, spkiAlgorithmParametersDer as r, encodedAlgorithmIdentifier as s, publicKeyPayload as t };
