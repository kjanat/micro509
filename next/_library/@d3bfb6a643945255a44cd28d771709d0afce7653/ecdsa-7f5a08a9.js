import { I as integer, K as readSequenceChildren, q as sequence } from "./asn1-af62fcb0.js";
// ../../dist/internal/crypto/ecdsa.js
/**
* ECDSA signature encoding conversion between ASN.1 DER (r, s INTEGER) and the
* fixed-width raw format used by WebCrypto.
*
* @module
*/
/** Convert a DER-encoded ECDSA signature (SEQUENCE of two INTEGERs) to fixed-width raw `r || s`. */
function derEcdsaSignatureToRaw(e, n) {
	let r = readSequenceChildren(e), i = r[0], a = r[1];
	if (i === void 0 || a === void 0 || r.length !== 2) throw Error("Malformed ECDSA DER signature");
	if (i.tag !== 2 || a.tag !== 2) throw Error("ECDSA DER signature must contain two INTEGERs");
	return concatFixedWidth(derIntegerMagnitude(i.value), derIntegerMagnitude(a.value), n);
}
/** Convert a fixed-width raw `r || s` ECDSA signature to DER-encoded SEQUENCE of two INTEGERs. */
function rawEcdsaSignatureToDer(t, r) {
	if (t.length !== r * 2) throw Error("Unexpected ECDSA raw signature length");
	return sequence([integer(t.slice(0, r)), integer(t.slice(r))]);
}
/**
* Normalize a WebCrypto ECDSA signature to DER.
*
* Spec-compliant WebCrypto always returns fixed-width raw `r || s`
* (exactly `rawSignatureBytes` long), which needs conversion. Detection is
* by length, never by sniffing the first byte: a raw signature whose `r`
* happens to start with `0x30` (1-in-256 per signature) is
* indistinguishable from DER by tag, and embedding it unconverted produces
* a certificate/CRL that OpenSSL rejects with a signature failure.
*/
function ecdsaSignatureToDer(e, t) {
	return e.length === t ? rawEcdsaSignatureToDer(e, t / 2) : e;
}
/**
* Try the opposite ECDSA encoding: DER→raw or raw→DER.
*
* Returns `undefined` if conversion fails, letting callers retry verification
* with the alternate encoding.
*/
function alternateEcdsaSignatureEncoding(e, t) {
	if (e[0] === 48) try {
		return derEcdsaSignatureToRaw(e, t);
	} catch {}
	try {
		return rawEcdsaSignatureToDer(e, t);
	} catch {
		return;
	}
}
/** Left-pad and concatenate `r` and `s` into a fixed-width `partLength * 2` byte buffer. */
function concatFixedWidth(e, t, n) {
	if (e.length > n || t.length > n) throw Error("ECDSA signature integer too large");
	let r = new Uint8Array(n * 2);
	return r.set(e, n - e.length), r.set(t, r.length - t.length), r;
}
/** Validate a non-negative DER INTEGER and return its unsigned magnitude. */
function derIntegerMagnitude(e) {
	let t = e[0];
	if (t === void 0) throw Error("ECDSA DER signature INTEGER must not be empty");
	if (t & 128) throw Error("ECDSA DER signature INTEGER must be non-negative");
	if (t === 0 && e.length > 1) {
		let t = e[1];
		if (t === void 0 || !(t & 128)) throw Error("ECDSA DER signature INTEGER must use minimal encoding");
		return e.slice(1);
	}
	return e;
}
export { rawEcdsaSignatureToDer as i, derEcdsaSignatureToRaw as n, ecdsaSignatureToDer as r, alternateEcdsaSignatureEncoding as t };
