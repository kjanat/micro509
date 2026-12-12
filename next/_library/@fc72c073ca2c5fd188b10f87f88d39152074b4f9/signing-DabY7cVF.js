import { I as integer, K as readSequenceChildren, R as nullValue, q as sequence, z as objectIdentifier } from "./asn1-CXeQseYf.js";
import { Dt as keyHashName, Et as getCrypto, Ft as t$1, Nt as sha2ByName, at as t, dt as primeEcByName, lt as ecdsaSignatureBytes, ot as e } from "./keys-DMC5SkgG.js";
import { r as rsaPssParametersForHash, t as encodeRsaPssParameters } from "./rsa-pss--br9dJxR.js";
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
// ../../dist/internal/crypto/signing.js
/**
* Signing helpers that map WebCrypto keys and signature profiles to on-wire
* `AlgorithmIdentifier` values. Used by certificate and CSR builders.
*
* @module
*/
/** Resolve a private key and optional profile into a {@linkcode SignatureAlgorithmIdentifier}. */
function getSignatureAlgorithm(t$2, n = {}) {
	let r = t$2.algorithm;
	if (n.kind === "rsa-pss") return getRsaPssSignatureAlgorithm(t$2, n.saltLength);
	if (r.name === e["pkcs1-v1_5"]) {
		let t = rsaSigningDigest(r, "RSA");
		return {
			algorithmOid: t.rsaOid,
			hash: t.name,
			parameters: nullValue(),
			signParams: { name: e["pkcs1-v1_5"] }
		};
	}
	if (r.name === e.pss) throw Error("RSA-PSS signing requires an explicit signature profile");
	if (r.name === "ECDSA") {
		if (!("namedCurve" in r)) throw Error("ECDSA key is missing namedCurve metadata");
		let e = primeEcByName(r.namedCurve);
		if (e === void 0) throw Error(`Unsupported curve: ${String(r.namedCurve)}`);
		let t = e.signingDigest;
		return {
			algorithmOid: t.ecdsaOid,
			hash: t.name,
			signParams: {
				name: "ECDSA",
				hash: t.name
			},
			ecdsaRawSignatureBytes: ecdsaSignatureBytes(e)
		};
	}
	if (r.name === t.name) return {
		algorithmOid: t.oid,
		signParams: { name: t.name }
	};
	throw Error(`Unsupported signing key algorithm: ${r.name}`);
}
/** Build an RSA-PSS {@linkcode SignatureAlgorithmIdentifier} from an RSA-PSS private key. */
function getRsaPssSignatureAlgorithm(e$1, t) {
	let n = e$1.algorithm;
	if (n.name !== e.pss) throw Error("RSA-PSS signature profile requires an RSA-PSS private key");
	let i = rsaSigningDigest(n, "RSA-PSS").name, a = rsaPssParametersForHash(i);
	if (t !== void 0 && t !== a.saltLength) throw Error(`Unsupported RSA-PSS saltLength ${t} for ${i}; expected ${a.saltLength}`);
	return {
		algorithmOid: t$1.rsassaPss,
		hash: i,
		parameters: encodeRsaPssParameters(a),
		signParams: {
			name: e.pss,
			saltLength: a.saltLength
		}
	};
}
/** DER-encode a {@linkcode SignatureAlgorithmIdentifier} as an ASN.1 `AlgorithmIdentifier` SEQUENCE. */
function encodeAlgorithmIdentifier(e) {
	let r = [objectIdentifier(e.algorithmOid)];
	return e.parameters !== void 0 && r.push(e.parameters), sequence(r);
}
/** Sign `data` and return a DER-encoded signature. ECDSA raw signatures are auto-converted to DER. */
async function signBytes(e, t, n) {
	let r = new Uint8Array(n), i = new Uint8Array(await getCrypto().subtle.sign(t.signParams, e, r));
	return t.ecdsaRawSignatureBytes === void 0 ? i : ecdsaSignatureToDer(i, t.ecdsaRawSignatureBytes);
}
function rsaSigningDigest(e, t) {
	let n = keyHashName(e);
	if (n === void 0) throw Error(`${t} key is missing hash metadata`);
	let r = sha2ByName(n);
	if (r === void 0) throw Error(`Unsupported RSA hash: ${n}`);
	return r;
}
export { derEcdsaSignatureToRaw as a, alternateEcdsaSignatureEncoding as i, getSignatureAlgorithm as n, rawEcdsaSignatureToDer as o, signBytes as r, encodeAlgorithmIdentifier as t };
