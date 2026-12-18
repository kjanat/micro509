import { a as isResultError, c as rethrowIfInvariant, l as successResult, n as failureResult } from "./result-7929c1dd.js";
import { B as octetString, E as concatBytes, G as readRootElement, J as sequenceParts, K as readSequenceChildren, R as nullValue, U as readElementView, b as toHex, it as decodeFailureResult, k as explicitContext, m as hexToBytes, ot as i, q as sequence, st as rethrowDecodeRefusal, u as decodeObjectIdentifier, y as toArrayBuffer, z as objectIdentifier } from "./asn1-af62fcb0.js";
import { f as primeEcByOid } from "./digests-a92bf516.js";
import { C as getCrypto, _ as r, a as importStage, c as curveToOid, i as importResult, n as importAsyncStage, o as throwImportFailure, s as assertRuntimeImportKind } from "./import-717fc2cb.js";
import { c as readAlgorithmIdentifier } from "./spki-0efcb032.js";
import { t } from "./oids-f369440c.js";
import { r as importSpkiDerOrThrow, t as exportSpkiDer } from "./spki-200426a7.js";
import { d as importBase64Bytes, f as importPemBytes, o as importPkcs8DerKey, s as importPkcs8DerOrThrow, t as exportPkcs8Der, u as parsePkcs8PrivateKey } from "./pkcs8-cfd5dbfb.js";
import { d as trimLwsp, f as base64Decode, i as parseTraditionalPemOrThrow, o as pemDecodeOrThrow, r as formatPemBlock, s as pemEncode, u as splitPemTextBlocksOrThrow } from "./pem-e3dff8ac.js";
import { f as isKdfIterationLimitError, g as aesCbcByName, h as wrongPasswordError, m as isWrongPasswordError, n as encryptPbes2, p as decryptPasswordProtectedData, r as parsePbes2AlgorithmIdentifier, t as decryptPbes2, u as createKdfBudget } from "./pbes2-f70a96f1.js";
import { t as md5 } from "./hash-884b6134.js";
// \0rolldown/runtime.js
var __defProp = Object.defineProperty;
var __exportAll = (all, flags) => {
	let target = Object.setPrototypeOf({}, null);
	for (var name in all) __defProp(target, name, {
		get: all[name],
		enumerable: true
	});
	if (!(flags & 1)) __defProp(target, Symbol.toStringTag, { value: "Module" });
	return flags & 2 ? target : Object.preventExtensions(target);
};
// ../../dist/keys/private/encrypted.js
/** Failure mapping shared by password-protected private key formats. @module */
/** Preserve password failures and KDF limits separately from other import failures. */
async function encryptedImportResult(n) {
	try {
		return successResult(await n());
	} catch (n) {
		return rethrowIfInvariant(n), isResultError(n) && (n.code === "provider_failure" || n.code === "backend_rejected") ? failureResult(n.code, n.error.message) : isWrongPasswordError(n) ? failureResult("invalid_password", n.message) : isKdfIterationLimitError(n) ? failureResult("kdf_iterations_exceeded", n.message) : decodeFailureResult(n, i, "Malformed encrypted key");
	}
}
/**
* Rejects decrypted plaintext that is not the private-key structure it should be.
*
* PBES2 and traditional PEM both encrypt with unauthenticated AES-CBC, where a
* wrong key clears the padding check roughly once in every 256 attempts and
* yields random plaintext. Structure is the only integrity signal left, so
* plaintext that fails to parse means the password was wrong or the ciphertext
* was corrupted, not that the enclosing input was malformed.
*/
function assertDecryptedPrivateKey(t, r) {
	try {
		t();
	} catch (t) {
		throw rethrowDecodeRefusal(t, i), wrongPasswordError(r);
	}
}
// ../../dist/keys/rsa-der.js
var rsa_der_exports = /* @__PURE__ */ __exportAll({ rsaRebindDer: () => rsaRebindDer });
/** RSA AlgorithmIdentifiers for temporary WebCrypto imports. @module */
/** RFC 4055 §1.2 specifies NULL parameters for rsaEncryption. */
function rsaEncryptionIdentifier() {
	return sequence([objectIdentifier(t.rsaEncryption), nullValue()]);
}
/**
* WebCrypto 2017 §21.4 and §22.4 export PSS and OAEP with the old hash in
* the algorithm identifier. Level 2 exports generic RSA, ready for import.
* Use only on a fresh WebCrypto export for an explicit digest change.
* Never rewrite the algorithm restrictions on a certificate or input file.
*/
function rsaRebindDer(n, r$1, a) {
	let l = readElementView(n), u = readElementView(n, l.start), d = r$1 === "pkcs8" ? readElementView(n, u.end) : u, { oid: f } = readAlgorithmIdentifier(n, d);
	if (f === t.rsaEncryption) return n;
	let p = a === r.pss && f === t.rsassaPss, m = a === r.oaep && f === t.rsaesOaep;
	if (!p && !m) throw Error("Unexpected RSA export algorithm");
	let h = n.subarray(l.start, d.start - d.headerLength), g = n.subarray(d.end);
	return concatBytes(sequenceParts([
		h,
		rsaEncryptionIdentifier(),
		g
	]));
}
// ../../dist/keys/private/pkcs1.js
/**
* Export an RSA private key as DER-encoded PKCS#1 RSAPrivateKey.
*
* PKCS#1 is the legacy RSA-only format. For algorithm-agnostic export, use
* {@linkcode exportPkcs8Der}.
*
* @throws {Error} If the key is not an RSA key
*
* @see {@linkcode importPkcs1Der} for the inverse operation
* @see {@linkcode exportPkcs1Pem} for PEM output
*/
async function exportPkcs1Der(e) {
	let t$3 = await exportPkcs8Der(e), n = parsePkcs8PrivateKey(t$3);
	if (n.algorithmOid !== t.rsaEncryption) throw Error("PKCS#1 export requires an RSA private key");
	return n.privateKeyDer;
}
/**
* Export an RSA private key as PEM-encoded PKCS#1 RSAPrivateKey.
*
* @throws {Error} If the key is not an RSA key
*
* @see {@linkcode importPkcs1Pem} for the inverse operation
* @see {@linkcode exportEncryptedPkcs1Pem} for password-protected export
*/
async function exportPkcs1Pem(e) {
	return pemEncode("RSA PRIVATE KEY", await exportPkcs1Der(e));
}
/**
* Import an RSA private key from DER-encoded PKCS#1 RSAPrivateKey.
*
* PKCS#1 is the legacy RSA-only format. Internally converts to PKCS#8 for import.
*
* @see {@linkcode exportPkcs1Der} for the inverse operation
* @see {@linkcode importPkcs1Pem} for PEM input
*/
async function importPkcs1DerOrThrow(e, t = { kind: "rsa" }) {
	return await importPkcs1DerKey(e, t, !0);
}
async function importPkcs1DerKey(e, t, n) {
	return assertRuntimeImportKind(t, !0), importStage("pkcs1", "asn1", "invalid_asn1", () => parsePkcs1PrivateKey(e)), await importAsyncStage("pkcs1", "backend", "backend_rejected", () => importPkcs8DerKey(wrapPkcs1InPkcs8(e), t, n));
}
/**
* Import an RSA private key from DER-encoded PKCS#1 RSAPrivateKey.
*
* @see `importPkcs1DerOrThrow` for the throwing variant
*/
function importPkcs1Der(e, t = { kind: "rsa" }) {
	return importResult(() => importPkcs1DerOrThrow(e, t));
}
/**
* Import an RSA private key from PEM-encoded PKCS#1 RSAPrivateKey.
*
* Expects the `-----BEGIN RSA PRIVATE KEY-----` PEM label. PEM decoding and
* key import failures reject the returned promise.
*
* @see {@linkcode exportPkcs1Pem} for the inverse operation
* @see {@linkcode importEncryptedPkcs1Pem} for encrypted PEM
*/
async function importPkcs1PemOrThrow(e, t = { kind: "rsa" }) {
	return await importPkcs1DerOrThrow(importPemBytes("pkcs1", "RSA PRIVATE KEY", e), t);
}
/**
* Import an RSA private key from PEM-encoded PKCS#1 RSAPrivateKey.
*
* @see `importPkcs1PemOrThrow` for the throwing variant
*/
function importPkcs1Pem(e, t = { kind: "rsa" }) {
	return importResult(() => importPkcs1PemOrThrow(e, t));
}
/** Structural check for a PKCS#1 RSAPrivateKey, including optional multiprime fields. */
function parsePkcs1PrivateKey(e) {
	let n = readSequenceChildren(e), r = n[0];
	if (r === void 0 || r.tag !== 2 || r.value.length !== 1 || !n.slice(1, 9).every((e) => e.tag === 2)) throw Error("Malformed PKCS#1 private key");
	let i = r.value[0];
	if (i === 0 && n.length === 9) return;
	let a = n[9];
	if (i !== 1 || n.length !== 10 || a === void 0 || !isOtherPrimeInfosShape(e, a)) throw Error("Malformed PKCS#1 private key");
}
/** RFC 8017 Appendix A.1.2: OtherPrimeInfos is a non-empty SEQUENCE OF three-INTEGER entries. */
function isOtherPrimeInfosShape(e, n) {
	if (n.tag !== 48) return !1;
	let r = e.slice(n.start - n.headerLength, n.end), i = readSequenceChildren(r);
	return i.length !== 0 && i.every((e) => {
		if (e.tag !== 48) return !1;
		let n = readSequenceChildren(r.slice(e.start - e.headerLength, e.end));
		return n.length === 3 && n.every((e) => e.tag === 2);
	});
}
/** Wrap a PKCS#1 RSAPrivateKey in a PKCS#8 PrivateKeyInfo envelope for WebCrypto import. */
function wrapPkcs1InPkcs8(t) {
	return sequence([
		Uint8Array.of(2, 1, 0),
		rsaEncryptionIdentifier(),
		octetString(new Uint8Array(t))
	]);
}
// ../../dist/keys/private/sec1.js
/** SEC 1 ECPrivateKey import and export via PKCS#8. @module */
/**
* Export an EC private key as DER-encoded SEC 1 ECPrivateKey.
*
* SEC 1 is the legacy EC-only format. For algorithm-agnostic export, use
* {@linkcode exportPkcs8Der}.
*
* The output always carries the RFC 5915 `parameters [0]` named curve
* (matching OpenSSL), so it re-imports via {@linkcode importSec1Der} without
* an explicit curve.
*
* @throws {Error} If the key is not an EC key
*
* @see {@linkcode importSec1Der} for the inverse operation
* @see {@linkcode exportSec1Pem} for PEM output
*/
async function exportSec1Der(e) {
	let t$1 = await exportPkcs8Der(e), n = parsePkcs8PrivateKey(t$1);
	if (n.algorithmOid !== t.ecPublicKey) throw Error("SEC1 export requires an EC private key");
	return ensureSec1NamedCurveParameters(n.privateKeyDer, n.parametersOid);
}
/**
* Export an EC private key as PEM-encoded SEC 1 ECPrivateKey.
*
* @throws {Error} If the key is not an EC key
*
* @see {@linkcode importSec1Pem} for the inverse operation
* @see {@linkcode exportEncryptedSec1Pem} for password-protected export
*/
async function exportSec1Pem(e) {
	return pemEncode("EC PRIVATE KEY", await exportSec1Der(e));
}
/**
* Import an EC private key from DER-encoded SEC 1 ECPrivateKey.
*
* SEC 1 is the legacy EC-only format. Internally converts to PKCS#8 for import.
* When the ECPrivateKey carries the optional RFC 5915 `parameters [0]` field
* (OpenSSL always writes it), its named-curve OID must match `algorithm.curve`;
* when the field is absent, the caller-supplied curve is trusted.
*
* When `algorithm` is omitted, the curve is inferred from the embedded
* `parameters [0]` field; a key without a supported named curve then fails.
*
* @throws {Error} If DER is not an ECPrivateKey, its embedded curve doesn't
* match `algorithm`, or no curve is available (neither embedded nor supplied)
*
* @see {@linkcode exportSec1Der} for the inverse operation
* @see {@linkcode importSec1Pem} for PEM input
*/
async function importSec1DerOrThrow(e, t) {
	return await importSec1DerKey(e, t, !0);
}
async function importSec1DerKey(e, t, n) {
	assertRuntimeImportKind(t, !0);
	let r = importStage("sec1", "asn1", "invalid_asn1", () => parseSec1PrivateKey(e)), i = importStage("sec1", "algorithm", t === void 0 ? "unsupported_algorithm" : "algorithm_mismatch", () => t === void 0 ? inferSec1ImportInput(r) : (assertSec1MatchesRequestedAlgorithm(r, t), t));
	return await importAsyncStage("sec1", "backend", "backend_rejected", () => importPkcs8DerKey(wrapSec1InPkcs8(e, i.curve), i, n));
}
/**
* Import an EC private key from DER-encoded SEC 1 ECPrivateKey.
*
* @see `importSec1DerOrThrow` for the throwing variant
*/
function importSec1Der(e, t) {
	return importResult(() => importSec1DerOrThrow(e, t));
}
/**
* Import an EC private key from PEM-encoded SEC 1 ECPrivateKey.
*
* Expects the `-----BEGIN EC PRIVATE KEY-----` PEM label. When `algorithm` is
* omitted, the curve is inferred from the embedded `parameters [0]` field
* (see {@linkcode importSec1DerOrThrow}). PEM decoding and key import failures
* reject the returned promise.
*
* @see {@linkcode exportSec1Pem} for the inverse operation
* @see {@linkcode importEncryptedSec1Pem} for encrypted PEM
*/
async function importSec1PemOrThrow(e, t) {
	return await importSec1DerOrThrow(importPemBytes("sec1", "EC PRIVATE KEY", e), t);
}
/**
* Import an EC private key from PEM-encoded SEC 1 ECPrivateKey.
*
* @see `importSec1PemOrThrow` for the throwing variant
*/
function importSec1Pem(e, t) {
	return importResult(() => importSec1PemOrThrow(e, t));
}
/**
* Extract the optional `parameters [0]` curve identifier from a SEC 1 ECPrivateKey.
*
* RFC 5915 §3: `ECPrivateKey ::= SEQUENCE { version INTEGER { ecPrivkeyVer1(1) }
* (ecPrivkeyVer1), privateKey OCTET STRING, parameters [0] ECParameters
* {{ NamedCurve }} OPTIONAL, publicKey [1] BIT STRING OPTIONAL }`.
*/
function parseSec1PrivateKey(t) {
	let n = readSequenceChildren(t), r = n[0], o = n[1], s = n[2], c = n[3];
	if (n.length < 2 || n.length > 4 || r === void 0 || r.tag !== 2 || r.value.length !== 1 || r.value[0] !== 1 || o === void 0 || o.tag !== 4 || s !== void 0 && s.tag !== 160 && s.tag !== 161 || c !== void 0 && (s?.tag !== 160 || c.tag !== 161)) throw Error("Malformed SEC 1 private key");
	let l = s?.tag === 160 ? s : void 0;
	if (l === void 0) return {};
	let u = readRootElement(l.value);
	return {
		parametersTag: u.tag,
		...u.tag === 6 ? { parametersOid: decodeObjectIdentifier(u.value) } : {}
	};
}
/**
* Ensure a SEC 1 ECPrivateKey carries the RFC 5915 `parameters [0]` named
* curve. WebCrypto's PKCS#8 export omits it from the inner ECPrivateKey (the
* curve lives in the envelope's privateKeyAlgorithm), but RFC 5915 wants it in
* standalone SEC 1 — and OpenSSL always writes it. Injecting it keeps exports
* self-describing, so they re-import without an explicit curve.
*/
function ensureSec1NamedCurveParameters(e, r) {
	let i = readSequenceChildren(e);
	if (i.some((e) => e.tag === 160)) return new Uint8Array(e);
	if (r === void 0) throw Error("SEC1 export requires a named curve in the PKCS#8 privateKeyAlgorithm");
	let raw = (t) => e.slice(t.start - t.headerLength, t.end);
	return sequence([
		...i.slice(0, 2).map(raw),
		explicitContext(0, objectIdentifier(r)),
		...i.slice(2).map(raw)
	]);
}
/** Wrap a SEC 1 ECPrivateKey in a PKCS#8 PrivateKeyInfo envelope for WebCrypto import. */
function wrapSec1InPkcs8(e, t$2) {
	return sequence([
		Uint8Array.of(2, 1, 0),
		sequence([objectIdentifier(t.ecPublicKey), objectIdentifier(curveToOid(t$2))]),
		octetString(new Uint8Array(e))
	]);
}
/**
* Derive the import curve from a SEC 1 ECPrivateKey's own RFC 5915
* `parameters [0]` field. SEC 1 encodes no algorithm family (it is EC by
* definition), so only the named curve needs recovering — and it may be
* absent, in which case the caller must supply it.
*/
function inferSec1ImportInput(e) {
	let t = e.parametersTag === 6 && e.parametersOid !== void 0 ? primeEcByOid(e.parametersOid)?.name : void 0;
	if (t === void 0) throw Error("SEC 1 private key does not encode a supported named curve; pass the algorithm explicitly");
	return {
		kind: "ecdsa",
		curve: t
	};
}
function assertSec1MatchesRequestedAlgorithm(e, t) {
	if (e.parametersTag !== void 0 && (e.parametersTag !== 6 || e.parametersOid !== curveToOid(t.curve))) throw Error("SEC 1 private key curve does not match requested import algorithm");
}
// ../../dist/keys/private/traditional-pem.js
/** OpenSSL traditional PEM encryption for PKCS#1 and SEC 1 private keys. @module */
/**
* Export an RSA private key as legacy `Proc-Type: 4,ENCRYPTED` PEM (PKCS#1).
*
* Uses OpenSSL's traditional PEM encryption with MD5-based key derivation.
* For modern encryption, prefer {@linkcode exportEncryptedPkcs8Pem}.
*
* @throws {Error} If the key is not an RSA key
*
* @see {@linkcode importEncryptedPkcs1Pem} for the inverse operation
*/
async function exportEncryptedPkcs1Pem(e, t) {
	return encryptTraditionalPem("RSA PRIVATE KEY", await exportPkcs1Der(e), t);
}
/**
* Export an EC private key as legacy `Proc-Type: 4,ENCRYPTED` PEM (SEC 1).
*
* Uses OpenSSL's traditional PEM encryption with MD5-based key derivation.
* For modern encryption, prefer {@linkcode exportEncryptedPkcs8Pem}.
*
* @throws {Error} If the key is not an EC key
*
* @see {@linkcode importEncryptedSec1Pem} for the inverse operation
*/
async function exportEncryptedSec1Pem(e, t) {
	return encryptTraditionalPem("EC PRIVATE KEY", await exportSec1Der(e), t);
}
/**
* Import an RSA private key from legacy `Proc-Type: 4,ENCRYPTED` PEM (PKCS#1).
*
* Decrypts OpenSSL's traditional PEM encryption format.
*
* @see {@linkcode exportEncryptedPkcs1Pem} for the inverse operation
* @see {@linkcode importEncryptedPkcs8Pem} for modern PBES2 encryption
*/
async function importEncryptedPkcs1PemOrThrow(e, t, n = { kind: "rsa" }) {
	let r = await decryptTraditionalPem("RSA PRIVATE KEY", e, t);
	return assertDecryptedPrivateKey(() => parsePkcs1PrivateKey(r), "Invalid password or encrypted PEM content"), importPkcs1DerOrThrow(r, n);
}
/**
* Import an RSA private key from legacy `Proc-Type: 4,ENCRYPTED` PEM (PKCS#1).
*
* @see `importEncryptedPkcs1PemOrThrow` for the throwing variant
*/
function importEncryptedPkcs1Pem(e, t, n = { kind: "rsa" }) {
	return encryptedImportResult(() => importEncryptedPkcs1PemOrThrow(e, t, n));
}
/**
* Import an EC private key from legacy `Proc-Type: 4,ENCRYPTED` PEM (SEC 1).
*
* Decrypts OpenSSL's traditional PEM encryption format.
*
* @see {@linkcode exportEncryptedSec1Pem} for the inverse operation
* @see {@linkcode importEncryptedPkcs8Pem} for modern PBES2 encryption
*/
async function importEncryptedSec1PemOrThrow(e, t, n) {
	let r = await decryptTraditionalPem("EC PRIVATE KEY", e, t);
	return assertDecryptedPrivateKey(() => parseSec1PrivateKey(r), "Invalid password or encrypted PEM content"), importSec1DerOrThrow(r, n);
}
/**
* Import an EC private key from legacy `Proc-Type: 4,ENCRYPTED` PEM (SEC 1).
*
* @see `importEncryptedSec1PemOrThrow` for the throwing variant
*/
function importEncryptedSec1Pem(e, t, n) {
	return encryptedImportResult(() => importEncryptedSec1PemOrThrow(e, t, n));
}
/** Encrypt DER key material as an OpenSSL-style `Proc-Type: 4,ENCRYPTED` PEM block. */
async function encryptTraditionalPem(e, i, o) {
	let s = o.iv ?? getCrypto().getRandomValues(/* @__PURE__ */ new Uint8Array(16));
	if (s.length !== 16) throw Error("Traditional PEM encryption requires a 16-byte IV");
	let c = aesCbcByName(o.cipher ?? "AES-256-CBC");
	if (c === void 0) throw Error(`Unhandled traditional PEM cipher: ${String(o.cipher)}`);
	let l = await importTraditionalPemAesKey(o.password, s.slice(0, 8), c, ["encrypt"]), u = new Uint8Array(await getCrypto().subtle.encrypt({
		name: "AES-CBC",
		iv: toArrayBuffer(s)
	}, l, toArrayBuffer(i)));
	return formatPemBlock(e, u, ["Proc-Type: 4,ENCRYPTED", `DEK-Info: ${c.name},${toHex(s).toUpperCase()}`]);
}
/** Decrypt a `Proc-Type: 4,ENCRYPTED` PEM block, RFC 1421 §4.6 headers, to plaintext DER. */
async function decryptTraditionalPem(t, n, i) {
	let a = parseTraditionalPemOrThrow(n);
	if (a.label !== t) throw Error(`Expected ${t} PEM block`);
	let c = a.headers.get("DEK-Info"), l = a.headers.get("Proc-Type");
	if (l === void 0 || !isEncryptedProcType(l) || c === void 0) throw Error("Traditional PEM encryption headers missing");
	let [u, d] = c.split(",").map(trimLwsp), f = aesCbcByName(u);
	if (f === void 0 || d === void 0) throw Error("Only AES-128-CBC, AES-192-CBC, and AES-256-CBC traditional PEM encryption is supported");
	if (!isTraditionalPemIvHex(d)) throw Error("Traditional PEM encryption requires a 16-byte IV encoded as 32 hex characters");
	let p = hexToBytes(d);
	return await decryptPasswordProtectedData(() => importTraditionalPemAesKey(i, p.slice(0, 8), f, ["decrypt"]), p, base64Decode(a.base64Body), "Invalid password or encrypted PEM content");
}
/** Derive and import an AES-CBC key for legacy PEM encryption using OpenSSL `EVP_BytesToKey`. */
function importTraditionalPemAesKey(e, n, r, i) {
	let o = opensslBytesToKey(e, n, r.keyLengthBytes);
	return getCrypto().subtle.importKey("raw", toArrayBuffer(o), {
		name: "AES-CBC",
		length: r.keyLengthBits
	}, !1, i);
}
/**
* RFC 1421 §4.6.1.1 `Proc-Type: 4,ENCRYPTED`.
*
* Fields are trimmed because RFC 822 §3.1.1 unfolding leaves an LWSP-char
* wherever the header was folded.
*/
function isEncryptedProcType(e) {
	let t = e.split(",");
	return t.length === 2 && trimLwsp(t[0] ?? "") === "4" && trimLwsp(t[1] ?? "") === "ENCRYPTED";
}
function isTraditionalPemIvHex(e) {
	return e.length === 32 && /^[0-9A-Fa-f]+$/.test(e);
}
/** OpenSSL `EVP_BytesToKey` with MD5 — derives a fixed-length key from password + salt. */
function opensslBytesToKey(e, t, n) {
	let r = new TextEncoder().encode(e), a = [], o = /* @__PURE__ */ new Uint8Array(), s = 0;
	for (; s < n;) {
		let e = new Uint8Array(o.length + r.length + t.length);
		e.set(o, 0), e.set(r, o.length), e.set(t, o.length + r.length), o = md5(e), a.push(o), s += o.length;
	}
	let c = new Uint8Array(n), l = 0;
	for (let e of a) {
		let t = e.slice(0, Math.min(e.length, n - l));
		if (c.set(t, l), l += t.length, l >= n) break;
	}
	return c;
}
// ../../dist/keys/private/encrypted-pkcs8.js
/** PBES2-encrypted PKCS#8 import, export and inspection. @module */
/**
* Export a private key as DER-encoded PBES2-encrypted PKCS#8 EncryptedPrivateKeyInfo.
*
* Uses PBES2 (PKCS#5 v2.1) with AES-CBC and PBKDF2. Compatible with OpenSSL.
*
* @param privateKey - The private key to export
* @param options - Encryption options including password and optional algorithm settings
*
* @throws {RangeError} If `options.iterations` is not an integer from 1 to 4294967295
*
* @see {@linkcode importEncryptedPkcs8Der} for the inverse operation
* @see {@linkcode exportEncryptedPkcs8Pem} for PEM output
*/
async function exportEncryptedPkcs8Der(e, t) {
	let r = await exportPkcs8Der(e), a = await encryptPbes2(r, t);
	return sequence([a.algorithmIdentifierDer, octetString(a.encryptedData)]);
}
/**
* Export a private key as PEM-encoded PBES2-encrypted PKCS#8 EncryptedPrivateKeyInfo.
*
* @example
* ```ts
* const keys = await generateKeyPair();
* const pem = await exportEncryptedPkcs8Pem(keys.privateKey, { password: 'secret' });
* // -----BEGIN ENCRYPTED PRIVATE KEY-----
* // MIHsMFcGCSqGSIb3DQEFDTBKMCkGCSqGSIb3DQEFDDAc...
* // -----END ENCRYPTED PRIVATE KEY-----
* ```
*
* @see {@linkcode importEncryptedPkcs8Pem} for the inverse operation
*/
async function exportEncryptedPkcs8Pem(e, t) {
	return pemEncode("ENCRYPTED PRIVATE KEY", await exportEncryptedPkcs8Der(e, t));
}
/**
* Import a private key from DER-encoded PBES2-encrypted PKCS#8 EncryptedPrivateKeyInfo.
*
* Decrypts the PBES2 envelope using the provided password, then imports the key.
*
* When `algorithm` is omitted, it is inferred from the decrypted key's own
* `privateKeyAlgorithm` (see {@linkcode importPkcs8DerOrThrow}).
*
* @param der - DER-encoded EncryptedPrivateKeyInfo bytes
* @param password - Decryption password
* @param algorithm - Optional expected algorithm; must match decrypted key when given
* @param options - KDF work-factor limit
*
* @throws {Error} If DER is malformed, password is wrong, the PBKDF2 iteration
* count exceeds `options.maxKdfIterations`, or algorithm doesn't match
*
* @see {@linkcode exportEncryptedPkcs8Der} for the inverse operation
*/
async function importEncryptedPkcs8DerOrThrow(e, t, n, r) {
	return await importEncryptedPkcs8WithBudget(e, t, n, createKdfBudget(r));
}
async function importEncryptedPkcs8WithBudget(e, t, n, r) {
	let i = readEncryptedPkcs8Envelope(e), a = await decryptPbes2(i.algorithmIdentifierDer, i.encryptedData, t, r);
	return assertDecryptedPrivateKey(() => parsePkcs8PrivateKey(a), "Invalid password or encrypted content"), importPkcs8DerOrThrow(a, n);
}
/** Splits a DER `EncryptedPrivateKeyInfo` into its AlgorithmIdentifier DER and encryptedData bytes. */
function readEncryptedPkcs8Envelope(n) {
	let i$1;
	try {
		i$1 = readSequenceChildren(n);
	} catch (n) {
		throw rethrowDecodeRefusal(n, i), Error("Malformed EncryptedPrivateKeyInfo");
	}
	let a = i$1[0], o = i$1[1];
	if (i$1.length !== 2 || a === void 0 || o === void 0 || o.tag !== 4) throw Error("Malformed EncryptedPrivateKeyInfo");
	return {
		algorithmIdentifierDer: n.slice(a.start - a.headerLength, a.end),
		encryptedData: o.value
	};
}
/**
* Reads the PBES2 encryption parameters of a DER PKCS#8
* `EncryptedPrivateKeyInfo` (RFC 5958 §3) without the password: PBKDF2
* iteration count, salt, and PRF, plus the AES-CBC variant and IV.
* Throws on malformed DER, a non-PBES2 encryption algorithm, or a PBKDF2
* iteration count outside 1 to 4294967295.
*/
function inspectEncryptedPkcs8Der(e) {
	return parsePbes2AlgorithmIdentifier(readEncryptedPkcs8Envelope(e).algorithmIdentifierDer);
}
/**
* Import a private key from DER-encoded PBES2-encrypted PKCS#8 EncryptedPrivateKeyInfo.
*
* @see `importEncryptedPkcs8DerOrThrow` for the throwing variant
*/
function importEncryptedPkcs8Der(e, t, n, r) {
	return encryptedImportResult(() => importEncryptedPkcs8DerOrThrow(e, t, n, r));
}
/**
* Import a private key from PEM-encoded PBES2-encrypted PKCS#8 EncryptedPrivateKeyInfo.
*
* When `algorithm` is omitted, it is inferred from the decrypted key's own
* `privateKeyAlgorithm` (see {@linkcode importPkcs8DerOrThrow}).
*
* @example
* ```ts
* const key = await importEncryptedPkcs8PemOrThrow(pem, 'secret', { kind: 'rsa' });
* const inferred = await importEncryptedPkcs8PemOrThrow(pem, 'secret');
* ```
*/
async function importEncryptedPkcs8PemOrThrow(e, t, n, r) {
	let i = createKdfBudget(r);
	return await importEncryptedPkcs8WithBudget(pemDecodeOrThrow("ENCRYPTED PRIVATE KEY", e), t, n, i);
}
/**
* Import a private key from PEM-encoded PBES2-encrypted PKCS#8 EncryptedPrivateKeyInfo.
*
* @see `importEncryptedPkcs8PemOrThrow` for the throwing variant
*/
function importEncryptedPkcs8Pem(e, t, n, r) {
	return encryptedImportResult(() => importEncryptedPkcs8PemOrThrow(e, t, n, r));
}
// ../../dist/keys/spki-text.js
/**
* Export a public key as PEM-encoded SubjectPublicKeyInfo.
*
* @example
* ```ts
* const keys = await generateKeyPair();
* const pem = await exportSpkiPem(keys.publicKey);
* ```
*/
async function exportSpkiPem(e) {
	return pemEncode("PUBLIC KEY", await exportSpkiDer(e));
}
/**
* Import a public key from PEM-encoded SubjectPublicKeyInfo.
*
* PEM decoding and key import failures reject the returned promise.
*
* @example
* ```ts
* const pem = `-----BEGIN PUBLIC KEY-----
* MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...
* -----END PUBLIC KEY-----`;
* const key = await importSpkiPemOrThrow(pem, { kind: 'ecdsa', curve: 'P-256' });
* ```
*
* @see {@linkcode exportSpkiPem} for the inverse operation
*/
async function importSpkiPemOrThrow(e, n) {
	let r = importPemBytes("spki", "PUBLIC KEY", e);
	return await importSpkiDerOrThrow(r, n);
}
/**
* Import a public key from PEM-encoded SubjectPublicKeyInfo.
*
* @see `importSpkiPemOrThrow` for the throwing variant
*/
function importSpkiPem(e, t) {
	return importResult(() => importSpkiPemOrThrow(e, t));
}
/**
* Import a public key from base64-encoded SubjectPublicKeyInfo (no PEM headers).
*
* Base64 decoding and key import failures reject the returned promise.
*
* @see {@linkcode exportBinaryBase64} for the inverse operation
* @see {@linkcode importSpkiPem} for PEM input with headers
*/
async function importSpkiBase64OrThrow(t, n) {
	let r = importBase64Bytes("spki", t);
	return await importSpkiDerOrThrow(r, n);
}
/**
* Import a public key from base64-encoded SubjectPublicKeyInfo (no PEM headers).
*
* @see `importSpkiBase64OrThrow` for the throwing variant
*/
function importSpkiBase64(e, t) {
	return importResult(() => importSpkiBase64OrThrow(e, t));
}
// ../../dist/keys/private/pem.js
function privateKeyContainer(e) {
	switch (e) {
		case "PRIVATE KEY": return "pkcs8";
		case "RSA PRIVATE KEY": return "pkcs1";
		case "EC PRIVATE KEY": return "sec1";
		case "ENCRYPTED PRIVATE KEY": return throwImportFailure("pkcs8", "container", "encrypted_key");
		default: throwImportFailure(void 0, "container", "unsupported_container");
	}
}
/**
* Imports exactly one unencrypted private-key PEM block by its label: PKCS#8 `PRIVATE KEY`,
* PKCS#1 `RSA PRIVATE KEY`, or SEC1 `EC PRIVATE KEY`. Bundles (including a certificate plus key)
* are refused rather than selecting an arbitrary block. Non-PEM surrounding text follows the
* shared PEM scanner's behavior. Encrypted PKCS#8 and traditional encrypted PEM require the
* explicit password-taking import functions. No format guessing or decryption is attempted.
*
* Without `algorithm`, existing inference applies (RSA defaults to PKCS#1v1.5/SHA-256).
* An explicit descriptor additionally asserts key family/curve and selects RSA padding/hash.
* Pass `{ extractable: false }` as `options` to get a key that `crypto.subtle.exportKey` refuses.
*/
async function importPrivateKeyPemOrThrow(n, u, d) {
	let f = d?.maxInputChars;
	f !== void 0 && ((!Number.isSafeInteger(f) || f < 1) && throwImportFailure(void 0, "pem", "invalid_input_limit"), n.length > f && throwImportFailure(void 0, "pem", "input_too_large", "limit_exceeded"));
	let p = d?.extractable ?? !0;
	assertRuntimeImportKind(u, !0);
	let m = importStage(void 0, "pem", "invalid_armor", () => splitPemTextBlocksOrThrow(n));
	m.length > 1 && throwImportFailure(void 0, "container", "multiple_blocks");
	let h = m[0];
	h === void 0 && throwImportFailure(void 0, "container", "unsupported_container");
	let g = privateKeyContainer(h.label);
	switch (importStage(g, "pem", "invalid_armor", () => parseTraditionalPemOrThrow(h.pem)).headers.size > 0 && throwImportFailure(g, "container", "encrypted_key"), g) {
		case "pkcs8": return await importPkcs8DerKey(importPemBytes(g, h.label, h.pem), u, p);
		case "pkcs1": return u !== void 0 && u.kind !== "rsa" && throwImportFailure(g, "algorithm", "algorithm_mismatch"), await importPkcs1DerKey(importPemBytes(g, h.label, h.pem), u ?? { kind: "rsa" }, p);
		case "sec1": return u !== void 0 && u.kind !== "ecdsa" && throwImportFailure(g, "algorithm", "algorithm_mismatch"), await importSec1DerKey(importPemBytes(g, h.label, h.pem), u, p);
	}
}
/** Result-returning counterpart of {@linkcode importPrivateKeyPemOrThrow}. */
function importPrivateKeyPem(e, t, r) {
	return importResult(() => importPrivateKeyPemOrThrow(e, t, r));
}
export { importPkcs1DerOrThrow as A, importSec1Der as C, exportPkcs1Der as D, importSec1PemOrThrow as E, importPkcs1PemOrThrow as M, rsa_der_exports as N, exportPkcs1Pem as O, exportSec1Pem as S, importSec1Pem as T, importEncryptedPkcs1Pem as _, importSpkiBase64OrThrow as a, importEncryptedSec1PemOrThrow as b, exportEncryptedPkcs8Der as c, importEncryptedPkcs8DerOrThrow as d, importEncryptedPkcs8Pem as f, exportEncryptedSec1Pem as g, exportEncryptedPkcs1Pem as h, importSpkiBase64 as i, importPkcs1Pem as j, importPkcs1Der as k, exportEncryptedPkcs8Pem as l, inspectEncryptedPkcs8Der as m, importPrivateKeyPemOrThrow as n, importSpkiPem as o, importEncryptedPkcs8PemOrThrow as p, exportSpkiPem as r, importSpkiPemOrThrow as s, importPrivateKeyPem as t, importEncryptedPkcs8Der as u, importEncryptedPkcs1PemOrThrow as v, importSec1DerOrThrow as w, exportSec1Der as x, importEncryptedSec1Pem as y };
