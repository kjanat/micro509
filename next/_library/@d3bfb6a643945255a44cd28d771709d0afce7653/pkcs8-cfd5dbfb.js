import { a as algorithmIdentifierFields, t as publicKeyPayload } from "./spki-0efcb032.js";
import { B as octetString, G as readRootElement, I as integer, K as readSequenceChildren, Q as tlv, q as sequence } from "./asn1-af62fcb0.js";
import { c as safeCurveByOid } from "./digests-a92bf516.js";
import { C as getCrypto, T as runProviderOperation, _ as r, a as importStage, d as privateKeyUsages, g as isRsaAlgorithm, h as toImportAlgorithm, i as importResult, n as importAsyncStage, p as resolveKeyImportInput, r as importBackendStage, s as assertRuntimeImportKind, u as keyAlgorithmMetadata } from "./import-717fc2cb.js";
import { t as bytesEqual } from "./bytes-ec139519.js";
import { f as base64Decode, o as pemDecodeOrThrow, s as pemEncode } from "./pem-e3dff8ac.js";
import { t as exportSpkiDer } from "./spki-200426a7.js";
import { u as throwMicro509Error } from "./result-7929c1dd.js";
// ../../dist/keys/derive.js
/** Derive the public half of an extractable private key using its JWK components. @module */
/** Project a private key to the provider's canonical public SPKI encoding. */
async function deriveSpkiDer(e) {
	let t = await derivePublicKey(e);
	return runProviderOperation("WebCrypto could not export the derived SPKI", () => exportSpkiDer(t));
}
/**
* Derive the matching public key from an imported (or generated) private key.
*
* The `import*` functions that read a PKCS#8 / PKCS#1 / SEC 1 / JWK private key
* return a bare `CryptoKey` with only `sign` (or, for RSA-OAEP, `decrypt`)
* usage — there is no accompanying public handle. This bridges that gap: it
* exports the private key's JWK, strips the private components, and re-imports
* the public half with `verify` (RSA-OAEP: `encrypt`) usage, so callers can go
* straight to {@linkcode exportSpkiDer} / {@linkcode exportSpkiPem} (e.g. to
* rebuild a self-signed cert or distribute the public key when only the
* private key is on disk).
*
* Supports RSA (`n`/`e`), ECDSA (`x`/`y`), and Ed25519 (`x`). The derived key
* inherits the private key's algorithm parameters (hash, curve). When the
* private key cannot be exported, supply a public key to {@linkcode verifyKeyPair}
* to test the pair without deriving a key.
*
* @param privateKey - An extractable private `CryptoKey`
* @returns Extractable public `CryptoKey` with `verify` (RSA-OAEP: `encrypt`) usage
*
* @throws {ResultError} With `key_unsuitable` for the wrong key role,
* `key_not_extractable` for a protected key, `unsupported_algorithm` for an
* unsupported key type or `provider_failure` if WebCrypto cannot derive the key.
*
* @example
* ```ts
* const privateKey = await importPkcs8PemOrThrow(pem, { kind: 'ecdsa', curve: 'P-256' });
* const publicKey = await derivePublicKey(privateKey);
* const spkiPem = await exportSpkiPem(publicKey);
* ```
*
* @see {@linkcode exportSpkiDer} for exporting the derived key
*/
async function derivePublicKey(i) {
	i.type !== "private" && throwMicro509Error("key_unsuitable", "derivePublicKey requires a private CryptoKey"), i.extractable || throwMicro509Error("key_not_extractable", "Cannot derive public key from a non-extractable private key");
	let { name: o } = i.algorithm;
	o !== "ECDSA" && o !== "Ed25519" && !isRsaAlgorithm(o) && throwMicro509Error("unsupported_algorithm", "Cannot derive a public key for this algorithm");
	let s = o === r.oaep ? "encrypt" : "verify";
	return await runProviderOperation("WebCrypto could not derive the public key", async () => {
		let { subtle: e } = getCrypto(), t = toPublicJwk(await e.exportKey("jwk", i), s);
		return e.importKey("jwk", t, i.algorithm, !0, [s]);
	});
}
/** Project a private JWK onto its public-only members, discarding private key material. */
function toPublicJwk(e, t) {
	if (e.kty !== "RSA" && e.kty !== "EC" && e.kty !== "OKP") throw Error(`Cannot derive public key: unsupported JWK key type ${String(e.kty)}`);
	let n = { ...e };
	for (let e of [
		"d",
		"p",
		"q",
		"dp",
		"dq",
		"qi",
		"oth",
		"k"
	]) delete n[e];
	return n.key_ops = [t], n.ext = !0, n;
}
// ../../dist/keys/armor.js
/** PEM and base64 decoding with key import diagnostics. @module */
function importPemBytes(e, r, i, a) {
	return importStage(e, "pem", "invalid_armor", () => pemDecodeOrThrow(r, i, a));
}
function importBase64Bytes(n, r) {
	return importStage(n, "base64", "invalid_base64", () => base64Decode(r));
}
// ../../dist/keys/private/pkcs8.js
/** PKCS#8 PrivateKeyInfo and RFC 5958 OneAsymmetricKey. @module */
/**
* Export a private key as DER-encoded PKCS#8 PrivateKeyInfo.
*
* @see {@linkcode importPkcs8Der} for the inverse operation
* @see {@linkcode exportPkcs8Pem} for PEM output
* @see {@linkcode exportEncryptedPkcs8Der} for password-protected export
*/
async function exportPkcs8Der(e) {
	return new Uint8Array(await getCrypto().subtle.exportKey("pkcs8", e));
}
/**
* Export a private key as PEM-encoded PKCS#8 PrivateKeyInfo.
*
* @example
* ```ts
* const keys = await generateKeyPair();
* const pem = await exportPkcs8Pem(keys.privateKey);
* // -----BEGIN PRIVATE KEY-----
* // MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEH...
* // -----END PRIVATE KEY-----
* ```
*
* @see {@linkcode importPkcs8Pem} for the inverse operation
* @see {@linkcode exportEncryptedPkcs8Pem} for password-protected export
*/
async function exportPkcs8Pem(e) {
	return pemEncode("PRIVATE KEY", await exportPkcs8Der(e));
}
/**
* Import a private key from DER-encoded PKCS#8 PrivateKeyInfo.
*
* When `algorithm` is omitted, the algorithm (and, for EC keys, the curve) is
* inferred from the PrivateKeyInfo's own `privateKeyAlgorithm` — useful for
* keys whose type isn't known ahead of time. Pass `algorithm` to additionally
* assert that the DER matches an expected algorithm.
*
* An RFC 5958 v2 `OneAsymmetricKey` carrying `attributes [0]` or `publicKey [1]`
* is reduced to its v1 fields for the platform import, which Bun 1.3.14 and
* earlier rejects outright
* ([oven-sh/bun#35432](https://github.com/oven-sh/bun/issues/35432)). A
* `publicKey [1]` field is checked against the private key it accompanies.
*
* @param der - DER-encoded PKCS#8 PrivateKeyInfo bytes
* @param algorithm - Optional expected algorithm; must match key contents when given
* @returns Extractable CryptoKey with `sign` usage
*
* @throws {Error} If DER is malformed, encodes an unsupported algorithm, doesn't match `algorithm`, or carries a `publicKey [1]` that is not the private key's own
*
* @see {@linkcode exportPkcs8Der} for the inverse operation
* @see {@linkcode importPkcs8Pem} for PEM input
* @see {@linkcode importEncryptedPkcs8Der} for encrypted PKCS#8
*/
async function importPkcs8DerOrThrow(e, t) {
	return await importPkcs8DerKey(e, t, !0);
}
async function importPkcs8DerKey(e, t, n) {
	assertRuntimeImportKind(t, !0);
	let r = importStage("pkcs8", "asn1", "invalid_asn1", () => parsePkcs8PrivateKey(e)), i = importStage("pkcs8", "algorithm", t === void 0 ? "unsupported_algorithm" : "algorithm_mismatch", () => resolveKeyImportInput(r, t, "pkcs8")), a = toImportAlgorithm(i), o = privateKeyUsages(i), s = new Uint8Array(r.v1Der), importPrivateKey = (e) => importBackendStage("pkcs8", (t) => t.importKey("pkcs8", s, a, e, o)), c = r.declaredPublicKey;
	if (c === void 0) return await importPrivateKey(n);
	let l = await importPrivateKey(!0);
	return await importAsyncStage("pkcs8", "asn1", "public_key_mismatch", () => assertDeclaredPublicKeyMatches(l, c)), n ? l : await importPrivateKey(!1);
}
/**
* Reject a OneAsymmetricKey whose `publicKey [1]` field is not the public key of
* its own `privateKey`.
*
* RFC 8410 Appendix A: "Key mismatch errors: If a public key is provided, it may
* not agree with the private key because either it is wrong or the wrong
* algorithm was used."
*/
async function assertDeclaredPublicKeyMatches(e, t) {
	let n = await deriveSpkiDer(e), r = publicKeyPayload(readSequenceChildren(n)[1], "Malformed PKCS#8 private key");
	if (!bytesEqual(r, t) && !(e.algorithm.name === "ECDSA" && matchesCompressedPoint(r, t))) throw Error("PKCS#8 publicKey does not match the private key");
}
/**
* RFC 5480 §2.2 permits compressed EC points. WebCrypto already validated
* the derived point, so its x coordinate and the low bit of y identify it
* without reconstructing the curve point from untrusted input.
*/
function matchesCompressedPoint(e, t) {
	let n = t.length - 1;
	if (e[0] !== 4 || n <= 0 || e.length !== 1 + 2 * n) return !1;
	let r = e.at(-1);
	return r !== void 0 && t[0] === (2 | r & 1) && bytesEqual(e.subarray(1, 1 + n), t.subarray(1));
}
/**
* Import a private key from DER-encoded PKCS#8 PrivateKeyInfo.
*
* @see `importPkcs8DerOrThrow` for the throwing variant
*/
function importPkcs8Der(e, t) {
	return importResult(() => importPkcs8DerOrThrow(e, t));
}
/**
* Import a private key from PEM-encoded PKCS#8 PrivateKeyInfo.
*
* When `algorithm` is omitted, it is inferred from the key's own
* `privateKeyAlgorithm` (see {@linkcode importPkcs8DerOrThrow}).
* Set `options.wholeInput` to require that the input consists of one
* unencrypted `PRIVATE KEY` block. PEM decoding and key import failures
* reject the returned promise in either mode.
*
* @example
* ```ts
* const key = await importPkcs8PemOrThrow(pemString, { kind: 'ecdsa', curve: 'P-256' });
* const inferred = await importPkcs8PemOrThrow(pemString);
* ```
*/
async function importPkcs8PemOrThrow(e, t, n) {
	return await importPkcs8DerOrThrow(importPemBytes("pkcs8", "PRIVATE KEY", e, n), t);
}
/**
* Import a private key from PEM-encoded PKCS#8 PrivateKeyInfo.
* Set `options.wholeInput` to require one complete `PRIVATE KEY` block.
*
* @see `importPkcs8PemOrThrow` for the throwing variant
*/
function importPkcs8Pem(e, t, n) {
	return importResult(() => importPkcs8PemOrThrow(e, t, n));
}
/**
* Import a private key from base64-encoded PKCS#8 PrivateKeyInfo (no PEM headers).
*
* Base64 decoding and key import failures reject the returned promise.
*
* @see {@linkcode exportBinaryBase64} for the inverse operation
* @see {@linkcode importPkcs8Pem} for PEM input with headers
*/
async function importPkcs8Base64OrThrow(e, t) {
	return await importPkcs8DerOrThrow(importBase64Bytes("pkcs8", e), t);
}
/**
* Import a private key from base64-encoded PKCS#8 PrivateKeyInfo (no PEM headers).
*
* @see `importPkcs8Base64OrThrow` for the throwing variant
*/
function importPkcs8Base64(e, t) {
	return importResult(() => importPkcs8Base64OrThrow(e, t));
}
/** Extract algorithm OID and inner key bytes from a PKCS#8 PrivateKeyInfo envelope. */
function parsePkcs8PrivateKey(r) {
	let o = readSequenceChildren(r), s = o[0], l = o[1], u = o[2];
	if (o.length < 3 || s === void 0 || s.tag !== 2 || l === void 0 || l.tag !== 48 || u === void 0 || u.tag !== 4) throw Error("Malformed PKCS#8 private key");
	let d = validateOneAsymmetricKeyTail(o.slice(3));
	if (readPkcs8Version(s.value) !== (d === void 0 ? 0 : 1)) throw Error("Malformed PKCS#8 private key");
	let p = r.slice(l.start - l.headerLength, l.end), m = algorithmIdentifierFields(readSequenceChildren(p), "PKCS#8 private key");
	return safeCurveByOid(m.oid) !== void 0 && assertCurvePrivateKey(u.value), {
		...keyAlgorithmMetadata(m),
		privateKeyDer: u.value,
		v1Der: o.length === 3 ? r : sequence([
			integer(Uint8Array.of(0)),
			p,
			octetString(u.value)
		]),
		...d === void 0 ? {} : { declaredPublicKey: d }
	};
}
/**
* Reject a `privateKey` field that does not hold exactly one DER `CurvePrivateKey`.
*
* RFC 8410 §7: "when encoding a OneAsymmetricKey object, the private key is
* wrapped in a CurvePrivateKey object and wrapped by the OCTET STRING of the
* 'privateKey' field", and `CurvePrivateKey ::= OCTET STRING`.
*/
function assertCurvePrivateKey(e) {
	if (readRootElement(e).tag !== 4) throw Error("Malformed PKCS#8 private key");
}
/**
* Validate the OneAsymmetricKey tail after `privateKey` and return the
* `publicKey [1]` octets when the field is present.
*
* RFC 5958 §2 encodes `attributes [0]` as an IMPLICIT constructed `SET OF`
* (tag `A0`); RFC 8410 §7 adds `publicKey [1]` as an IMPLICIT primitive
* `BIT STRING` (tag `81`) after it. Each appears at most once and in that order.
* The type's two X.680 extensibility markers admit later additions, which take
* the next context-specific numbers, so `[2]` and above are tolerated and every
* other class is malformed.
*/
function validateOneAsymmetricKeyTail(e) {
	let t = !1, n, r = !1;
	for (let i of e) {
		let e = (i.tag & 192) == 128 ? i.tagNumber : -1;
		if (e === 0) {
			if (t || n !== void 0 || r || i.tag !== 160) throw Error("Malformed PKCS#8 private key");
			assertOneAsymmetricKeyAttributes(i.value), t = !0;
		} else if (e === 1) {
			if (n !== void 0 || r || i.tag !== 129) throw Error("Malformed PKCS#8 private key");
			n = readPublicKeyBitString(i.value);
		} else if (e >= 2) r = !0;
		else throw Error("Malformed PKCS#8 private key");
	}
	return n;
}
/**
* Reject an `attributes [0]` field that does not hold a `SET OF Attribute`.
*
* RFC 5958 §2 types the field `Attributes ::= SET OF Attribute`, over the
* `Attribute ::= SEQUENCE { attrType OBJECT IDENTIFIER, attrValues SET OF
* AttributeValue }` of RFC 5652 §5.3. The implicit tag has replaced the SET OF
* tag, so the members are read back under a universal constructed one.
*/
function assertOneAsymmetricKeyAttributes(e) {
	let t = tlv(48, e);
	for (let e of readSequenceChildren(t)) {
		if (e.tag !== 48) throw Error("Malformed PKCS#8 private key");
		let n = readSequenceChildren(t.slice(e.start - e.headerLength, e.end)), r = n[0], a = n[1];
		if (n.length !== 2 || r === void 0 || r.tag !== 6 || a === void 0 || a.tag !== 49) throw Error("Malformed PKCS#8 private key");
	}
}
/** Reject a `publicKey [1]` BIT STRING that is not octet-aligned or carries no key octets. */
function readPublicKeyBitString(e) {
	if (e.length < 2 || e[0] !== 0) throw Error("Malformed PKCS#8 private key");
	return e.slice(1);
}
/** Decode the canonical RFC 5958 version INTEGER content, `v1(0)` or `v2(1)`. */
function readPkcs8Version(e) {
	let t = e[0];
	if (e.length !== 1 || t !== 0 && t !== 1) throw Error("Malformed PKCS#8 private key");
	return t;
}
export { importPkcs8Der as a, importPkcs8Pem as c, importBase64Bytes as d, importPemBytes as f, importPkcs8Base64OrThrow as i, importPkcs8PemOrThrow as l, deriveSpkiDer as m, exportPkcs8Pem as n, importPkcs8DerKey as o, derivePublicKey as p, importPkcs8Base64 as r, importPkcs8DerOrThrow as s, exportPkcs8Der as t, parsePkcs8PrivateKey as u };
