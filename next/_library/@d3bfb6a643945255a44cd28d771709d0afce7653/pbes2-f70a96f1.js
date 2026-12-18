import { o as decodeAlgorithmFields } from "./spki-0efcb032.js";
import { B as octetString, K as readSequenceChildren, L as integerFromNumber, R as nullValue, q as sequence, s as decodeIntegerNumber, y as toArrayBuffer, z as objectIdentifier } from "./asn1-af62fcb0.js";
import { t as t$2 } from "./oids-f369440c.js";
import { i } from "./digests-a92bf516.js";
import { C as getCrypto, T as runProviderOperation } from "./import-717fc2cb.js";
import { c as rethrowIfInvariant, u as throwMicro509Error } from "./result-7929c1dd.js";
// ../../dist/internal/crypto/aes-cbc.js
/** AES-CBC identifiers and sizes shared by PBES2 and traditional PEM. @module */
function aesCbc(e, t) {
	return {
		name: `AES-${e}-CBC`,
		oid: t,
		keyLengthBits: e,
		keyLengthBytes: e / 8
	};
}
const t$1 = [
	aesCbc(128, t$2.aes128Cbc),
	aesCbc(192, t$2.aes192Cbc),
	aesCbc(256, t$2.aes256Cbc)
];
/** Resolve an exact cipher name, including names read from DEK-Info. */
function aesCbcByName(e) {
	return t$1.find((t) => t.name === e);
}
/** Resolve the encryption scheme identifier in PBES2 parameters. */
function aesCbcByOid(e) {
	return t$1.find((t) => t.oid === e);
}
// ../../dist/internal/password/errors.js
/**
* Wrong-password failures shared by encrypted key and container formats.
*
* @module
*/
/** Module-private brand so {@link isWrongPasswordError} cannot be fooled by look-alike errors. */
const e$1 = Symbol("micro509.WrongPasswordError");
/**
* Thrown when password-based decryption fails its integrity check, which in
* practice means the supplied password was wrong (or the ciphertext was
* corrupted). Lets callers distinguish a bad password from malformed input.
*/
function wrongPasswordError(t) {
	return Object.assign(Error(t), {
		name: "WrongPasswordError",
		[e$1]: !0
	});
}
/** Type guard: was decryption rejected for a wrong password / corrupt content? */
function isWrongPasswordError(t) {
	return t instanceof Error && e$1 in t;
}
// ../../dist/internal/password/decrypt.js
/** Password-protected AES-CBC decryption shared by PBES2 and traditional PEM. @module */
/** Derivation failures say nothing about the password. Only CBC rejection can indicate bad padding. */
async function decryptPasswordProtectedData(o, s, c, l) {
	let u = await runProviderOperation("WebCrypto could not derive the decryption key", o);
	try {
		let n = await getCrypto().subtle.decrypt({
			name: "AES-CBC",
			iv: toArrayBuffer(s)
		}, u, toArrayBuffer(c));
		return new Uint8Array(n);
	} catch (e) {
		if (rethrowIfInvariant(e), e instanceof DOMException && e.name === "OperationError") throw wrongPasswordError(l);
		throwMicro509Error("provider_failure", "WebCrypto could not decrypt the key material");
	}
}
// ../../dist/internal/password/budget.js
/**
* Account for password derivation work across one operation.
*
* @module
*/
/** Upper bound on PBKDF2 iteration counts accepted from untrusted input. */
const e = 2e6;
const t = Symbol("micro509.KdfIterationLimitError");
/** Thrown before key derivation when an encoded iteration count exceeds the caller's limit. */
function kdfIterationLimitError(e, n) {
	return Object.assign(/* @__PURE__ */ Error(`KDF iteration count ${e} exceeds the remaining budget of ${n}`), {
		name: "KdfIterationLimitError",
		[t]: !0
	});
}
/** Type guard: was derivation refused because the iteration count exceeds the limit? */
function isKdfIterationLimitError(e) {
	return e instanceof Error && t in e;
}
/** Opens a budget from the caller's limit. Throws when that limit is not a positive integer. */
function createKdfBudget(t, n = e) {
	let r = t?.maxKdfIterations ?? n;
	if (!Number.isSafeInteger(r) || r < 1) throw RangeError(`Invalid maxKdfIterations: must be an integer >= 1, got ${r}`);
	return { remaining: r };
}
/** Charges iterations against the budget, throwing before any derivation runs. */
function chargeKdfBudget(e, t) {
	if (t > e.remaining) throw kdfIterationLimitError(t, e.remaining);
	e.remaining -= t;
}
// ../../dist/internal/password/pbkdf2.js
/**
* PBKDF2 parameters (RFC 8018 Appendix A.2) and WebCrypto derivation.
*
* @module
*/
const c = 0xffffffff;
/**
* Identify the optional INTEGER before the PRF. Keep the original elements so
* each profile can check salt choices, defaults, trailing fields and integer
* bounds in the order required by its diagnostics.
*/
function readPbkdf2Fields(e, t) {
	let n = readSequenceChildren(e), [r, a, o] = n;
	if (r === void 0 || a === void 0 || a.tag !== 2) throw Error(`Malformed ${t}`);
	let s = o?.tag === 2 ? o : void 0, c = s === void 0 ? 2 : 3;
	return {
		salt: r,
		iterationCount: a,
		keyLength: s,
		prf: n[c],
		hasTrailingFields: n.length > c + 1
	};
}
/** Both writers emit keyLength. A caller selecting the default PRF omits its encoding. */
function encodePbkdf2AlgorithmIdentifier(e, i, s, c) {
	return sequence([objectIdentifier(t$2.pbkdf2), sequence([
		octetString(e),
		integerFromNumber(i),
		integerFromNumber(s),
		...c === void 0 ? [] : [c]
	])]);
}
function isPbkdf2IterationCount(e) {
	return Number.isInteger(e) && e >= 1 && e <= 0xffffffff;
}
function assertPbkdf2IterationCount(e) {
	if (!isPbkdf2IterationCount(e)) throw RangeError(`Invalid iterations: must be an integer from 1 to ${c}, got ${e}`);
}
function importPbkdf2Password(t, n) {
	return getCrypto().subtle.importKey("raw", toArrayBuffer(t), "PBKDF2", !1, [n]);
}
/** Derive a non-extractable key without exposing the raw key bytes. */
async function derivePbkdf2Key(t, n, r, i, a, o) {
	assertPbkdf2IterationCount(r);
	let c = await importPbkdf2Password(t, "deriveKey");
	return getCrypto().subtle.deriveKey({
		name: "PBKDF2",
		salt: toArrayBuffer(n),
		iterations: r,
		hash: i
	}, c, a, !1, o);
}
async function derivePbkdf2Bytes(t, n, r, i, a) {
	assertPbkdf2IterationCount(r);
	let o = await importPbkdf2Password(t, "deriveBits");
	return new Uint8Array(await getCrypto().subtle.deriveBits({
		name: "PBKDF2",
		salt: toArrayBuffer(n),
		iterations: r,
		hash: i
	}, o, a * 8));
}
// ../../dist/internal/password/pbes2.js
/**
* PBES2 password-based encryption and decryption (RFC 8018).
*
* Supports AES-CBC-128/192/256 with PBKDF2 using HMAC-SHA-1 or HMAC-SHA-256.
* Used internally by encrypted PKCS#8 and PFX flows.
*
* @module
*/
const x = [i["SHA-1"], i["SHA-256"]];
/** Encrypts `data` using PBES2 (PBKDF2 + AES-CBC) and returns ciphertext with algorithm params. */
async function encryptPbes2(e, t) {
	let r = t.iterations ?? 1e5, i = t.salt ?? getCrypto().getRandomValues(/* @__PURE__ */ new Uint8Array(16)), a = t.iv ?? getCrypto().getRandomValues(/* @__PURE__ */ new Uint8Array(16)), o = t.cipher ?? "AES-256-CBC", s = t.prf ?? "HMAC-SHA-256";
	if (assertPbkdf2IterationCount(r), !(i instanceof Uint8Array) || i.length < 8) throw TypeError(`Invalid salt: must be Uint8Array with length >= 8, got length ${i.length}`);
	if (!(a instanceof Uint8Array) || a.length !== 16) throw TypeError(`Invalid IV: must be Uint8Array of exactly 16 bytes, got length ${a.length}`);
	let c = await deriveAesKey(t.password, i, r, o, s, ["encrypt"]), l = new Uint8Array(await getCrypto().subtle.encrypt({
		name: "AES-CBC",
		iv: toArrayBuffer(a)
	}, c, toArrayBuffer(e)));
	return {
		algorithmIdentifierDer: encodePbes2AlgorithmIdentifier({
			iterations: r,
			salt: i,
			iv: a,
			cipher: o,
			prf: s
		}),
		encryptedData: l,
		parameters: {
			iterations: r,
			salt: i,
			iv: a,
			cipher: o,
			prf: s
		}
	};
}
/**
* Decrypts PBES2 ciphertext given the DER AlgorithmIdentifier and password.
* Throws on wrong password, and before derivation when the encoded iteration
* count exceeds what `budget` still allows.
*/
async function decryptPbes2(e, t, n, r = createKdfBudget(void 0)) {
	let i = parsePbes2AlgorithmIdentifier(e);
	return chargeKdfBudget(r, i.iterations), await decryptPasswordProtectedData(() => deriveAesKey(n, i.salt, i.iterations, i.cipher, i.prf, ["decrypt"]), i.iv, t, "Invalid password or encrypted content");
}
/**
* DER-encodes a PBES2 AlgorithmIdentifier SEQUENCE from resolved parameters.
*
* @throws {RangeError} if `parameters.iterations` is not an integer from 1 to 4294967295.
*/
function encodePbes2AlgorithmIdentifier(e) {
	assertPbkdf2IterationCount(e.iterations);
	let t = resolveEncryptionProfile(e.cipher), n = resolvePrfProfile(e.prf), o = encodePbkdf2AlgorithmIdentifier(e.salt, e.iterations, t.keyLengthBytes, e.prf === "HMAC-SHA-1" ? void 0 : sequence([objectIdentifier(n.hmacOid), nullValue()]));
	return sequence([objectIdentifier(t$2.pbes2), sequence([o, sequence([objectIdentifier(t.oid), octetString(e.iv)])])]);
}
/**
* Decodes a DER-encoded PBES2 AlgorithmIdentifier into structured {@linkcode Pbes2Parameters}.
*
* @throws if the encoding is malformed, names an unsupported KDF, PRF or cipher, or carries an
* iteration count outside 1 to 4294967295.
*/
function parsePbes2AlgorithmIdentifier(n) {
	let { paramsDer: r, kdf: i, scheme: a } = parsePbes2OuterFields(n), s = parsePbes2KdfParameters(r, i), { salt: c$1, iterationCount: l, keyLength: d, prf: f } = readPbkdf2Fields(s, "PBKDF2 params");
	if (c$1.tag !== 4) throw Error("Malformed PBKDF2 params");
	let p = r.slice(a.start - a.headerLength, a.end), m = readSequenceChildren(p), h = m[1];
	if (h === void 0 || h.tag !== 4) throw Error("Malformed encryption scheme");
	let v = aesCbcByOid(decodeAlgorithmFields(m, "encryption scheme OID").oid);
	if (v === void 0) throw Error("Unsupported content encryption scheme");
	if (d === void 0 && f !== void 0 && f.tag !== 48) throw Error("Malformed PBKDF2 params");
	if (d !== void 0 && decodeIntegerNumber(d.value) !== v.keyLengthBytes) throw Error("Unsupported PBKDF2 key length");
	let y = parsePbkdf2Prf(s, f), x = decodeIntegerNumber(l.value), S = new Uint8Array(c$1.value), C = new Uint8Array(h.value);
	if (x < 1) throw Error(`Invalid PBES2 iterations: must be >= 1, got ${x}`);
	if (x > 0xffffffff) throw Error(`Invalid PBES2 iterations: must be <= ${c}, got ${x}`);
	if (C.length !== 16) throw Error(`Invalid PBES2 IV: must be exactly 16 bytes, got ${C.length}`);
	return {
		salt: S,
		iterations: x,
		iv: C,
		cipher: v.name,
		prf: y
	};
}
/** Extracts the KDF and encryption-scheme fields from a PBES2 AlgorithmIdentifier. */
function parsePbes2OuterFields(t) {
	let n = readSequenceChildren(t), r = n[1];
	if (r === void 0) throw Error("Malformed PBES2 algorithm identifier");
	if (decodeAlgorithmFields(n, "PBES2 algorithm OID").oid !== t$2.pbes2) throw Error("Unsupported encryption algorithm");
	let i = t.slice(r.start - r.headerLength, r.end), a = readSequenceChildren(i), s = a[0], l = a[1];
	if (s === void 0 || l === void 0) throw Error("Malformed PBES2 params");
	return {
		paramsDer: i,
		kdf: s,
		scheme: l
	};
}
function parsePbes2KdfParameters(t, n) {
	let r = t.slice(n.start - n.headerLength, n.end), i = readSequenceChildren(r), a = i[1];
	if (a === void 0) throw Error("Malformed KDF params");
	if (decodeAlgorithmFields(i, "KDF algorithm OID").oid !== t$2.pbkdf2) throw Error("Unsupported KDF");
	return r.slice(a.start - a.headerLength, a.end);
}
/** Derives an AES-CBC `CryptoKey` from a password via PBKDF2. */
function deriveAesKey(e, t, n, r, i, a) {
	let o = resolveEncryptionProfile(r), s = resolvePrfProfile(i);
	return derivePbkdf2Key(new TextEncoder().encode(e), t, n, s.name, {
		name: "AES-CBC",
		length: o.keyLengthBits
	}, a);
}
/** Parses the optional PRF AlgorithmIdentifier from PBKDF2 params. Absent means HMAC-SHA-1. */
function parsePbkdf2Prf(t, n) {
	if (n === void 0) return "HMAC-SHA-1";
	if (n.tag !== 48) throw Error("Malformed PBKDF2 PRF");
	let r = readSequenceChildren(t.slice(n.start - n.headerLength, n.end));
	if (r.length === 0) throw Error("Malformed PBKDF2 PRF");
	let i = decodeAlgorithmFields(r, "PBKDF2 PRF OID").oid, a = x.find((e) => e.hmacOid === i);
	if (a === void 0) throw Error("Unsupported PBKDF2 PRF");
	return a.hmac;
}
function resolveEncryptionProfile(e) {
	let t = aesCbcByName(e);
	if (t === void 0) throw Error("Unsupported content encryption scheme");
	return t;
}
function resolvePrfProfile(e) {
	let t = x.find((t) => t.hmac === e);
	if (t === void 0) throw Error(`Unhandled Pbes2Prf: ${String(e)}`);
	return t;
}
export { derivePbkdf2Bytes as a, readPbkdf2Fields as c, e as d, isKdfIterationLimitError as f, aesCbcByName as g, wrongPasswordError as h, c as i, chargeKdfBudget as l, isWrongPasswordError as m, encryptPbes2 as n, encodePbkdf2AlgorithmIdentifier as o, decryptPasswordProtectedData as p, parsePbes2AlgorithmIdentifier as r, isPbkdf2IterationCount as s, decryptPbes2 as t, createKdfBudget as u };
