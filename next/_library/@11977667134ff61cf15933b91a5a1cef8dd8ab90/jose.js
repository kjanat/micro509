import { base64UrlEncode, e as e$3 } from "./base64url-b8e31128.js";
import { failureResult, rethrowIfInvariant, successResult, throwMicro509Error, unwrap } from "./result-7929c1dd.js";
import { getCrypto, importBackendStage, importResult, keyHashName, r as r$1, rsaModulusBits, validRsaPublicExponent } from "./import-717fc2cb.js";
import { e as e$4, importPublicJwk } from "./jwk-e6a092af.js";
import { ecdsaSignatureBytes, i, i$1, isPrimeEcPoint, t as t$1 } from "./digests-a92bf516.js";
import { ecdsaSignatureDerToRaw, signData, verifySignatureWithKey } from "./crypto-9ca32f31.js";
import { toArrayBuffer } from "./asn1-af62fcb0.js";
// ../../dist/jose/codecs/base64url.js
/** Canonical unpadded base64url for JOSE inputs. @module */
const n$1 = (() => {
	let t = (/* @__PURE__ */ new Int8Array(128)).fill(-1);
	for (let n = 0; n < e$3.length; n++) t[e$3.charCodeAt(n)] = n;
	return t;
})();
/**
* Decodes canonical unpadded base64url. Returns `undefined` for any character outside the URL-safe
* alphabet, padding, whitespace, an impossible length, or non-zero trailing bits. Empty input yields empty bytes.
*/
function base64UrlDecode(e) {
	if (e.length % 4 == 1) return;
	let t = new Uint8Array(Math.floor(e.length * 3 / 4)), r = 0, i = 0, a = 0;
	for (let o = 0; o < e.length; o++) {
		let s = e.charCodeAt(o), c = s < 128 ? n$1[s] ?? -1 : -1;
		if (c < 0) return;
		i = i << 6 | c, (a += 6) >= 8 && (a -= 8, t[r++] = i >> a & 255, i &= (1 << a) - 1);
	}
	if (i === 0) return t;
}
// ../../dist/jose/codecs/strict-json.js
const e$2 = Symbol("micro509.jose.strictJsonFailure");
function refuse$1(t, n) {
	throw {
		[e$2]: !0,
		code: t,
		message: n
	};
}
function isRefusal$1(t) {
	return typeof t == "object" && !!t && e$2 in t;
}
/**
* Parses RFC 8259 JSON text, refusing duplicate object member names, lone surrogate escapes,
* non-finite numbers, and documents beyond the given depth and node bounds.
*/
function parseStrictJson(e, t) {
	let n = {
		text: e,
		index: 0,
		nodes: 0,
		limits: t
	};
	try {
		skipWhitespace(n);
		let t = parseValue(n, 0);
		return skipWhitespace(n), n.index !== e.length && refuse$1("invalid_json", "Trailing characters after JSON value"), {
			ok: !0,
			value: t
		};
	} catch (e) {
		if (isRefusal$1(e)) return {
			ok: !1,
			code: e.code,
			message: e.message
		};
		throw e;
	}
}
function skipWhitespace(e) {
	for (; e.index < e.text.length;) {
		let t = e.text.charCodeAt(e.index);
		if (t !== 32 && t !== 9 && t !== 10 && t !== 13) return;
		e.index++;
	}
}
function countNode(e) {
	e.nodes++, e.nodes > e.limits.maxNodes && refuse$1("limit_exceeded", "JSON document exceeds the node limit");
}
function parseValue(e, t) {
	switch (countNode(e), e.text[e.index]) {
		case "{": return parseObject(e, t + 1);
		case "[": return parseArray(e, t + 1);
		case "\"": return parseString(e);
		case "t": return parseLiteral(e, "true", !0);
		case "f": return parseLiteral(e, "false", !1);
		case "n": return parseLiteral(e, "null", null);
		default: return parseNumber(e);
	}
}
function parseLiteral(e, t, n) {
	return e.text.startsWith(t, e.index) || refuse$1("invalid_json", "Unexpected token in JSON"), e.index += t.length, n;
}
const t = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
function parseNumber(e) {
	t.lastIndex = e.index;
	let n = t.exec(e.text);
	n === null && refuse$1("invalid_json", "Unexpected token in JSON"), e.index += n[0].length;
	let r = Number(n[0]);
	return Number.isFinite(r) || refuse$1("invalid_json", "JSON number is not finite"), r;
}
function enter(e, t) {
	t > e.limits.maxDepth && refuse$1("limit_exceeded", "JSON document exceeds the nesting limit");
}
function parseArray(e, t) {
	enter(e, t), e.index++;
	let n = [];
	if (skipWhitespace(e), e.text[e.index] === "]") return e.index++, n;
	for (;;) {
		skipWhitespace(e), n.push(parseValue(e, t)), skipWhitespace(e);
		let r = e.text[e.index++];
		if (r === "]") return n;
		r !== "," && refuse$1("invalid_json", "Expected \",\" or \"]\" in JSON array");
	}
}
function parseObject(e, t) {
	enter(e, t), e.index++;
	let n = /* @__PURE__ */ new Map();
	if (skipWhitespace(e), e.text[e.index] === "}") return e.index++, {};
	for (;;) {
		skipWhitespace(e), e.text[e.index] !== "\"" && refuse$1("invalid_json", "Expected member name in JSON object"), countNode(e);
		let r = parseString(e);
		n.has(r) && refuse$1("duplicate_member", "JSON object repeats a member name"), skipWhitespace(e), e.text[e.index++] !== ":" && refuse$1("invalid_json", "Expected \":\" in JSON object"), skipWhitespace(e), n.set(r, parseValue(e, t)), skipWhitespace(e);
		let i = e.text[e.index++];
		if (i === "}") break;
		i !== "," && refuse$1("invalid_json", "Expected \",\" or \"}\" in JSON object");
	}
	let r = {};
	for (let [e, t] of n) Object.defineProperty(r, e, {
		value: t,
		enumerable: !0,
		writable: !0,
		configurable: !0
	});
	return r;
}
const n = /[0-9a-fA-F]{4}/y;
function readEscapedUnit(e) {
	n.lastIndex = e.index;
	let t = n.exec(e.text);
	return t === null && refuse$1("invalid_json", "Invalid unicode escape in JSON string"), e.index += 4, Number.parseInt(t[0], 16);
}
function parseString(e) {
	e.index++;
	let t = "", n = e.index;
	for (;;) {
		e.index >= e.text.length && refuse$1("invalid_json", "Unterminated JSON string");
		let r = e.text.charCodeAt(e.index);
		if (r === 34) return t += e.text.slice(n, e.index), e.index++, t;
		r < 32 && refuse$1("invalid_json", "Control character in JSON string"), r === 92 ? (t += e.text.slice(n, e.index), e.index++, t += parseEscape(e), n = e.index) : e.index++;
	}
}
const r = {
	"\"": "\"",
	"\\": "\\",
	"/": "/",
	b: "\b",
	f: "\f",
	n: "\n",
	r: "\r",
	t: "	"
};
function parseEscape(e) {
	let t = e.text[e.index++];
	if (t === void 0 && refuse$1("invalid_json", "Unterminated JSON string"), t !== "u") {
		let e = Object.hasOwn(r, t) ? r[t] : void 0;
		return e === void 0 && refuse$1("invalid_json", "Invalid escape in JSON string"), e;
	}
	let n = readEscapedUnit(e);
	if (n >= 56320 && n <= 57343 && refuse$1("invalid_json", "Lone low surrogate escape in JSON string"), n < 55296 || n > 56319) return String.fromCharCode(n);
	e.text.startsWith("\\u", e.index) || refuse$1("invalid_json", "Lone high surrogate escape in JSON string"), e.index += 2;
	let i = readEscapedUnit(e);
	return (i < 56320 || i > 57343) && refuse$1("invalid_json", "High surrogate escape without a low surrogate"), String.fromCharCode(n, i);
}
/** Narrows a parsed value to a JSON object. */
function isJsonObject(e) {
	return typeof e == "object" && !!e && !Array.isArray(e);
}
/** Narrows a parsed value to a JSON array. */
function isJsonArray(e) {
	return Array.isArray(e);
}
// ../../dist/jose/errors.js
/** Builds a failed result, truncating any reported `kid`. */
function joseFailure(t, n, r) {
	return failureResult(t, n, r?.kid === void 0 ? r : {
		...r,
		kid: r.kid.slice(0, 64)
	});
}
// ../../dist/jose/compact.js
/** Shared limits and protected JSON decoding for compact JOSE serializations. @module */
/** Base limits. ML-DSA has a larger default only when `maxSignatureBytes` is omitted. */
const o = {
	maxTokenLength: 32768,
	maxHeaderBytes: 4096,
	maxPayloadBytes: 16384,
	maxSignatureBytes: 1024,
	maxJsonDepth: 16,
	maxJsonNodes: 2048
};
const s = [
	"maxTokenLength",
	"maxHeaderBytes",
	"maxPayloadBytes",
	"maxSignatureBytes",
	"maxJsonDepth",
	"maxJsonNodes"
];
/**
* Resolves caller-supplied limit overrides against {@linkcode DEFAULT_JOSE_LIMITS}. An omitted or
* `undefined` field takes its default; any other value must be a positive safe integer, and
* `maxJsonDepth` may not exceed {@linkcode MAX_JSON_DEPTH_LIMIT}.
*/
function resolveJoseLimits(e) {
	if (e !== void 0 && (typeof e != "object" || !e)) return joseFailure("invalid_options", "limits must be an object");
	let t = { ...o }, n = 5120;
	for (let r of s) {
		let a = e?.[r];
		if (a !== void 0) {
			if (!Number.isSafeInteger(a) || a < 1 || a > (r === "maxJsonDepth" ? 64 : 2 ** 53 - 1)) return joseFailure("invalid_options", `limits.${r} must be a positive safe integer`);
			t[r] = a, r === "maxSignatureBytes" && (n = a);
		}
	}
	return successResult({
		...t,
		maxMlDsaSignatureBytes: n
	});
}
/** Bounds allocation before decoding one canonical compact segment. */
function decodeSegment(t, n, r) {
	if (t.length > Math.ceil(n * 4 / 3)) return joseFailure("limit_exceeded", `${r} exceeds its byte limit`);
	let o = base64UrlDecode(t);
	return o === void 0 ? joseFailure("invalid_encoding", `${r} is not canonical base64url`) : successResult(o);
}
/** Reads the common `crit` list. Profile-specific member checks belong to the caller. */
function criticalNames(e) {
	if (!Object.hasOwn(e, "crit")) return successResult([]);
	let { crit: n } = e;
	return !isJsonArray(n) || !n.length || !n.every((e) => typeof e == "string") || new Set(n).size !== n.length ? joseFailure("invalid_header", "Expected a nonempty array of unique critical header names") : successResult(n);
}
const c$1 = new TextDecoder("utf-8", {
	fatal: !0,
	ignoreBOM: !0
});
/** Decodes UTF-8 strictly and parses it as a JSON object with no duplicate members. */
function decodeJsonObject(e, t, o, s, l = "JWS") {
	let u;
	try {
		u = c$1.decode(e);
	} catch {
		return joseFailure("invalid_utf8", `${l} ${o} is not valid UTF-8`);
	}
	let d = parseStrictJson(u, {
		maxDepth: t.maxJsonDepth,
		maxNodes: t.maxJsonNodes
	});
	if (!d.ok) return joseFailure(d.code, `${l} ${o}: ${d.message}`);
	let f = d.value;
	return isJsonObject(f) ? successResult(f) : joseFailure(s, `${l} ${o} is not a JSON object`);
}
// ../../dist/jose/codecs/json-data.js
const e$1 = Symbol("JSON data refusal");
function refuse(t) {
	throw {
		marker: e$1,
		code: t
	};
}
function isRefusal(t) {
	return typeof t == "object" && !!t && "marker" in t && t.marker === e$1;
}
function bytes(e, t) {
	e.bytes += t, e.bytes > e.maxBytes && refuse("limit_exceeded");
}
function node(e) {
	++e.nodes > e.maxNodes && refuse("limit_exceeded");
}
/** Counts the UTF-8 bytes of the shortest JSON string spelling without allocating it. */
function string(e, t) {
	t.length > e.maxBytes - e.bytes && refuse("limit_exceeded"), bytes(e, 2);
	for (let n = 0; n < t.length; n++) {
		let r = t.charCodeAt(n);
		if (r >= 55296 && r <= 56319) {
			let r = t.charCodeAt(++n);
			r >= 56320 && r <= 57343 || refuse("invalid_json"), bytes(e, 4);
		} else bytes(e, characterBytes(r));
	}
	return t;
}
function characterBytes(e) {
	return e >= 56320 && e <= 57343 && refuse("invalid_json"), e === 34 || e === 92 ? 2 : e < 32 ? [
		8,
		9,
		10,
		12,
		13
	].includes(e) ? 2 : 6 : e < 128 ? 1 : e < 2048 ? 2 : 3;
}
/** Reflection can execute proxy traps or encounter a revoked proxy; that is an input refusal. */
function inspect(e) {
	try {
		return e();
	} catch {
		return refuse("invalid_json");
	}
}
function arrayLength(e, t) {
	let n = inspect(() => Object.getOwnPropertyDescriptor(e, "length"))?.value;
	return (typeof n != "number" || !Number.isSafeInteger(n) || n < 0) && refuse("invalid_json"), n > t.maxNodes - t.nodes && refuse("limit_exceeded"), n;
}
function dataMember(e, t) {
	let n = inspect(() => Object.getOwnPropertyDescriptor(e, t));
	return n !== void 0 && "value" in n && n.enumerable || refuse("invalid_json"), n.value;
}
function copy(e, t, n) {
	if (node(t), e === null || typeof e == "boolean") return bytes(t, e === null || e ? 4 : 5), e;
	if (typeof e == "string") return string(t, e);
	if (typeof e == "number") return Number.isFinite(e) || refuse("invalid_json"), bytes(t, String(e).length), e;
	typeof e != "object" && refuse("invalid_json"), n >= t.maxDepth && refuse("limit_exceeded"), t.active.has(e) && refuse("invalid_json");
	let r = inspect(() => Array.isArray(e));
	(function(e, t) {
		let n = inspect(() => Object.getPrototypeOf(e));
		(t ? n !== Array.prototype : n !== null && n !== Object.prototype) && refuse("invalid_json");
	})(e, r), t.active.add(e), r && arrayLength(e, t);
	let i = inspect(() => Reflect.ownKeys(e));
	i.length > t.maxNodes - t.nodes + +!!r && refuse("limit_exceeded"), bytes(t, 2);
	let a = r ? copyArray(e, i, t, n) : copyObject(e, i, t, n);
	return t.active.delete(e), a;
}
function copyArray(e, t, n, r) {
	let i = arrayLength(e, n);
	t.length !== i + 1 && refuse("invalid_json");
	let a = [];
	for (let t = 0; t < i; t++) t > 0 && bytes(n, 1), a.push(copy(dataMember(e, String(t)), n, r + 1));
	return Object.freeze(a);
}
function copyObject(e, t, n, r) {
	let i = {};
	for (let [a, o] of t.entries()) typeof o != "string" && refuse("invalid_json"), node(n), string(n, o), bytes(n, a > 0 ? 2 : 1), Object.defineProperty(i, o, {
		value: copy(dataMember(e, o), n, r + 1),
		enumerable: !0
	});
	return Object.freeze(i);
}
/** Copies plain JSON data without invoking getters, coercion or `toJSON`. */
function snapshotJsonData(e, t) {
	try {
		return {
			ok: !0,
			value: copy(e, {
				...t,
				bytes: 0,
				nodes: 0,
				active: /* @__PURE__ */ new Set()
			}, 0)
		};
	} catch (e) {
		if (isRefusal(e)) return {
			ok: !1,
			code: e.code
		};
		throw e;
	}
}
// ../../dist/jose/jwe.js
/** Compact JWE: RSA-OAEP-512 key management and A256GCM content encryption. @module */
const h$1 = e$4["RSA-OAEP-512"];
const g$1 = r$1[h$1.scheme];
function checkKey(e, n) {
	if (!(e instanceof CryptoKey) || e.type !== n || e.algorithm.name !== g$1 || !e.usages.includes(n === "public" ? "encrypt" : "decrypt")) return joseFailure("key_unsuitable", "JWE requires an RSA-OAEP key with the correct type and usage");
	let i = e.algorithm;
	return keyHashName(i) === h$1.hash ? !("modulusLength" in i) || typeof i.modulusLength != "number" || !Number.isSafeInteger(i.modulusLength) || i.modulusLength < 2048 || i.modulusLength > 8192 || !("publicExponent" in i) || !(i.publicExponent instanceof Uint8Array) || !validRsaPublicExponent(i.publicExponent) ? joseFailure("key_unsuitable", "JWE RSA keys require a 2048–8192 bit modulus and a suitable exponent") : successResult(Math.ceil(i.modulusLength / 8)) : joseFailure("key_unsuitable", "JWE RSA-OAEP-512 requires SHA-512");
}
function headerFromMembers(e) {
	if (typeof e.alg != "string" || e.alg.length === 0 || typeof e.enc != "string" || e.enc.length === 0) return joseFailure("invalid_header", "JWE requires string alg and enc");
	for (let t of [
		"typ",
		"cty",
		"kid"
	]) if (Object.hasOwn(e, t) && typeof e[t] != "string") return joseFailure("invalid_header", `JWE ${t} must be a string`);
	let t = criticalNames(e);
	return t.ok ? t.value.some((t) => !t || !Object.hasOwn(e, t)) ? joseFailure("invalid_header", "JWE crit references an absent or invalid member") : t.value.length ? joseFailure("unsupported_critical_header", "JWE critical extensions are not supported") : Object.hasOwn(e, "zip") ? joseFailure("unsupported_compression", "JWE compression is not supported") : successResult({
		alg: e.alg,
		enc: e.enc,
		members: e
	}) : t;
}
function encryptionHeader(e, t) {
	if (e.algorithm !== "RSA-OAEP-512") return joseFailure("algorithm_not_allowed", "Unsupported JWE key-management algorithm");
	if (e.encryption !== "A256GCM") return joseFailure("encryption_not_allowed", "Unsupported JWE content-encryption algorithm");
	let n = snapshotJsonData(e.header === void 0 ? {} : e.header, {
		maxBytes: t.maxHeaderBytes,
		maxDepth: t.maxJsonDepth,
		maxNodes: t.maxJsonNodes
	});
	if (!n.ok) return joseFailure(n.code, "JWE header must be bounded plain JSON data");
	if (!isJsonObject(n.value)) return joseFailure("invalid_header", "JWE header must be an object");
	let r = n.value;
	if (Object.hasOwn(r, "alg") && r.alg !== e.algorithm || Object.hasOwn(r, "enc") && r.enc !== e.encryption) return joseFailure("invalid_header", "JWE header conflicts with the requested algorithms");
	let s = {
		...r,
		alg: e.algorithm,
		enc: e.encryption
	}, c = snapshotJsonData(s, {
		maxBytes: t.maxHeaderBytes,
		maxDepth: t.maxJsonDepth,
		maxNodes: t.maxJsonNodes
	});
	if (!c.ok) return joseFailure(c.code, "JWE completed header exceeds its JSON bounds");
	let l = headerFromMembers(s);
	if (!l.ok) return l;
	let u = new TextEncoder().encode(JSON.stringify(s));
	return u.length > t.maxHeaderBytes ? joseFailure("limit_exceeded", "JWE header exceeds maxHeaderBytes") : successResult(base64UrlEncode(u));
}
function encodedLength(e) {
	return Math.ceil(e * 4 / 3);
}
/**
* Encrypts one compact JWE for the limited RSA-OAEP-512/A256GCM profile (RFC 7516 §5.1).
* Generates a fresh 32-byte CEK and 12-byte IV; no externally supplied IV, compression or external AAD.
* The protected header's ORIGINAL base64url segment is the ASCII AAD (RFC 7516 §5.1 step 14).
*/
async function encryptCompactJwe(e) {
	if (typeof e != "object" || !e || !(e.plaintext instanceof Uint8Array)) return joseFailure("invalid_options", "JWE input requires plaintext bytes");
	let t = resolveJoseLimits(e.limits);
	if (!t.ok) return t;
	if (e.plaintext.length > t.value.maxPayloadBytes) return joseFailure("limit_exceeded", "JWE plaintext exceeds maxPayloadBytes");
	let r = encryptionHeader(e, t.value);
	if (!r.ok) return r;
	let a = checkKey(e.publicKey, "public");
	if (!a.ok) return a;
	if (a.value > t.value.maxSignatureBytes) return joseFailure("limit_exceeded", "JWE encrypted key exceeds maxSignatureBytes");
	if (r.value.length + encodedLength(a.value) + encodedLength(12) + encodedLength(e.plaintext.length) + encodedLength(16) + 4 > t.value.maxTokenLength) return joseFailure("token_too_large", "JWE exceeds maxTokenLength");
	let o = new Uint8Array(e.plaintext), s = getCrypto(), c = s.getRandomValues(/* @__PURE__ */ new Uint8Array(32)), l = s.getRandomValues(/* @__PURE__ */ new Uint8Array(12));
	try {
		let t = new Uint8Array(await s.subtle.encrypt({ name: g$1 }, e.publicKey, c)), n = await s.subtle.importKey("raw", c, { name: "AES-GCM" }, !1, ["encrypt"]), a = new Uint8Array(await s.subtle.encrypt({
			name: "AES-GCM",
			iv: l,
			additionalData: new TextEncoder().encode(r.value),
			tagLength: 128
		}, n, o));
		return successResult([
			r.value,
			base64UrlEncode(t),
			base64UrlEncode(l),
			base64UrlEncode(a.subarray(0, a.length - 16)),
			base64UrlEncode(a.subarray(a.length - 16))
		].join("."));
	} catch (e) {
		return rethrowIfInvariant(e), joseFailure("encryption_failed", "JWE encryption failed");
	} finally {
		c.fill(0), o.fill(0);
	}
}
function parse(e, t) {
	if (typeof e != "string") return joseFailure("malformed_token", "JWE must be a string");
	if (e.length > t.maxTokenLength) return joseFailure("token_too_large", "JWE exceeds maxTokenLength");
	let n = e.split("."), [r, i, a, o, s] = n;
	if (n.length !== 5 || !r || i === void 0 || !a || o === void 0 || !s) return joseFailure("malformed_token", "JWE requires five compact segments");
	let u = decodeSegment(r, t.maxHeaderBytes, "JWE segment");
	if (!u.ok) return u;
	let f = decodeJsonObject(u.value, t, "header", "invalid_header", "JWE");
	if (!f.ok) return f;
	let p = headerFromMembers(f.value);
	if (!p.ok) return p;
	let h = decodeSegment(i, t.maxSignatureBytes, "JWE segment");
	if (!h.ok) return h;
	let g = decodeSegment(a, 12, "JWE segment");
	if (!g.ok) return g;
	let _ = decodeSegment(o, t.maxPayloadBytes, "JWE segment");
	if (!_.ok) return _;
	let v = decodeSegment(s, 16, "JWE segment");
	return v.ok ? g.value.length !== 12 || v.value.length !== 16 ? joseFailure("malformed_token", "JWE requires a 12-byte IV and 16-byte tag") : successResult({
		header: p.value,
		aad: new TextEncoder().encode(r),
		encryptedKey: h.value,
		iv: g.value,
		ciphertext: _.value,
		tag: v.value
	}) : v;
}
function decryptionFailure() {
	return joseFailure("decryption_failed", "JWE decryption failed");
}
/** Uniform CEK/tag refusal, with dummy CEK on unwrap failure (RFC 7516 §11.5). */
async function decryptPayload(e, t, r) {
	let i = getCrypto(), a = i.getRandomValues(/* @__PURE__ */ new Uint8Array(32)), o = e.encryptedKey.length !== r;
	try {
		if (!o) try {
			let n = new Uint8Array(await i.subtle.decrypt({ name: g$1 }, t, new Uint8Array(e.encryptedKey)));
			n.length === 32 ? (a.fill(0), a = n) : (n.fill(0), o = !0);
		} catch (e) {
			rethrowIfInvariant(e), o = !0;
		}
		let n = await i.subtle.importKey("raw", a, { name: "AES-GCM" }, !1, ["decrypt"]), r = new Uint8Array(e.ciphertext.length + 16);
		r.set(e.ciphertext), r.set(e.tag, e.ciphertext.length);
		let s = new Uint8Array(await i.subtle.decrypt({
			name: "AES-GCM",
			iv: new Uint8Array(e.iv),
			additionalData: new Uint8Array(e.aad),
			tagLength: 128
		}, n, r));
		return o ? (s.fill(0), decryptionFailure()) : successResult({
			authenticated: !0,
			plaintext: s,
			header: e.header
		});
	} catch (e) {
		return rethrowIfInvariant(e), decryptionFailure();
	} finally {
		a.fill(0);
	}
}
/**
* Decrypts with explicit application allowlists, bounded parsing and the supplied private key.
* RSA unwrap, wrong CEK length, wrong key and GCM authentication failures share `decryption_failed`.
* A wrong RSA ciphertext length skips RSA and follows the dummy-CEK/GCM path. This reduces oracle
* information; JavaScript and provider implementations are not promised to be constant-time.
*/
async function decryptCompactJwe(e, t) {
	if (typeof t != "object" || !t || !Array.isArray(t.keyManagementAlgorithms) || t.keyManagementAlgorithms.length === 0 || t.keyManagementAlgorithms.some((e) => e !== "RSA-OAEP-512") || !Array.isArray(t.contentEncryptionAlgorithms) || t.contentEncryptionAlgorithms.length === 0 || t.contentEncryptionAlgorithms.some((e) => e !== "A256GCM")) return joseFailure("invalid_options", "JWE requires nonempty supported alg and enc allowlists");
	let n = resolveJoseLimits(t.limits);
	if (!n.ok) return n;
	let r = parse(e, n.value);
	if (!r.ok) return r;
	if (!t.keyManagementAlgorithms.some((e) => e === r.value.header.alg)) return joseFailure("algorithm_not_allowed", "JWE key-management algorithm is not allowed");
	if (!t.contentEncryptionAlgorithms.some((e) => e === r.value.header.enc)) return joseFailure("encryption_not_allowed", "JWE content-encryption algorithm is not allowed");
	let i = checkKey(t.privateKey, "private");
	return i.ok ? await decryptPayload(r.value, t.privateKey, i.value) : i;
}
// ../../dist/internal/crypto/ml-dsa.js
/** Fixed-width public keys and signatures for the FIPS 204 parameter sets. @module */
const e = {
	"ML-DSA-44": {
		publicKeyBytes: 1312,
		signatureBytes: 2420
	},
	"ML-DSA-65": {
		publicKeyBytes: 1952,
		signatureBytes: 3309
	},
	"ML-DSA-87": {
		publicKeyBytes: 2592,
		signatureBytes: 4627
	}
};
// ../../dist/jose/jws-profile.js
const c = [
	"ML-DSA-44",
	"ML-DSA-65",
	"ML-DSA-87"
];
/** Whether the exact, case-sensitive algorithm identifies an implemented ML-DSA profile. */
function isMlDsaAlgorithm(e) {
	return c.some((t) => t === e);
}
/** Every {@linkcode JwsAlgorithm}. */
const l = [
	"RS256",
	"RS384",
	"RS512",
	"ES256",
	"ES384",
	...c
];
const u = 2048;
const d = u;
const f$1 = {
	ES256: {
		kind: "ec",
		curve: "P-256",
		oid: i["SHA-256"].ecdsaOid
	},
	ES384: {
		kind: "ec",
		curve: "P-384",
		oid: i["SHA-384"].ecdsaOid
	}
};
/** The exact key and signature profile for an admitted JWS algorithm. */
function jwsAlgorithmProfile(n) {
	if (isMlDsaAlgorithm(n)) return {
		kind: "akp",
		...e[n]
	};
	if (n === "ES256" || n === "ES384") return f$1[n];
	let { scheme: r, hash: i$2 } = e$4[n];
	return {
		kind: "rsa",
		scheme: r,
		hash: i$2,
		oid: i[i$2].rsaOid
	};
}
/** Checks key suitability and returns the signature width only when it depends on the RSA key. */
function checkJwsVerificationKey(e, t) {
	return checkJwsKey(e, t, "public");
}
function checkJwsKey(e, t, n) {
	try {
		return inspectJwsKey(e, t, n);
	} catch {
		return joseFailure("key_unsuitable", "The key cannot be inspected");
	}
}
function inspectJwsKey(e, t, o) {
	let c = jwsAlgorithmProfile(t), l = o === "public" ? "verify" : "sign";
	if (e.type !== o || !e.usages.includes(l)) return joseFailure("key_unsuitable", `${t} needs a ${o} key with ${l} usage`);
	let u = e.algorithm;
	return c.kind === "akp" ? u.name === t ? successResult(void 0) : joseFailure("key_unsuitable", `${t} needs a matching ML-DSA key`) : c.kind === "ec" ? u.name !== "ECDSA" || !("namedCurve" in u) || u.namedCurve !== c.curve ? joseFailure("key_unsuitable", `${t} needs an ECDSA ${c.curve} key`) : successResult(void 0) : u.name !== r$1[c.scheme] || keyHashName(u) !== c.hash ? joseFailure("key_unsuitable", `${t} needs an ${r$1[c.scheme]} ${c.hash} key`) : !("modulusLength" in u) || typeof u.modulusLength != "number" || u.modulusLength < 2048 ? joseFailure("key_unsuitable", `${t} needs an RSA modulus of at least ${d} bits`) : !("publicExponent" in u) || !(u.publicExponent instanceof Uint8Array) || !validRsaPublicExponent(u.publicExponent) ? joseFailure("key_unsuitable", `${t} needs a valid odd RSA public exponent of at least 3`) : successResult(Math.ceil(u.modulusLength / 8));
}
// ../../dist/jose/jwks.js
/**
* JSON Web Key Set (RFC 7517) parsing, key selection and a local key resolver. Nothing here
* performs network access.
*
* @module
*/
/** The limits applied when a caller supplies none. */
const m = {
	maxBytes: 65536,
	maxKeys: 32
};
function malformed(e) {
	return joseFailure("jwks_malformed", e);
}
function memberString(e, t) {
	if (!Object.hasOwn(e, t)) return;
	let n = e[t];
	return typeof n == "string" ? n : null;
}
function memberStrings(e, t) {
	if (!Object.hasOwn(e, t)) return;
	let n = e[t];
	if (!isJsonArray(n)) return null;
	let r = [];
	for (let e of n) {
		if (typeof e != "string" || r.includes(e)) return null;
		r.push(e);
	}
	return r;
}
function parseEntry(e) {
	if (!isJsonObject(e)) return malformed("JWK Set key is not an object");
	let t = memberString(e, "kty"), n = memberString(e, "kid"), r = memberString(e, "use"), i = memberString(e, "alg"), a = memberStrings(e, "key_ops");
	if (typeof t != "string" || n === null || r === null || i === null || a === null) return successResult({
		kind: "unsupported",
		...typeof t == "string" ? { kty: t } : {},
		members: e
	});
	let o = {
		...n === void 0 ? {} : { kid: n },
		...r === void 0 ? {} : { use: r },
		...i === void 0 ? {} : { alg: i },
		...a === void 0 ? {} : { keyOps: a }
	};
	return t === "RSA" && typeof e.n == "string" && typeof e.e == "string" ? successResult({
		kind: "rsa",
		n: e.n,
		e: e.e,
		...o,
		members: e
	}) : t === "AKP" && i !== void 0 && isMlDsaAlgorithm(i) && typeof e.pub == "string" && !Object.hasOwn(e, "priv") ? successResult({
		...o,
		kind: "akp",
		alg: i,
		pub: e.pub,
		members: e
	}) : t === "EC" && typeof e.crv == "string" && typeof e.x == "string" && typeof e.y == "string" ? successResult({
		kind: "ec",
		crv: e.crv,
		x: e.x,
		y: e.y,
		...o,
		members: e
	}) : successResult({
		kind: "unsupported",
		kty: t,
		...o,
		members: e
	});
}
/**
* Parses a JWK Set document.
*
* The document must be duplicate-free JSON with a `keys` array within `limits`. Unknown key types,
* private or unknown AKP keys and keys with missing or wrongly typed members are kept as `unsupported`
* entries and never selected (RFC 7517 §5). A set that is not a duplicate-free object with a
* `keys` array of objects is `jwks_malformed`.
*/
function parseJwks(e, t) {
	let n = resolveJwksLimits(t);
	return n.ok ? parseWithLimits(e, n.value) : n;
}
/**
* Validates already parsed, plain JSON data and owns a detached deep snapshot of it.
*
* Prefer {@linkcode parseJwks} for untrusted transport text: an object cannot reveal lost duplicate
* member names or invalid original UTF-8. No getters or `toJSON` are called. Cycles, non-JSON values,
* sparse arrays, accessors, symbols and custom prototypes are refused. `maxBytes` bounds the UTF-8
* size of the compact JSON data spelling, not the original transport bytes. Depth and node limits
* match the text parser. A changed source object requires a new validation and resolver instance.
*/
function validateJwks(e, t) {
	let n = resolveJwksLimits(t);
	if (!n.ok) return n;
	let r = snapshotJsonData(e, {
		maxBytes: n.value.maxBytes,
		maxDepth: 8,
		maxNodes: n.value.maxKeys * 64 + 64
	});
	return r.ok ? validateDocument(r.value, n.value) : r.code === "limit_exceeded" ? joseFailure("limit_exceeded", "JWK Set exceeds its JSON data bounds") : malformed("JWK Set is not plain JSON data");
}
const h = 16777216;
const g = 1024;
function resolveJwksLimits(e) {
	if (e !== void 0 && (typeof e != "object" || !e)) return joseFailure("invalid_options", "limits must be an object");
	let t = e?.maxBytes === void 0 ? m.maxBytes : e.maxBytes, n = e?.maxKeys === void 0 ? m.maxKeys : e.maxKeys;
	return !Number.isSafeInteger(t) || t < 1 || t > h ? joseFailure("invalid_options", `limits.maxBytes must be from 1 to ${h}`) : !Number.isSafeInteger(n) || n < 1 || n > g ? joseFailure("invalid_options", `limits.maxKeys must be from 1 to ${g}`) : successResult({
		maxBytes: t,
		maxKeys: n
	});
}
function parseWithLimits(e, t) {
	if (typeof e == "string" && e.length > t.maxBytes) return joseFailure("limit_exceeded", `JWK Set exceeds ${t.maxBytes} bytes`);
	if (typeof e != "string" && !(e instanceof Uint8Array)) return malformed("JWK Set input is neither a string nor bytes");
	let n = typeof e == "string" ? new TextEncoder().encode(e) : e, r;
	if (n.byteLength > t.maxBytes) return joseFailure("limit_exceeded", `JWK Set exceeds ${t.maxBytes} bytes`);
	try {
		r = new TextDecoder("utf-8", {
			fatal: !0,
			ignoreBOM: !0
		}).decode(n);
	} catch {
		return malformed("JWK Set is not valid UTF-8");
	}
	let i = parseStrictJson(r, {
		maxDepth: 8,
		maxNodes: t.maxKeys * 64 + 64
	});
	return i.ok ? validateDocument(i.value, t) : i.code === "limit_exceeded" ? joseFailure("limit_exceeded", `JWK Set: ${i.message}`) : malformed(`JWK Set: ${i.message}`);
}
function validateDocument(e, t) {
	if (!isJsonObject(e)) return malformed("JWK Set is not an object");
	let n = e.keys;
	if (!isJsonArray(n)) return malformed("JWK Set \"keys\" is not an array");
	if (n.length > t.maxKeys) return joseFailure("limit_exceeded", `JWK Set holds more than ${t.maxKeys} keys`);
	let r = [];
	for (let e of n) {
		let t = parseEntry(e);
		if (!t.ok) return t;
		r.push(t.value);
	}
	return successResult({
		keys: r,
		members: e
	});
}
/** Why a key entry cannot verify a given algorithm, or `undefined` when it can. */
function unsuitableReason(n, r) {
	if (!l.includes(r)) return "unsupported algorithm";
	let a = jwsAlgorithmProfile(r);
	if (n.kind !== a.kind) return "key type does not match the algorithm";
	let o = unsuitableMetadata(n, r);
	if (o !== void 0) return o;
	if (n.kind === "akp" && a.kind === "akp") return n.alg !== r || Object.hasOwn(n.members, "priv") ? "AKP needs a public key bound to the selected algorithm" : base64UrlDecode(n.pub)?.length === a.publicKeyBytes ? void 0 : "AKP \"pub\" must be canonical base64url of the required fixed width";
	if (n.kind === "ec" && a.kind === "ec") {
		if (n.crv !== a.curve) return "EC curve does not match the algorithm";
		let r = base64UrlDecode(n.x), o = base64UrlDecode(n.y), { size: s } = i$1[a.curve];
		return r?.length !== s || o?.length !== s ? "EC coordinates must be canonical base64url of the required fixed width" : isPrimeEcPoint(a.curve, r, o) ? void 0 : "EC point is not on the curve";
	}
	return n.kind === "rsa" ? unsuitableRsaParameters(n) : "key type does not match the algorithm";
}
function unsuitableMetadata(e, t) {
	if (e.use !== void 0 && e.use !== "sig") return "\"use\" is not \"sig\"";
	if (e.keyOps !== void 0 && !e.keyOps.includes("verify")) return "\"key_ops\" does not include \"verify\"";
	if (e.use === "sig" && e.keyOps?.some((e) => e !== "sign" && e !== "verify")) return "\"use\" and \"key_ops\" are inconsistent";
	if (e.alg !== void 0 && e.alg !== t) return "\"alg\" names another algorithm";
}
function unsuitableRsaParameters(e) {
	let t = base64UrlDecode(e.n), a = base64UrlDecode(e.e);
	if (t === void 0 || a === void 0 || t.length === 0) return "RSA parameters are not canonical base64url";
	if (t[0] === 0 || a[0] === 0 || a.length === 0) return "RSA parameters have leading zero octets";
	if (t.length > 1024) return "RSA modulus is too large";
	if (rsaModulusBits(t) < 2048) return "RSA modulus is too small";
	if (!validRsaPublicExponent(a, t)) return "RSA public exponent is invalid";
}
/**
* Selects the one key of a set that can verify `selector`.
*
* Keys are filtered by `kid` (when the token has one), key type, `use`, `key_ops`, `alg` and key
* parameters. No match is `key_not_found`, or `key_unsuitable` when `kid` matched only keys that
* fail the other checks. More than one match is `ambiguous_key`: a token without `kid` therefore
* resolves only against a set with a single usable key.
*/
function selectJwk(e, t) {
	let n = e.keys.filter((e) => t.kid === void 0 || e.kid === t.kid), r = t.kid === void 0 ? {} : { kid: t.kid };
	if (n.length === 0) return joseFailure("key_not_found", "No key matches the token", r);
	let i = [];
	for (let e of n) e.kind !== "unsupported" && unsuitableReason(e, t.algorithm) === void 0 && i.push(e);
	let [a, o] = i;
	return a === void 0 ? joseFailure("key_unsuitable", "No matching key can verify this algorithm", r) : o === void 0 ? successResult(a) : joseFailure("ambiguous_key", "More than one key matches the token", r);
}
// ../../dist/jose/jwk-import.js
/**
* Imports a selected entry as a verify-only key for `algorithm`. Pass the selected algorithm
* explicitly for every profile other than RS256. AKP requires native ML-DSA JWK import.
*/
async function importJwkEntry(t, i = "RS256") {
	let a = unsuitableReason(t, i);
	if (a !== void 0) return joseFailure("key_unsuitable", a, t.kid === void 0 ? void 0 : { kid: t.kid });
	let o = await importVerificationKey(t, i);
	if (!o.ok) return jwkImportFailure(o.error, i, t.kid);
	let s = checkJwsVerificationKey(o.value, i);
	return s.ok ? o : s;
}
function importVerificationKey(e, t) {
	if (e.kind === "akp") {
		let n = {
			kty: "AKP",
			alg: t,
			pub: e.pub
		};
		return importResult(() => importBackendStage("jwk", (e) => e.importKey("jwk", n, t, !1, ["verify"])));
	}
	let n = {
		alg: t,
		key_ops: ["verify"],
		ext: !0
	};
	return e.kind === "rsa" ? importPublicJwk({
		kty: "RSA",
		n: e.n,
		e: e.e,
		...n
	}) : importPublicJwk({
		kty: "EC",
		crv: e.crv,
		x: e.x,
		y: e.y,
		...n
	});
}
/** Translate key import diagnostics only once, at the JOSE boundary. */
function jwkImportFailure(t, n, r) {
	return t.details?.reason === "unsupported_algorithm" ? joseFailure("unsupported_algorithm", "WebCrypto cannot import this algorithm", { alg: n }) : t.code === "provider_failure" || t.code === "backend_rejected" ? joseFailure("key_resolution_failed", "WebCrypto could not complete JWK import") : joseFailure("key_unsuitable", "The JWK cannot be imported", { ...r === void 0 ? {} : { kid: r } });
}
/** Cache identity includes the admitted algorithm, which binds the RSA import hash. */
function jwkEntryCacheKey(e, t) {
	return e.kind === "akp" ? `${t}.akp.${e.pub}` : e.kind === "rsa" ? `${t}.rsa.${e.n}.${e.e}` : `${t}.ec.${e.crv}.${e.x}.${e.y}`;
}
function shareImport(e, t) {
	let n = { state: {
		kind: "pending",
		waiters: t
	} };
	function settle(r) {
		n.state = r?.ok ? {
			kind: "ready",
			result: r
		} : { kind: "failed" };
		for (let n of t) n(r ?? e);
		t.clear();
	}
	return e.then(settle, () => settle()), n;
}
const cancelled = () => joseFailure("aborted", "Key resolution was cancelled");
function waitForImport(e, t) {
	return new Promise((n) => {
		let abort = () => {
			e.delete(finish), n(cancelled());
		}, finish = (e) => {
			t?.removeEventListener("abort", abort), n(e);
		};
		e.add(finish), t?.addEventListener("abort", abort, { once: !0 }), t?.aborted && abort();
	});
}
/** Share work only after selection has checked the current entry's metadata. */
function importCachedJwk(e, t, n, r, i = importJwkEntry) {
	if (r?.aborted) return Promise.resolve(cancelled());
	let a = jwkEntryCacheKey(t, n), o = e.get(a)?.state;
	if (o?.kind === "ready") return Promise.resolve(o.result);
	if (o?.kind === "pending") return waitForImport(o.waiters, r);
	let s = /* @__PURE__ */ new Set();
	return e.set(a, shareImport(i(t, n), s)), waitForImport(s, r);
}
/**
* Creates a key resolver over a fixed JWK Set.
*
* The resolver selects with {@linkcode selectJwk} on each call. Concurrent requests share
* the pending import. Successful imports reuse the same `CryptoKey` for the resolver's lifetime.
* Aborting every caller still leaves the import pending. Replace the resolver to retry a
* stalled import; this cannot stop the underlying WebCrypto operation.
* Every failed import can be retried by the next call. Keep one resolver per trusted source and
* replace it when that snapshot changes so removed keys do not survive rotation.
*
* @see https://micro509.kjanat.dev/guide/jose-cache for application-owned raw JWKS caches.
*/
function createJwksKeyResolver(e) {
	let n = /* @__PURE__ */ new Map();
	return (r) => {
		let i = selectJwk(e, {
			algorithm: r.algorithm,
			...r.kid === void 0 ? {} : { kid: r.kid }
		});
		return i.ok ? importCachedJwk(n, i.value, r.algorithm, r.signal) : Promise.resolve(i);
	};
}
// ../../dist/jose/jws.js
/**
* Compact JWS (RFC 7515) parsing, signing and verification with an explicit algorithm and token
* type policy. Parsing yields an {@linkcode UnverifiedJws}; only {@linkcode verifyCompactJws}
* yields a {@linkcode VerifiedJws}.
*
* @module
*/
const b = new TextEncoder();
function parseHeader(e, t) {
	let n = decodeJsonObject(e, t, "header", "invalid_header");
	if (!n.ok) return n;
	let r = n.value, i = r.alg;
	if (typeof i != "string" || i.length === 0) return joseFailure("invalid_header", "JWS header \"alg\" is missing or not a string");
	let a = {};
	for (let e of [
		"typ",
		"kid",
		"cty"
	]) {
		if (!Object.hasOwn(r, e)) continue;
		let t = r[e];
		if (typeof t != "string") return joseFailure("invalid_header", `JWS header "${e}" is not a string`);
		a[e] = t;
	}
	let o = criticalNames(r);
	return o.ok ? r.b64 === !1 || o.value.includes("b64") ? joseFailure("unsupported_unencoded_payload", "Unencoded and detached payloads (RFC 7797) are not supported") : Object.hasOwn(r, "b64") && typeof r.b64 != "boolean" ? joseFailure("invalid_header", "JWS header \"b64\" is not a boolean") : o.value.length > 0 ? joseFailure("unsupported_critical_header", "JWS header lists critical extensions", {
		alg: i,
		crit: o.value
	}) : successResult({
		alg: i,
		...a,
		members: r
	}) : o;
}
/**
* Parses a compact JWS without checking its signature.
*
* Refuses tokens that are oversized, do not have exactly three segments, carry non-canonical
* base64url, invalid UTF-8, a header that is not a duplicate-free JSON object with a string `alg`,
* a `crit` list, or an unencoded payload (`b64: false`). The result is {@linkcode UnverifiedJws};
* pass the token to {@linkcode verifyCompactJws} before trusting any of it.
*/
function parseCompactJws(e, t) {
	let n = resolveJoseLimits(t);
	return n.ok ? parseJwsWithLimits(e, n.value) : n;
}
/** Parses a JWS with previously validated limits, shared with JWT decoding and verification. */
function parseJwsWithLimits(e, t) {
	if (typeof e != "string") return joseFailure("malformed_token", "JWS token is not a string");
	if (e.length > t.maxTokenLength) return joseFailure("token_too_large", `JWS token exceeds ${t.maxTokenLength} characters`);
	let n = e.split("."), [r, i, a] = n;
	if (n.length !== 3 || r === void 0 || i === void 0 || a === void 0 || r.length === 0) return joseFailure("malformed_token", "JWS compact serialization needs three segments");
	let o = decodeSegment(r, t.maxHeaderBytes, "JWS header");
	if (!o.ok) return o;
	let s = parseHeader(o.value, t);
	if (!s.ok) return s;
	let c = decodeSegment(i, t.maxPayloadBytes, "JWS payload");
	if (!c.ok) return c;
	let d = decodeSegment(a, isMlDsaAlgorithm(s.value.alg) ? t.maxMlDsaSignatureBytes : t.maxSignatureBytes, "JWS signature");
	return d.ok ? successResult({
		verified: !1,
		header: s.value,
		payload: c.value,
		signingInput: b.encode(`${r}.${i}`),
		signature: d.value
	}) : d;
}
/**
* Comparison key for a media type per RFC 7515 §4.1.9: type, subtype and parameter names fold to
* lower case, an omitted `application/` is restored, and parameter values stay exact.
*/
function mediaTypeKey(e) {
	let [t = "", ...n] = e.split(";"), r = t.trim().toLowerCase(), i = n.map((e) => {
		let t = e.indexOf("=");
		return t < 0 ? e.trim().toLowerCase() : `${e.slice(0, t).trim().toLowerCase()}=${e.slice(t + 1).trim()}`;
	});
	return [r.includes("/") ? r : `application/${r}`, ...i].join(";");
}
/** Whether `value` is exactly `{ unchecked: true }`. */
function isUncheckedPolicy(e) {
	return soleTrueMember(e) === "unchecked";
}
function isPolicyObject(e) {
	return typeof e == "object" && !!e && !Array.isArray(e);
}
function soleTrueMember(e) {
	if (!isPolicyObject(e)) return;
	let t = Object.keys(e), [n] = t;
	if (t.length === 1 && n !== void 0) return Reflect.get(e, n) === !0 ? n : void 0;
}
function normalizeTokenType(e) {
	if (typeof e == "string") return {
		kind: "media",
		key: mediaTypeKey(e),
		optional: !1
	};
	if (isPolicyObject(e)) {
		let t = Object.keys(e);
		if (t.length === 2 && t.includes("ifPresent") && t.includes("match")) {
			let t = Reflect.get(e, "ifPresent"), n = Reflect.get(e, "match");
			return typeof t != "string" || t.trim() === "" ? void 0 : n === "exact" ? {
				kind: "optional-exact",
				value: t
			} : n === "media" ? {
				kind: "media",
				key: mediaTypeKey(t),
				optional: !0
			} : void 0;
		}
	}
	let t = soleTrueMember(e);
	if (t === "absent") return { kind: "absent" };
	if (t === "unchecked") return { kind: "unchecked" };
}
function matchesTokenType(e, t) {
	switch (t.kind) {
		case "media": return e.typ === void 0 ? t.optional : mediaTypeKey(e.typ) === t.key;
		case "optional-exact": return e.typ === void 0 || e.typ === t.value;
		case "unchecked": return !0;
		case "absent": return e.typ === void 0;
		default: return t;
	}
}
function isCryptoKey(e) {
	return e instanceof CryptoKey;
}
/** Validates and copies verification options. Everything the run reads is captured here. */
function prepareVerify(e, t) {
	if (typeof e != "object" || !e) return joseFailure("invalid_options", "Verification options are required");
	let { algorithms: n, key: r, tokenType: i, protectedHeader: a } = e, o = t ? void 0 : e.signal;
	if (!Array.isArray(n) || !n.length) return joseFailure("invalid_options", "An explicit, non-empty algorithm list is required");
	let s = [...n];
	if (s.some((e) => !l.includes(e))) return joseFailure("invalid_options", "The algorithm list names an unsupported algorithm");
	if (typeof r != "function" && !isCryptoKey(r)) return joseFailure("invalid_options", "A key or key resolver is required");
	let c = normalizeTokenType(i);
	if (c === void 0) return joseFailure("invalid_options", "A token type policy is required");
	if (o !== void 0 && !(o instanceof AbortSignal)) return joseFailure("invalid_options", "signal must be an AbortSignal");
	let l$1 = a === void 0 ? {} : a;
	if (!isPolicyObject(l$1) || ![null, Object.prototype].includes(Object.getPrototypeOf(l$1))) return joseFailure("invalid_options", "Expected a plain protected header policy object");
	let u = Object.entries(l$1);
	if (Reflect.ownKeys(l$1).length !== u.length || u.some(([e, t]) => !e || ![
		"present",
		"absent",
		"nonempty-string"
	].includes(t))) return joseFailure("invalid_options", "Invalid protected header requirement");
	let m = t ? successResult(t) : resolveJoseLimits(e.limits);
	return m.ok ? successResult({
		algorithms: s,
		key: r,
		typeRule: c,
		protectedHeader: u,
		limits: m.value,
		signal: o
	}) : m;
}
async function resolveKey(e, t) {
	let { key: n, signal: r } = e, i;
	if (typeof n != "function") return successResult(n);
	try {
		i = await n({
			header: t,
			algorithm: t.alg,
			...t.kid === void 0 ? {} : { kid: t.kid },
			...r === void 0 ? {} : { signal: r }
		});
	} catch {
		return r?.aborted === !0 ? joseFailure("aborted", "Key resolution was cancelled") : joseFailure("key_resolution_failed", "The key resolver failed");
	}
	if (typeof i != "object" || !i) return joseFailure("key_resolution_failed", "The key resolver returned no result");
	if (Reflect.get(i, "ok") === !0) {
		let e = Reflect.get(i, "value");
		return isCryptoKey(e) ? successResult(e) : joseFailure("key_resolution_failed", "The key resolver returned no key");
	}
	let a = Reflect.get(i, "code");
	switch (a) {
		case "key_not_found":
		case "ambiguous_key":
		case "key_unsuitable":
		case "unsupported_algorithm":
		case "key_resolution_failed":
		case "jwks_unavailable":
		case "jwks_malformed":
		case "aborted": return joseFailure(a, `Key resolution failed: ${a}`, resolverDetails(i));
		default: return joseFailure("key_resolution_failed", "The key resolver returned an unknown failure");
	}
}
function resolverDetails(e) {
	let t = Reflect.get(e, "details");
	if (typeof t != "object" || !t) return;
	let n = Reflect.get(t, "kid"), r = Reflect.get(t, "status"), i = Reflect.get(t, "maxResponseBytes");
	return {
		...typeof n == "string" ? { kid: n } : {},
		...typeof r == "number" && Number.isSafeInteger(r) ? { status: r } : {},
		...typeof i == "number" && Number.isSafeInteger(i) && i > 0 ? { maxResponseBytes: i } : {}
	};
}
/**
* Verifies a compact JWS.
*
* The caller's `algorithms` list decides what is accepted; the token's `alg` only selects among
* them, and `none` is always refused as `unsigned_token`. Header policies run before any key
* is resolved. A wrong ML-DSA or ECDSA signature width then yields `invalid_signature`
* before key resolution, even if the key would be unavailable or unsuitable. RSA width depends
* on the resolved modulus. The key must match the admitted algorithm's RSA hash (at least 2048 bits),
* ECDSA curve or ML-DSA parameter set. ECDSA signatures must be fixed-width raw R || S, with no DER retry.
* ML-DSA requires native WebCrypto support and has no fallback.
* Header members such as `jku`, `jwk`, `x5u` and
* `x5c` are never used to find a key. A resolver that throws or returns something other than a
* result is reported as `key_resolution_failed` without its message.
*
* Returns a {@linkcode VerifiedJws} on success. Failures carry a stable code and never echo the
* token.
*/
async function verifyCompactJws(e, t) {
	let n = prepareVerify(t);
	return n.ok ? await verifyPrepared(e, n.value) : n;
}
/** Only RSA needs a resolved key to determine the signature width. */
async function resolveVerificationKey(e, t, n, r) {
	let { alg: o } = t, wrongLength = () => joseFailure("invalid_signature", "The signature length does not match the algorithm and key", { alg: o });
	if (n.kind === "akp" && r !== n.signatureBytes || n.kind === "ec" && r !== ecdsaSignatureBytes(t$1[n.curve])) return wrongLength();
	let s = await resolveKey(e, t);
	if (!s.ok) return s;
	let c = checkJwsVerificationKey(s.value, o);
	return c.ok ? c.value !== void 0 && r !== c.value ? wrongLength() : s : c;
}
/** Verifies `token` under options already checked by {@linkcode prepareVerify}. */
async function verifyPrepared(e, t) {
	let n = parseJwsWithLimits(e, t.limits);
	return n.ok ? await verifyParsedJws(n.value, t) : n;
}
/** Verifies the original bytes from the bounded compact decoder. */
async function verifyParsedJws(e, t) {
	let i = e.header.alg;
	if (i === "none") return joseFailure("unsigned_token", "Unsigned tokens are never accepted", { alg: i });
	let a = t.algorithms.find((e) => e === i);
	if (a === void 0) return joseFailure("algorithm_not_allowed", "The token algorithm is not in the allowed list", { alg: i });
	if (!matchesTokenType(e.header, t.typeRule)) return joseFailure("token_type_mismatch", "The token \"typ\" does not match the expected type", { alg: a });
	let s = t.protectedHeader.find(([t, n]) => {
		let r = e.header.members, i = Object.hasOwn(r, t) ? r[t] : void 0;
		return n === "nonempty-string" ? typeof i != "string" || i.length === 0 : i !== void 0 != (n === "present");
	});
	if (s) return joseFailure("header_policy_rejected", "A protected header requirement failed", { header: s[0] });
	let c = jwsAlgorithmProfile(a), l = {
		...e.header,
		alg: a
	}, u = await resolveVerificationKey(t, l, c, e.signature.length);
	if (!u.ok) return u;
	let d = joseFailure("invalid_signature", "The signature does not verify", {
		alg: a,
		...l.kid === void 0 ? {} : { kid: l.kid }
	}), verified = () => successResult({
		verified: !0,
		header: l,
		payload: e.payload
	});
	if (c.kind === "akp") try {
		return await getCrypto().subtle.verify(a, u.value, toArrayBuffer(e.signature), toArrayBuffer(e.signingInput)) ? verified() : d;
	} catch (e) {
		return e instanceof Error && e.name === "NotSupportedError" ? joseFailure("unsupported_algorithm", "WebCrypto cannot verify this algorithm", { alg: a }) : d;
	}
	let p = await verifySignatureWithKey({
		publicKey: u.value,
		signatureAlgorithm: { oid: c.oid },
		signatureEncoding: "raw",
		signature: e.signature,
		data: e.signingInput
	});
	return p.ok && p.valid ? verified() : d;
}
/**
* Signs a compact JWS with an existing private `CryptoKey`.
*
* The header is `alg` followed by the optional `typ`, `kid` and `cty`. Throws a `ResultError`
* (see `isResultError`) coded {@linkcode SignJoseErrorCode} when the algorithm, key or header
* input is invalid. Native ML-DSA refusal throws `unsupported_algorithm` when unavailable or
* `signing_failed` on other signing failures.
*/
async function signCompactJws(n) {
	let { algorithm: r, privateKey: i } = n;
	(function(e, t) {
		l.includes(e) || throwMicro509Error("unsupported_algorithm", "Unsupported JWS algorithm");
		let n = checkJwsKey(t, e, "private");
		n.ok || throwMicro509Error("incompatible_key", n.message);
	})(r, i);
	let a = jwsAlgorithmProfile(r), o = { alg: r };
	for (let e of [
		"typ",
		"kid",
		"cty"
	]) {
		let t = n.header?.[e];
		t !== void 0 && (typeof t != "string" && throwMicro509Error("invalid_header", `Header "${e}" must be a string`), o[e] = t);
	}
	let c = `${base64UrlEncode(b.encode(JSON.stringify(o)))}.${base64UrlEncode(n.payload)}`, l$2 = b.encode(c), u = isMlDsaAlgorithm(r) ? await signMlDsa(r, i, l$2) : (await signData(i, l$2)).signature, d = a.kind === "ec" ? ecdsaSignatureDerToRaw(u, a.curve) : u;
	return `${c}.${base64UrlEncode(d)}`;
}
async function signMlDsa(e, t, n) {
	try {
		return new Uint8Array(await getCrypto().subtle.sign(e, t, n));
	} catch (e) {
		return e instanceof Error && e.name === "NotSupportedError" && throwMicro509Error("unsupported_algorithm", "WebCrypto cannot sign with this algorithm"), throwMicro509Error("signing_failed", "WebCrypto could not produce an ML-DSA signature");
	}
}
// ../../dist/jose/jwt.js
/** Largest clock tolerance {@linkcode JwtClaimsPolicy.clockToleranceSeconds} accepts. */
const m$1 = 600;
function decodeClaims(e, n, i) {
	return e.cty !== void 0 && mediaTypeKey(e.cty) === "application/jwt" ? joseFailure("unsupported_nested_jwt", "Nested JWTs (cty \"JWT\") are not supported") : decodeJsonObject(n, i, "payload", "invalid_payload");
}
/** Decodes a JWT without checking its signature. Every field of the result is unauthenticated. */
function decodeJwtUnverified(e, t) {
	let r = resolveJoseLimits(t);
	if (!r.ok) return r;
	let i = parseJwsWithLimits(e, r.value);
	if (!i.ok) return i;
	let a = decodeClaims(i.value.header, i.value.payload, r.value);
	return a.ok ? successResult({
		verified: !1,
		header: i.value.header,
		claims: a.value
	}) : a;
}
function claimFailure(e, t, n) {
	return joseFailure(e, t, { claim: n });
}
function registeredClaims(t) {
	let n = {};
	for (let e of [
		"iss",
		"sub",
		"jti"
	]) {
		if (!Object.hasOwn(t, e)) continue;
		let r = t[e];
		if (typeof r != "string") return claimFailure("invalid_claim", `Claim "${e}" is not a string`, e);
		n[e] = r;
	}
	let r = Object.hasOwn(t, "aud") ? t.aud : void 0;
	if (typeof r == "string") n.aud = r;
	else if (isJsonArray(r) && r.every((e) => typeof e == "string")) n.aud = [...r];
	else if (r !== void 0) return claimFailure("invalid_claim", "Claim \"aud\" is not a string or string array", "aud");
	for (let e of [
		"exp",
		"nbf",
		"iat"
	]) {
		if (!Object.hasOwn(t, e)) continue;
		let r = t[e];
		if (typeof r != "number" || !Number.isFinite(r)) return claimFailure("invalid_claim", `Claim "${e}" is not a NumericDate`, e);
		n[e] = r;
	}
	return successResult(n);
}
function expectedValues(e) {
	if (typeof e == "string") return [e];
	if (isUncheckedPolicy(e)) return;
	if (!Array.isArray(e)) return null;
	let t = [...e];
	return t.length && t.every((e) => typeof e == "string") ? t : null;
}
function prepareClaims(e, t) {
	if (typeof e != "object" || !e) return joseFailure("invalid_options", "A claims policy is required");
	let n = e.clockToleranceSeconds ?? 0;
	if (typeof n != "number" || !Number.isFinite(n) || n < 0 || n > 600) return joseFailure("invalid_options", "clockToleranceSeconds must be between 0 and 600");
	let i = e.maxAgeSeconds;
	if (i !== void 0 && (typeof i != "number" || !Number.isFinite(i) || i < 0)) return joseFailure("invalid_options", "maxAgeSeconds must be a non-negative number");
	let a = e.requiredClaims ?? ["exp"];
	if (!Array.isArray(a) || !a.every((e) => typeof e == "string")) return joseFailure("invalid_options", "requiredClaims must be an array of strings");
	let { futureIssuedAt: o, now: s } = e;
	if (o !== void 0 && o !== "reject" && o !== "allow") return joseFailure("invalid_options", "futureIssuedAt must be 'reject' or 'allow'");
	if (s !== void 0 && !(s instanceof Date) && typeof s != "function") return joseFailure("invalid_options", "now must be a Date or a function");
	let c = s instanceof Date ? new Date(s) : s, l = expectedValues(t ?? e.issuer), u = expectedValues(e.audience);
	return l === null || u === null ? joseFailure("invalid_options", "issuer and audience need expected values or { unchecked: true }") : successResult({
		issuers: l,
		audiences: u,
		required: [...a],
		now: typeof c == "function" ? c : () => c ?? /* @__PURE__ */ new Date(),
		toleranceSeconds: n,
		maxAgeSeconds: i,
		allowFutureIssuedAt: o === "allow"
	});
}
function checkIdentity(e, t) {
	let { issuers: n, audiences: r } = t;
	if (n !== void 0 && (e.iss === void 0 || !n.includes(e.iss))) return claimFailure("issuer_mismatch", "The token issuer is not accepted", "iss");
	if (r !== void 0 && !(typeof e.aud == "string" ? [e.aud] : e.aud ?? []).some((e) => r.includes(e))) return claimFailure("audience_mismatch", "The token audience is not accepted", "aud");
}
function checkTimes(e, t, n) {
	let r = t.toleranceSeconds, { exp: i, nbf: a, iat: o } = e;
	if (i !== void 0 && n >= i + r) return claimFailure("expired", "The token has expired", "exp");
	if (a !== void 0 && n < a - r) return claimFailure("not_yet_valid", "The token is not valid yet", "nbf");
	if (o !== void 0 && !t.allowFutureIssuedAt && o - r > n) return claimFailure("issued_in_future", "The token was issued in the future", "iat");
	if (t.maxAgeSeconds !== void 0) {
		if (o === void 0) return claimFailure("missing_claim", "Claim \"iat\" is required by maxAgeSeconds", "iat");
		if (n - o > t.maxAgeSeconds + r) return claimFailure("token_too_old", "The token is older than the maximum age", "iat");
	}
}
function clockSeconds(e) {
	let t;
	try {
		t = e.now();
	} catch {
		return joseFailure("invalid_options", "The claims clock threw");
	}
	return !(t instanceof Date) || !Number.isFinite(t.getTime()) ? joseFailure("invalid_options", "The claims clock did not return a valid Date") : successResult(t.getTime() / 1e3);
}
function authenticateClaims(e, t, n) {
	for (let e of n.required) if (!Object.hasOwn(t, e)) return claimFailure("missing_claim", `Claim "${e}" is required`, e);
	let r = registeredClaims(t);
	if (!r.ok) return r;
	let i = checkIdentity(r.value, n);
	if (i !== void 0) return i;
	let a = clockSeconds(n);
	return a.ok ? checkTimes(r.value, n, a.value) ?? successResult({
		verified: !0,
		header: e.header,
		claims: t,
		registered: r.value
	}) : a;
}
/**
* Verifies a JWT: the signature and `tokenType` policy as {@linkcode verifyCompactJws} applies
* them, then the payload as a duplicate-free JSON object, then the claims policy.
* Supply the claims policy directly or under `claims`; when `claims` is present, it owns the policy.
*
* `iss` and `aud` must be stated explicitly. Time claims follow RFC 7519 §4.1.4 and §4.1.5: the
* token is expired when the clock is at or after `exp` and not yet valid when it is before
* `nbf`, each moved by `clockToleranceSeconds`. Time claims must be JSON numbers; strings are never
* coerced. `exp` is required unless `requiredClaims` says otherwise.
*/
async function verifyJwt(e, t) {
	if (typeof t != "object" || !t) return joseFailure("invalid_options", "Verification options are required");
	let n = prepareClaims("claims" in t ? t.claims : t);
	if (!n.ok) return n;
	let i = prepareVerify(t);
	if (!i.ok) return i;
	let a = await verifyPrepared(e, i.value);
	if (!a.ok) return a;
	let o = decodeClaims(a.value.header, a.value.payload, i.value.limits);
	return o.ok ? authenticateClaims(a.value, o.value, n.value) : o;
}
/**
* Verifies a JWT like {@linkcode verifyJwt}, returning the authenticated claims and header directly.
* Throws a `ResultError` carrying the original structured failure (see `isResultError` and
* {@linkcode VerifyJwtErrorCode}). Accepts the same options as {@linkcode verifyJwt}.
*/
async function verifyJwtOrThrow(e, t) {
	return unwrap(await verifyJwt(e, t));
}
/**
* Builds a verifier for explicitly configured issuers. The decoded issuer selects one key
* source and policy. Signature and signed claims still have to pass that policy.
* Invalid configuration throws a ResultError with code `invalid_options`.
*/
function createJwtIssuerVerifier(e, t) {
	let i = resolveJoseLimits(t);
	if (!i.ok) return throwMicro509Error(i.code, i.message);
	if (!Array.isArray(e) || !e.length) return throwMicro509Error("invalid_options", "Expected at least one configured issuer");
	let a = /* @__PURE__ */ new Map();
	for (let t of e) {
		let e = t?.claims, n = e?.issuer;
		if (typeof n != "string" || !n || a.has(n)) return throwMicro509Error("invalid_options", "Expected unique nonempty issuer names");
		let r = prepareClaims(e, n);
		if (!r.ok) return throwMicro509Error(r.code, r.message);
		let o = prepareVerify(t, i.value);
		if (!o.ok) return throwMicro509Error(o.code, o.message);
		a.set(n, {
			claims: r.value,
			jws: o.value
		});
	}
	return async (e, t) => {
		let n = t?.signal;
		if (n !== void 0 && !(n instanceof AbortSignal)) return joseFailure("invalid_options", "signal must be an AbortSignal");
		let s = parseJwsWithLimits(e, i.value);
		if (!s.ok) return s;
		let c = decodeClaims(s.value.header, s.value.payload, i.value);
		if (!c.ok) return c;
		let u = Object.hasOwn(c.value, "iss") ? c.value.iss : void 0, d = typeof u == "string" ? a.get(u) : void 0;
		if (!d) return claimFailure("issuer_mismatch", "The token issuer is not configured", "iss");
		let f = await verifyParsedJws(s.value, {
			...d.jws,
			signal: n
		});
		return f.ok ? authenticateClaims(f.value, c.value, d.claims) : f;
	};
}
/**
* Signs a JWT. The header carries `typ: "JWT"` unless `header.typ` says otherwise.
*
* Throws a `ResultError` coded `SignJoseErrorCode` for an unusable key, algorithm or header, and
* `invalid_claims` when `claims` cannot be serialized.
*/
async function signJwt(e) {
	let t;
	try {
		t = JSON.stringify(e.claims);
	} catch {
		t = void 0;
	}
	if (typeof t != "string") return throwMicro509Error("invalid_claims", "JWT claims are not JSON-serializable");
	let { claims: n, ...r } = e;
	return await signCompactJws({
		...r,
		payload: new TextEncoder().encode(t),
		header: {
			typ: "JWT",
			...e.header
		}
	});
}
// ../../dist/jose/remote-jwks.js
const u$1 = Symbol("micro509.jose.aborted");
const d$1 = {
	timeoutMs: 5e3,
	maxResponseBytes: m.maxBytes,
	maxKeys: m.maxKeys,
	defaultTtlMs: 6e5,
	maxTtlMs: 864e5,
	cooldownMs: 3e4
};
const f = /* @__PURE__ */ new Set([
	301,
	302,
	303,
	307,
	308
]);
const p = /* @__PURE__ */ new Set([
	"localhost",
	"127.0.0.1",
	"[::1]"
]);
function isPermittedUrl(e) {
	return e.protocol === "https:" || e.protocol === "http:" && p.has(e.hostname);
}
function positiveInteger(e, t, n) {
	let r = e ?? t;
	return !Number.isSafeInteger(r) || r <= 0 ? throwMicro509Error("invalid_remote_jwks_config", `${n} must be a positive integer`) : r;
}
function resolveConfig(e) {
	let t;
	try {
		t = new URL(e.url);
	} catch {
		return throwMicro509Error("invalid_remote_jwks_config", "url is not an absolute URL");
	}
	if (!isPermittedUrl(t)) return throwMicro509Error("invalid_remote_jwks_config", "url must use https, or http on a loopback host");
	if (t.username !== "" || t.password !== "") return throwMicro509Error("invalid_remote_jwks_config", "url must not embed credentials");
	let n = e.redirects?.maxRedirects ?? 0;
	if (!Number.isSafeInteger(n) || n < 0 || n > 10) return throwMicro509Error("invalid_remote_jwks_config", "maxRedirects must be an integer from 0 to 10");
	let r = positiveInteger(e.maxTtlMs, d$1.maxTtlMs, "maxTtlMs"), i = positiveInteger(e.cooldownMs, d$1.cooldownMs, "cooldownMs");
	return {
		url: t,
		transport: e.transport ?? ((e, t) => globalThis.fetch(e, t)),
		headers: { ...e.headers },
		timeoutMs: positiveInteger(e.timeoutMs, d$1.timeoutMs, "timeoutMs"),
		maxResponseBytes: positiveInteger(e.maxResponseBytes, d$1.maxResponseBytes, "maxResponseBytes"),
		maxKeys: positiveInteger(e.maxKeys, d$1.maxKeys, "maxKeys"),
		maxRedirects: n,
		allowRedirect: e.redirects?.allow ?? ((e, t) => e.origin === t.origin),
		defaultTtlMs: positiveInteger(e.defaultTtlMs, d$1.defaultTtlMs, "defaultTtlMs"),
		maxTtlMs: r,
		cooldownMs: i,
		now: e.now ?? Date.now
	};
}
function unavailable(t, n) {
	return joseFailure("jwks_unavailable", t, n === void 0 ? void 0 : { status: n });
}
/**
* Remaining freshness in milliseconds, never below zero and never above `maxTtlMs`.
*
* The lifetime is `Cache-Control: max-age`, else `Expires` less `Date`, else `defaultTtlMs`
* (RFC 9111 §4.2.1); `no-store`, `no-cache` and unusable values give none. The response age is the
* larger of the apparent age from `Date` and the `Age` header plus the transit delay
* (RFC 9111 §4.2.3).
*/
function freshnessMs(e, t, n, r) {
	let i = (e.get("cache-control") ?? "").split(",").map((e) => e.trim().toLowerCase()).filter((e) => e.length > 0);
	if (i.includes("no-store") || i.includes("no-cache")) return 0;
	let a = Date.parse(e.get("date") ?? ""), o = Number.isNaN(a) ? 0 : Math.max(0, n - a), s = function(e, t) {
		let n = e.get(t);
		return n !== null && /^\d{1,10}$/.test(n) ? Number(n) * 1e3 : NaN;
	}(e, "age"), c = Math.max(0, n - t), l = Math.max(o, (Number.isNaN(s) ? 0 : s) + c), u = i.find((e) => e.startsWith("max-age")), d = r.defaultTtlMs;
	if (u !== void 0) {
		let e = /^max-age=("?)(\d{1,10})\1$/.exec(u);
		d = e?.[2] === void 0 ? 0 : Number(e[2]) * 1e3;
	} else if (e.has("expires")) {
		let t = Date.parse(e.get("expires") ?? "");
		d = Number.isNaN(t) ? 0 : t - (Number.isNaN(a) ? n : a);
	}
	return Math.min(r.maxTtlMs, Math.max(0, d - l));
}
function cancelBody(e) {
	try {
		e?.cancel().catch(() => void 0);
	} catch {}
}
async function readBounded(t, n, r) {
	let i = joseFailure("jwks_malformed", `The JWKS response exceeds ${n} bytes`, { maxResponseBytes: n }), a = t.headers.get("content-length");
	if (a !== null && /^\d+$/.test(a) && Number(a) > n) return cancelBody(t.body), i;
	if (t.body === null) return successResult(/* @__PURE__ */ new Uint8Array());
	let o = t.body.getReader(), cancel = () => {
		cancelBody(o);
	};
	r.addEventListener("abort", cancel, { once: !0 });
	try {
		let e = [], t = 0;
		for (;;) {
			let { done: a, value: s } = await o.read();
			if (r.aborted) return unavailable("The JWKS request was cancelled");
			if (a) break;
			if ((t += s.byteLength) > n) return cancel(), i;
			e.push(s);
		}
		let a = new Uint8Array(t), s = 0;
		for (let t of e) a.set(t, s), s += t.byteLength;
		return successResult(a);
	} finally {
		r.removeEventListener("abort", cancel), o.releaseLock();
	}
}
function nextHop(e, t, n, r) {
	let i = n.headers.get("location"), a;
	if (r >= e.maxRedirects || i === null) return unavailable("The JWKS endpoint redirected", n.status);
	try {
		a = new URL(i, t);
	} catch {
		return unavailable("The JWKS redirect target is not a URL", n.status);
	}
	return !isPermittedUrl(a) || a.username !== "" || a.password !== "" || !e.allowRedirect(a, t) ? unavailable("The JWKS redirect target is not permitted", n.status) : successResult(a);
}
async function readJwks(t, n, r, i) {
	if (n.status !== 200) return cancelBody(n.body), unavailable("The JWKS endpoint did not answer 200", n.status);
	let o = t.now(), s = await readBounded(n, t.maxResponseBytes, i);
	if (!s.ok) return s;
	let l = parseJwks(s.value, {
		maxBytes: t.maxResponseBytes,
		maxKeys: t.maxKeys
	});
	return l.ok ? successResult({
		jwks: l.value,
		expiresAt: o + freshnessMs(n.headers, r, o, t)
	}) : joseFailure("jwks_malformed", l.message);
}
async function fetchJwks(e, t, n) {
	let r = e.url;
	for (let i = 0;; i++) {
		let a = await e.transport(r.href, {
			method: "GET",
			redirect: "manual",
			credentials: "omit",
			cache: "no-store",
			headers: r.origin === e.url.origin ? e.headers : {},
			signal: t
		});
		if (t.aborted) return cancelBody(a.body), unavailable("The JWKS request was cancelled");
		if (a.type === "opaqueredirect") return cancelBody(a.body), unavailable("The runtime hides redirects, so they cannot be validated");
		if (!f.has(a.status)) return await readJwks(e, a, n, t);
		cancelBody(a.body);
		let o = nextHop(e, r, a, i);
		if (!o.ok) return o;
		r = o.value;
	}
}
function carryOver(e, t) {
	let n = /* @__PURE__ */ new Map();
	for (let i of e.jwks.keys) if (i.kind !== "unsupported") for (let e of l) {
		let a = jwkEntryCacheKey(i, e), o = t?.imported.get(a);
		o && o.state.kind !== "failed" && n.set(a, o);
	}
	return {
		jwks: e.jwks,
		expiresAt: e.expiresAt,
		imported: n
	};
}
const m$2 = Symbol("micro509.jose.timedOut");
/**
* Creates a key resolver that reads a JWK Set from one trusted URL.
*
* Behaviour, per resolver:
*
* - The first verification fetches the set. Later ones reuse it while fresh. Freshness is the
*   remaining lifetime from `Cache-Control: max-age`, else `Expires`, else `defaultTtlMs`, less the
*   response age (the larger of the apparent age from `Date` and `Age` plus the transit delay),
*   capped at `maxTtlMs`. `no-store`, `no-cache` and a lifetime already spent leave none: the set
*   serves the verification that fetched it and nothing after. No heuristic freshness is applied.
* - A set that is no longer fresh is never used, whether or not a refresh succeeds. There is no
*   stale-if-error. A refresh that fails while the cached set is still fresh keeps that set until
*   it expires.
* - Refreshes are separate from freshness: after any attempt the next one waits `cooldownMs`.
*   Within that interval a token whose `kid` is absent gets `key_not_found`, and a token that
*   needs a set that is no longer fresh gets `jwks_unavailable`. Concurrent verifications share
*   a single request, and unknown `kid` values are never cached.
* - Each call keeps its selection if the set expires or rotates during import. Later selections
*   use the replacement set. Use a new kid on rotation. A refresh of a still-fresh set can reuse
*   pending and successful imports for unchanged public material and algorithm. The next selection
*   retries a failed import. Aborting one caller stops its wait without cancelling the import.
*   Even after all callers leave, a stalled import remains shared. To retry before expiry,
*   replace the resolver under a bounded retry policy. This does not cancel provider work.
* - The whole request, response body included, is bounded by `timeoutMs` and enforced even when
*   the transport ignores the abort signal. Redirects, bytes and keys are bounded by `redirects`,
*   `maxResponseBytes` and `maxKeys`. A body over the byte cap returns `jwks_malformed` with
*   `details.maxResponseBytes`. No retry happens inside a fetch. Cancelling the last waiting
*   verification aborts the request, and a response that finishes afterwards is discarded.
* - Request headers go only to the configured origin. `jku`, `x5u` and `jwk` headers are never
*   used.
*
* Throws a `ResultError` coded {@linkcode RemoteJwksConfigErrorCode} for unusable configuration.
* Redirect destinations, and the addresses a hostname resolves to, are limited by `redirects` and
* the transport; this module cannot see DNS answers, and browsers hide redirect targets.
*/
function createRemoteJwksKeyResolver(e) {
	return remoteResolver(e, importJwkEntry);
}
/** Bind the resolver to its verification-key provider. */
function remoteResolver(n, r) {
	let i = resolveConfig(n), a, s, l;
	function startRefresh() {
		let e = new AbortController(), t = i.now(), n = l, r = a;
		l = t;
		let o = async function() {
			let n, a = new Promise((e) => {
				n = setTimeout(() => e(m$2), i.timeoutMs);
			}), o = fetchJwks(i, e.signal, t);
			o.catch(() => void 0);
			try {
				let t = await Promise.race([o, a]);
				return t === m$2 ? (e.abort(), {
					kind: "failed",
					failure: unavailable("The JWKS request timed out")
				}) : t.ok ? {
					kind: "fresh",
					snapshot: carryOver(t.value, r)
				} : {
					kind: "failed",
					failure: t
				};
			} catch {
				return e.signal.aborted ? { kind: "abandoned" } : {
					kind: "failed",
					failure: unavailable("The JWKS request failed")
				};
			} finally {
				clearTimeout(n);
			}
		}().then((e) => s?.promise === o ? (e.kind === "fresh" && (a = e.snapshot), e) : { kind: "abandoned" }).finally(() => {
			s?.promise === o && (s = void 0);
		});
		return {
			promise: o,
			controller: e,
			startedAt: t,
			previousAttemptAt: n,
			waiters: 0
		};
	}
	async function awaitRefresh(e) {
		if (e?.aborted === !0) return u$1;
		s ??= startRefresh();
		let t = s;
		return t.waiters++, e === void 0 ? await t.promise : await new Promise((n) => {
			let r = !1, finish = () => {
				r = !0, e.removeEventListener("abort", onAbort);
			}, onAbort = () => {
				r || (finish(), t.waiters--, t.waiters === 0 && (s === t && (s = void 0), l === t.startedAt && (l = t.previousAttemptAt), t.controller.abort()), n(u$1));
			};
			e.addEventListener("abort", onAbort, { once: !0 }), e.aborted && onAbort(), t.promise.then((e) => {
				r || (finish(), n(e));
			});
		});
	}
	async function obtain(t) {
		if (!(s !== void 0 || l === void 0 || i.now() - l >= i.cooldownMs)) return successResult(void 0);
		let n = await awaitRefresh(t);
		return n === u$1 || n.kind === "abandoned" ? joseFailure("aborted", "Key resolution was cancelled") : n.kind === "failed" ? n.failure : successResult(n.snapshot);
	}
	async function currentSnapshot(e) {
		if (a !== void 0 && i.now() < a.expiresAt) return successResult(a);
		a = void 0;
		let t = await obtain(e);
		return t.ok ? t.value === void 0 ? unavailable("The JWKS endpoint is in cooldown") : successResult(t.value) : t;
	}
	async function select(e, n, i) {
		let a = e, s = selectJwk(a.jwks, n);
		if (!s.ok && s.code === "key_not_found") {
			let e = await obtain(i);
			if (!e.ok) return e;
			e.value !== void 0 && (a = e.value, s = selectJwk(a.jwks, n));
		}
		return s.ok ? importCachedJwk(a.imported, s.value, n.algorithm, i, r) : s;
	}
	return async (t) => {
		if (t.signal?.aborted === !0) return joseFailure("aborted", "Key resolution was cancelled");
		let n = await currentSnapshot(t.signal);
		return n.ok ? select(n.value, {
			algorithm: t.algorithm,
			...t.kid === void 0 ? {} : { kid: t.kid }
		}, t.signal) : n;
	};
}
export { o as DEFAULT_JOSE_LIMITS, m as DEFAULT_JWKS_LIMITS, l as JWS_ALGORITHMS, m$1 as MAX_CLOCK_TOLERANCE_SECONDS, d as MIN_JWS_RSA_MODULUS_BITS, u as MIN_RS256_MODULUS_BITS, base64UrlDecode, base64UrlEncode, createJwksKeyResolver, createJwtIssuerVerifier, createRemoteJwksKeyResolver, decodeJwtUnverified, decryptCompactJwe, encryptCompactJwe, importJwkEntry, parseCompactJws, parseJwks, selectJwk, signCompactJws, signJwt, validateJwks, verifyCompactJws, verifyJwt, verifyJwtOrThrow };
