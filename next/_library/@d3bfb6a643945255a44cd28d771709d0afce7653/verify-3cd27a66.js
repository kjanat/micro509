import { a as isResultError, c as rethrowIfInvariant, l as successResult, n as failureResult, s as n, u as throwMicro509Error } from "./result-7929c1dd.js";
import { B as octetString, C as bmpString, D as encodeLength, E as concatBytes, G as readRootElement, H as readElement, I as integer, K as readSequenceChildren, L as integerFromNumber, Q as tlv, R as nullValue, W as readIdentifier, Y as setOf, _ as requireElement, at as decodeRefusalOf, b as toHex, ct as throwDecodeRefusal, d as decodeString, it as decodeFailureResult, k as explicitContext, m as hexToBytes, o as decodeIntegerMagnitude, ot as i, q as sequence, r as childrenOf, s as decodeIntegerNumber, u as decodeObjectIdentifier, y as toArrayBuffer, z as objectIdentifier } from "./asn1-af62fcb0.js";
import { i as i$1, n as hmacByName, r as hmacByOid, s as n$1, t as digestByOid } from "./digests-a92bf516.js";
import { C as getCrypto } from "./import-717fc2cb.js";
import { a as algorithmIdentifierFields, o as decodeAlgorithmFields, s as encodedAlgorithmIdentifier } from "./spki-0efcb032.js";
import { t } from "./oids-f369440c.js";
import { t as exportPkcs8Der } from "./pkcs8-cfd5dbfb.js";
import { l as splitPemBlocksOrThrow, p as base64Encode, s as pemEncode } from "./pem-e3dff8ac.js";
import { a as derivePbkdf2Bytes, c as readPbkdf2Fields, d as e, f as isKdfIterationLimitError, i as c, l as chargeKdfBudget, m as isWrongPasswordError, n as encryptPbes2, o as encodePbkdf2AlgorithmIdentifier, s as isPbkdf2IterationCount, t as decryptPbes2, u as createKdfBudget } from "./pbes2-f70a96f1.js";
import { $ as readName, Q as readIssuerAttribute, W as validateImplicitSerialNumberEncoding, cn as describeHashAlgorithm, i as parseCertificateDerOrThrow, un as describeSignatureAlgorithm } from "./read-853b1222.js";
import { a as getVerifySignatureConfigResult, n as callerVerification } from "./sig-verify-6aac2613.js";
import { n as getSignatureAlgorithm, r as signBytes, t as encodeAlgorithmIdentifier } from "./signing-1110379e.js";
import { n as verifySignedDataDetailed } from "./verify-b282fb19.js";
import { n as compareDistinguishedNames } from "./compare-606313b3.js";
// ../../dist/internal/asn1/ber.js
const a = /* @__PURE__ */ new Set([
	4,
	7,
	12,
	18,
	19,
	20,
	21,
	22,
	23,
	24,
	25,
	26,
	27,
	28,
	30
]);
function readBerRoot(e, t = 64) {
	if (!Number.isSafeInteger(t) || t < 1) throw RangeError("BER max depth must be a positive safe integer");
	let n = readBerElement(e, 0, e.length, 1, t);
	if (n.end !== e.length) throw Error("Trailing data after BER element");
	return n;
}
function berEncoding(e, t) {
	return e.slice(t.headerStart, t.end);
}
function berPrimitiveContent(e, t, n) {
	if (t.tag !== n || n & 32) throw Error(`Expected primitive BER tag 0x${n.toString(16)}`);
	return e.slice(t.start, t.contentEnd);
}
function berSequenceChildren(e) {
	if (e.tag !== 48) throw Error("Expected SEQUENCE");
	return e.children;
}
function berStringContent(e, n, r, i = r) {
	if (n.tag === r) return berPrimitiveContent(e, n, r);
	if (n.tag !== (r | 32)) throw Error(`Expected BER string tag 0x${r.toString(16)}`);
	return concatBytes(n.children.map((t) => berStringContent(e, t, i)));
}
function definiteElement(e, r, i) {
	return concatBytes([
		e.subarray(r.headerStart, r.headerStart + r.identifierLength),
		encodeLength(i.length),
		i
	]);
}
function berToDefiniteLength(e, n) {
	if (!(n.tag & 32)) return definiteElement(e, n, e.slice(n.start, n.contentEnd));
	let r = n.tag & -33;
	return r === 3 ? tlv(3, bitStringContent(e, n)) : a.has(r) ? tlv(r, berStringContent(e, n, r)) : definiteElement(e, n, concatBytes(n.children.map((t) => berToDefiniteLength(e, t))));
}
function bitStringContent(e, n) {
	let r = bitStringSegments(e, n), i = r.at(-1);
	if (i === void 0) return Uint8Array.of(0);
	let a = [];
	for (let e of r) {
		let t = e[0];
		if (t === void 0 || t > 7) throw Error("Malformed BER BIT STRING segment");
		if (e !== i && t !== 0) throw Error("Only the last BER BIT STRING segment may have unused bits");
		if (e.length === 1 && t !== 0) throw Error("Empty BER BIT STRING segment must have zero unused bits");
		a.push(e.subarray(1));
	}
	return concatBytes([Uint8Array.of(i[0] ?? 0), ...a]);
}
function bitStringSegments(e, t) {
	if (t.tag === 3) return [e.slice(t.start, t.contentEnd)];
	if (t.tag !== 35) throw Error("Expected BER BIT STRING segment");
	return t.children.flatMap((t) => bitStringSegments(e, t));
}
function readBerElement(t, n, i, a, o) {
	a > o && throwDecodeRefusal("limit_exceeded", `BER exceeds max depth of ${o}`);
	let s = byteAt(t, n);
	if (s === 0) throw Error("Unexpected end-of-contents octets");
	let c = readIdentifier(t, n), l = n + c.length, u = byteAt(t, l), d = !!(s & 32);
	if (u === 128) {
		if (!d) throw Error("Indefinite length requires a constructed encoding");
		return readIndefiniteElement(t, n, c, i, a, o);
	}
	let { lengthOctets: f, length: p } = readDefiniteLength(t, l, u), m = l + f, h = m + p;
	if (h > i) throw Error("BER element exceeds its container");
	return {
		tag: s,
		tagNumber: c.tagNumber,
		headerStart: n,
		identifierLength: c.length,
		start: m,
		contentEnd: h,
		end: h,
		children: d ? readDefiniteChildren(t, m, h, a, o) : []
	};
}
function readIndefiniteElement(e, t, n, r, i, a) {
	let o = t + n.length + 1, s = [], c = o;
	for (; c < r && e[c] !== 0;) {
		let t = readBerElement(e, c, r, i + 1, a);
		s.push(t), c = t.end;
	}
	if (c + 1 >= r || e[c + 1] !== 0) throw Error("Missing end-of-contents octets");
	return {
		tag: n.tag,
		tagNumber: n.tagNumber,
		headerStart: t,
		identifierLength: n.length,
		start: o,
		contentEnd: c,
		end: c + 2,
		children: s
	};
}
function readDefiniteChildren(e, t, n, r, i) {
	let a = [], o = t;
	for (; o < n;) {
		let t = readBerElement(e, o, n, r + 1, i);
		a.push(t), o = t.end;
	}
	return a;
}
function readDefiniteLength(e, t, n) {
	if (!(n & 128)) return {
		lengthOctets: 1,
		length: n
	};
	let r = n & 127;
	if (r === 127) throw Error("Reserved BER length octet");
	let i = 0;
	for (let n = 0; n < r; n += 1) {
		let r = byteAt(e, t + 1 + n);
		if (i > Math.floor((2 ** 53 - 1 - r) / 256)) throw Error("BER length exceeds safe integer range");
		i = i * 256 + r;
	}
	return {
		lengthOctets: 1 + r,
		length: i
	};
}
function byteAt(e, t) {
	let n = e[t];
	if (n === void 0) throw Error("Unexpected end of BER input");
	return n;
}
// ../../dist/pkcs/pkcs12/ber.js
/** Reads the OCTET STRING inside a `[0] EXPLICIT` wrapper. */
function extractContextOctetString(t, n) {
	return berStringContent(t, extractContextChild(n), 4);
}
/** Reads the single child element inside a `[0] EXPLICIT` wrapper. */
function extractContextChild(e) {
	if (e.tag !== 160) throw Error("Expected [0] EXPLICIT value");
	let t = e.children[0];
	if (e.children.length !== 1 || t === void 0) throw Error("Expected context-specific wrapper with exactly one value");
	return t;
}
// ../../dist/pkcs/pkcs12/bags.js
/**
* PKCS#12 SafeBag encoding and decoding, including bag attributes.
*
* @module
*/
/** Encodes a certBag SafeBag wrapping a DER certificate with optional attributes. */
function createCertificateBag(e, t$13) {
	let n = sequence([objectIdentifier(t.x509CertificateBagType), explicitContext(0, octetString(e))]);
	return sequence([
		objectIdentifier(t.pkcs12CertBag),
		explicitContext(0, n),
		...encodeBagAttributes(t$13)
	]);
}
/** Encodes a keyBag SafeBag wrapping PKCS#8 DER with optional attributes. */
function createPrivateKeyBag(e, t$14) {
	return sequence([
		objectIdentifier(t.pkcs12KeyBag),
		explicitContext(0, e),
		...encodeBagAttributes(t$14)
	]);
}
/** DER-encodes optional friendlyName / localKeyId into a SET OF SEQUENCE. */
function encodeBagAttributes(e) {
	if (e === void 0) return [];
	let t$15 = [];
	return e.friendlyName !== void 0 && t$15.push(sequence([objectIdentifier(t.friendlyName), setOf([encodeFriendlyName(e.friendlyName)])])), e.localKeyId !== void 0 && t$15.push(sequence([objectIdentifier(t.localKeyId), setOf([octetString(e.localKeyId)])])), t$15.length === 0 ? [] : [setOf(t$15)];
}
function encodeFriendlyName(e) {
	let refuse = () => throwMicro509Error("invalid_friendly_name", "friendlyName must be a BMPString of 1 to 255 characters, none of them a surrogate, U+FFFE or U+FFFF");
	if (e.length === 0 || e.length > 255) return refuse();
	try {
		return bmpString(e);
	} catch {
		return refuse();
	}
}
/** Decodes a single SafeBag into a {@linkcode ParsedPfxBag} discriminated union. */
function parseSafeBag(t$16, n) {
	let s = berSequenceChildren(n), c = s[0], l = s[1], u = s[2];
	if (c === void 0 || l === void 0 || s.length > 3) throw Error("Malformed SafeBag");
	let d = decodeObjectIdentifier(berPrimitiveContent(t$16, c, 6)), p = parseBagAttributes(t$16, u), m = extractContextChild(l);
	if (d === t.pkcs12CertBag) {
		let n = berSequenceChildren(m), r = n[0], o = n[1];
		if (r === void 0 || o === void 0 || n.length !== 2 || decodeObjectIdentifier(berPrimitiveContent(t$16, r, 6)) !== t.x509CertificateBagType) throw Error("Malformed certBag");
		return {
			kind: "certificate",
			bagId: d,
			attributes: p,
			certificate: parseCertificateDerOrThrow(extractContextOctetString(t$16, o))
		};
	}
	if (d === t.pkcs12KeyBag) {
		let e = berEncoding(t$16, m);
		return readRootElement(e), {
			kind: "privateKey",
			bagId: d,
			attributes: p,
			pkcs8Der: e
		};
	}
	return {
		kind: "unknown",
		bagId: d,
		attributes: p,
		valueDer: berToDefiniteLength(t$16, m)
	};
}
/** Decodes the SET OF attributes attached to a SafeBag. */
function parseBagAttributes(t$17, r) {
	if (r === void 0) return { entries: [] };
	if (r.tag !== 49) throw Error("Malformed PFX bag attributes");
	let s = [], c, l;
	for (let u of r.children) {
		let r = berSequenceChildren(u), d = r[0], f = r[1];
		if (d === void 0 || f === void 0 || r.length !== 2 || f.tag !== 49) throw Error("Malformed PFX bag attribute");
		let p = decodeObjectIdentifier(berPrimitiveContent(t$17, d, 6)), m = f.children.map((e) => berToDefiniteLength(t$17, e));
		if (s.push({
			oid: p,
			valuesHex: m.map((e) => toHex(e))
		}), p === t.friendlyName) {
			let e = m[0];
			if (c !== void 0 || m.length !== 1 || e === void 0) throw Error("Malformed friendlyName attribute");
			c = decodeFriendlyName(e);
		} else if (p === t.localKeyId) {
			let e = m[0];
			if (l !== void 0 || m.length !== 1 || e === void 0) throw Error("Malformed localKeyId attribute");
			l = decodeLocalKeyId(e);
		}
	}
	return {
		entries: s,
		...c === void 0 ? {} : { friendlyName: c },
		...l === void 0 ? {} : { localKeyId: l }
	};
}
function decodeLocalKeyId(e) {
	let t = readElement(e);
	if (t.tag !== 4) throw Error("localKeyId must use OCTET STRING");
	return toHex(t.value);
}
/** RFC 2985 §5.5.1: a friendlyName value is a BMPString of SIZE (1..255). */
function decodeFriendlyName(e) {
	let n = readElement(e);
	if (n.tag !== 30) throw Error("friendlyName must be a BMPString");
	let r = decodeString(30, n.value);
	if (r.length < 1 || r.length > 255) throw Error("friendlyName must hold 1 to 255 characters");
	return r;
}
// ../../dist/pkcs/compare.js
/**
* Compare the digests in CMS signed attributes and PKCS#12 MacData.
*
* @module
*/
/** Visit every byte when the digest lengths agree. */
function equalDigestBytes(e, t) {
	if (e.length !== t.length) return !1;
	let n = 0;
	for (let r = 0; r < e.length; r += 1) n |= (e[r] ?? 0) ^ (t[r] ?? 0);
	return n === 0;
}
// ../../dist/pkcs/pkcs12/mac-data.js
/**
* MacData fields, errors and HMAC operations shared by both integrity profiles.
*
* @module
*/
function throwPkcs12MacError(e, t) {
	throwMicro509Error(e, t);
}
function throwMacDataError(e, t) {
	throwMicro509Error(e, t);
}
function encodeMacData(e, i, a, o = 1) {
	return sequence([
		sequence([e, octetString(i)]),
		octetString(a),
		...o === 1 ? [] : [integerFromNumber(o)]
	]);
}
async function hmac(t, n, r) {
	let a = await getCrypto().subtle.importKey("raw", toArrayBuffer(n), {
		name: "HMAC",
		hash: r
	}, !1, ["sign"]);
	return new Uint8Array(await getCrypto().subtle.sign("HMAC", a, toArrayBuffer(t)));
}
// ../../dist/pkcs/pkcs12/pbmac1.js
const C$1 = i$1["SHA-256"];
async function createPbmac1MacData(e, t$10) {
	let a = t$10.iterations ?? 1e5;
	isPbkdf2IterationCount(a) || throwPkcs12MacError("invalid_iterations", `PBMAC1 iterations must be an integer from 1 to 4294967295, got ${a}`);
	let c$1 = t$10.salt ?? getCrypto().getRandomValues(/* @__PURE__ */ new Uint8Array(16)), l = {
		salt: c$1,
		iterations: a,
		keyLength: C$1.bytes,
		prf: C$1.hmac,
		messageAuthScheme: C$1.hmac
	}, u = await computePbmac1(e, t$10.password, l), f = sequence([objectIdentifier(C$1.hmacOid), nullValue()]);
	return {
		der: encodeMacData(sequence([objectIdentifier(t.pbmac1), sequence([encodePbkdf2AlgorithmIdentifier(c$1, a, l.keyLength, f), f])]), u, c$1),
		parsed: {
			type: "pbmac1",
			digestAlgorithmOid: t.pbmac1,
			digestAlgorithmName: "PBMAC1",
			digestHex: toHex(u),
			saltHex: toHex(c$1),
			iterations: a,
			keyLength: l.keyLength,
			prf: l.prf,
			messageAuthScheme: l.messageAuthScheme,
			verification: "valid"
		}
	};
}
async function verifyPbmac1MacData(e, t$11, r, i, a, o) {
	if (t$11 === void 0) throw Error("PBMAC1 parameters must be present");
	let c = parsePbmac1Parameters(e, t$11), l = {
		type: "pbmac1",
		digestAlgorithmOid: t.pbmac1,
		digestAlgorithmName: "PBMAC1",
		digestHex: toHex(r),
		saltHex: toHex(c.salt),
		iterations: c.iterations,
		keyLength: c.keyLength,
		prf: c.prf,
		messageAuthScheme: c.messageAuthScheme,
		verification: "unchecked"
	};
	if (a === void 0) return l;
	chargeKdfBudget(o, c.iterations);
	let u = await computePbmac1(i, a, c);
	return {
		...l,
		verification: equalDigestBytes(u, r) ? "valid" : "invalid"
	};
}
function parsePbmac1Parameters(e, t$12) {
	if (t$12.tag !== 48) throw Error("Malformed PBMAC1-params");
	let n = e.slice(t$12.start - t$12.headerLength, t$12.end), r = readSequenceChildren(n), i = r[0], o = r[1];
	if (r.length !== 2 || i === void 0 || o === void 0) throw Error("Malformed PBMAC1-params");
	let c = readPbmac1Algorithm(n, i, "PBMAC1 keyDerivationFunc");
	c.oid !== t.pbkdf2 && throwMacDataError("unsupported_mac_algorithm", `Unsupported PBMAC1 key derivation function ${c.oid}`);
	let l = parseHmacAlgorithm(readPbmac1Algorithm(n, o, "PBMAC1 messageAuthScheme"), "PBMAC1 messageAuthScheme");
	return {
		...parsePbmac1Kdf(c),
		messageAuthScheme: l
	};
}
function parsePbmac1Kdf(e) {
	if (e.parameters === void 0 || e.parameters.tag !== 48) throw Error("Malformed PBKDF2-params");
	let n = e.der.slice(e.parameters.start - e.parameters.headerLength, e.parameters.end), { salt: r, iterationCount: i, keyLength: a, prf: o, hasTrailingFields: s } = readPbkdf2Fields(n, "PBKDF2-params");
	if (r.tag === 48 && throwMacDataError("unsupported_mac_algorithm", "PBKDF2 otherSource salt is not supported"), r.tag !== 4) throw Error("Malformed PBKDF2 salt");
	if (s || o !== void 0 && o.tag !== 48) throw Error("Malformed PBKDF2-params");
	if (a === void 0) throw Error("PBKDF2-params in PBMAC1 must include keyLength");
	o === void 0 && throwMacDataError("unsupported_mac_algorithm", "PBKDF2 prf is absent and defaults to HMAC-SHA-1, which PBMAC1 verification does not accept");
	let c$2 = parseHmacAlgorithm(readPbmac1Algorithm(n, o, "PBKDF2 prf"), "PBKDF2 prf"), l = decodeIntegerMagnitude(i.value, "PBKDF2 iterationCount");
	if (l.type === "unsafe" || l.value > 0xffffffff) throw Error(`PBKDF2 iterationCount must be at most ${c}`);
	if (l.value === 0) throw Error("PBKDF2 iterationCount must be at least 1");
	return {
		salt: new Uint8Array(r.value),
		iterations: l.value,
		keyLength: decodePbmac1KeyLength(a.value),
		prf: c$2
	};
}
function decodePbmac1KeyLength(e) {
	let n = decodeIntegerMagnitude(e, "PBKDF2 keyLength");
	if ((n.type === "unsafe" || n.value > 64) && throwMacDataError("unsupported_mac_algorithm", "PBKDF2 keyLength above 64 octets is not supported"), n.value === 0) throw Error("PBKDF2 keyLength must be at least 1");
	return n.value < 20 && throwMacDataError("weak_mac_key_length", `PBKDF2 keyLength ${n.value} is below 20 octets`), n.value;
}
function readPbmac1Algorithm(t, n, r) {
	if (n.tag !== 48) throw Error(`Malformed ${r}`);
	let i = t.slice(n.start - n.headerLength, n.end);
	return {
		...algorithmIdentifierFields(readSequenceChildren(i), r),
		der: i
	};
}
function parseHmacAlgorithm(e, t) {
	if (e.parameters !== void 0 && (e.parameters.tag !== 5 || e.parameters.length !== 0)) throw Error(`${t} parameters must be NULL`);
	let n = hmacByOid(e.oid);
	return n === void 0 || n.name === "SHA-1" ? throwMacDataError("unsupported_mac_algorithm", `Unsupported ${t} ${e.oid}`) : n.hmac;
}
function hmacHash(e) {
	let t = hmacByName(e);
	if (t === void 0 || t.name === "SHA-1") throw Error(`Unhandled PBMAC1 HMAC: ${String(e)}`);
	return t.name;
}
async function computePbmac1(e, t, n) {
	return await hmac(e, await derivePbkdf2Bytes(encodePbmac1Password(t), n.salt, n.iterations, hmacHash(n.prf), n.keyLength), hmacHash(n.messageAuthScheme));
}
function encodePbmac1Password(e) {
	for (let t = 0; t < e.length; t += 1) {
		let n = e.charCodeAt(t);
		if (n >= 55296 && n <= 56319) {
			let n = e.charCodeAt(t + 1);
			if (n >= 56320 && n <= 57343) {
				t += 1;
				continue;
			}
		}
		n >= 55296 && n <= 57343 && throwPkcs12MacError("password_not_utf8", `PBMAC1 password has no UTF-8 encoding: unpaired UTF-16 surrogate 0x${n.toString(16)} at index ${t}`);
	}
	return new TextEncoder().encode(e);
}
// ../../dist/pkcs/pkcs12/mac.js
/**
* PKCS#12 MAC data creation and verification.
*
* Computes and verifies the password-based integrity check of a PFX: the
* RFC 7292 HMAC-SHA-256 MAC keyed by the PKCS#12 key-derivation scheme, and
* PBMAC1 (RFC 9879) keyed by PBKDF2.
*
* @module
*/
/**
* Upper bound on PKCS#12 KDF iteration counts accepted from untrusted input.
* RFC 7292 Appendix B hashes once per round, and each round is a separate
* WebCrypto digest call, so a round costs more than a PBKDF2 round.
*/
const A = i$1["SHA-256"];
/**
* Computes a PKCS#12 MAC over the AuthenticatedSafe and returns the DER-encoded MacData
* block alongside its parsed representation.
*
* @throws {ResultError} with code `invalid_iterations` when `iterations` is out of range,
* `password_not_bmp_string` when a `'pkcs12-kdf'` password contains a UTF-16 surrogate, U+FFFE
* or U+FFFF, and `password_not_utf8` when a `'pbmac1'` password contains an unpaired UTF-16
* surrogate.
*/
async function createPkcs12MacData(e, t) {
	if (t.type === "pbmac1") return await createPbmac1MacData(e, t);
	let n = t.iterations ?? 2048;
	(!Number.isSafeInteger(n) || n <= 0) && throwPkcs12MacError("invalid_iterations", `MacData iterations must be a positive safe integer, got ${n}`);
	let i = t.salt ?? getCrypto().getRandomValues(/* @__PURE__ */ new Uint8Array(16)), a = await computePkcs12Mac(e, t.password, i, n);
	return {
		der: encodeMacData(sequence([objectIdentifier(A.oid), nullValue()]), a, i, n),
		parsed: {
			type: "pkcs12-kdf",
			digestAlgorithmOid: A.oid,
			digestAlgorithmName: A.name,
			digestHex: toHex(a),
			saltHex: toHex(i),
			iterations: n,
			verification: "valid"
		}
	};
}
const j = [
	"password_not_bmp_string",
	"password_not_utf8",
	"unsupported_mac_algorithm",
	"weak_mac_key_length"
];
/**
* Throwing core for {@linkcode parsePkcs12MacData}. When `password` is
* provided, verifies the MAC and reports the outcome in `verification`, and
* throws before deriving when the iteration count exceeds
* `options.maxKdfIterations` or {@linkcode Number.MAX_SAFE_INTEGER}. The
* default limit is `100_000` for the PKCS#12 KDF and `2_000_000` for the
* PBKDF2 behind PBMAC1. Without `password` no key is derived, so
* `options.maxKdfIterations` is not applied and `verification` is
* `'unchecked'`. Throws a {@linkcode ResultError} carrying a
* {@linkcode ParsePkcs12MacDataErrorCode} for an unsupported MAC, a PBMAC1 key
* length below 20 octets, or a password the MAC cannot encode.
*/
async function parsePkcs12MacDataOrThrow(t$9, n, i, a) {
	let o = createKdfBudget(a, 1e5), s = createKdfBudget(a, e), c = readSequenceChildren(t$9), u = c[0], p = c[1], m = c[2];
	if (c.length !== 2 && c.length !== 3 || u === void 0 || p === void 0 || p.tag !== 4 || m !== void 0 && m.tag !== 2) throw Error("Malformed MacData");
	let v = t$9.slice(u.start - u.headerLength, u.end), b = readSequenceChildren(v), x = b[0], C = b[1];
	if (b.length !== 2 || x === void 0 || C === void 0 || C.tag !== 4) throw Error("Malformed DigestInfo");
	let w = v.slice(x.start - x.headerLength, x.end), E = readSequenceChildren(w);
	if (E.length !== 1 && E.length !== 2) throw Error("MacData algorithm missing");
	let { oid: D, parameters: O } = decodeAlgorithmFields(E, "MacData algorithm");
	if (D === t.pbmac1) return await verifyPbmac1MacData(w, O, C.value, n, i, s);
	D !== A.oid && throwMacDataError("unsupported_mac_algorithm", `Only SHA-256 PKCS#12 MAC and PBMAC1 are supported, got ${describeHashAlgorithm(D)}`);
	let k = m === void 0 ? 1 : decodeMacIterations(m.value, o, i, "MacData iterations");
	if (k === 0) throw Error("MacData iterations must be a positive safe integer");
	let j = {
		type: "pkcs12-kdf",
		digestAlgorithmOid: D,
		digestAlgorithmName: describeHashAlgorithm(D),
		digestHex: toHex(C.value),
		saltHex: toHex(p.value),
		iterations: k,
		verification: "unchecked"
	};
	if (i === void 0) return j;
	chargeKdfBudget(o, k);
	let M = await computePkcs12Mac(n, i, p.value, k);
	return {
		...j,
		verification: equalDigestBytes(M, C.value) ? "valid" : "invalid"
	};
}
/**
* Decodes a DER-encoded MacData block. When `password` is provided, verifies
* the MAC and reports the outcome in `verification`.
*
* Returns a typed failure (`code: 'malformed'`) on malformed input, an
* iteration count below 1, or a PBMAC1 iteration count above 4294967295,
* `'unsupported_mac_algorithm'` for a MAC other than
* the RFC 7292 SHA-256 MAC or a PBMAC1 variant this implementation does not
* handle, `'weak_mac_key_length'` for a PBMAC1 key length below 20 octets,
* `'password_not_bmp_string'` when an RFC 7292 password contains a UTF-16
* surrogate, U+FFFE or U+FFFF, and `'password_not_utf8'` when a PBMAC1 password contains an
* unpaired UTF-16 surrogate. With a `password`, returns
* `code: 'kdf_iterations_exceeded'` when the iteration count exceeds
* `options.maxKdfIterations`, or an RFC 7292 MAC count exceeds
* {@linkcode Number.MAX_SAFE_INTEGER}. Without a `password` no key is derived:
* `options.maxKdfIterations` is not applied, an RFC 7292 MAC count above
* {@linkcode Number.MAX_SAFE_INTEGER} is `'malformed'`, and `verification` is
* `'unchecked'`. For the throwing form use {@linkcode parsePkcs12MacDataOrThrow}.
*/
async function parsePkcs12MacData(e, t, n, r) {
	try {
		return successResult(await parsePkcs12MacDataOrThrow(e, t, n, r));
	} catch (e) {
		if (rethrowIfInvariant(e), isKdfIterationLimitError(e)) return failureResult("kdf_iterations_exceeded", e.message);
		if (isResultError(e)) {
			let t = j.find((t) => t === e.code);
			if (t !== void 0) return failureResult(t, e.error.message);
		}
		return decodeFailureResult(e, i, "Malformed MacData");
	}
}
function decodeMacIterations(e, n, r, i) {
	let a = decodeIntegerMagnitude(e, i);
	if (a.type === "safe") return a.value;
	throw r !== void 0 && chargeKdfBudget(n, 1e400), Error(`${i} too large for safe number (${e.length} bytes)`);
}
/** Derives an HMAC-SHA-256 key via the PKCS#12 KDF and signs the AuthenticatedSafe. */
async function computePkcs12Mac(e, t, n, r) {
	return await hmac(e, await derivePkcs12Key(t, n, r, 3, A.bytes), A.name);
}
/**
* PKCS#12 key derivation with SHA-256 (RFC 7292 Appendix B). `id` selects the purpose:
* 1 for key material, 2 for an IV, 3 for a MAC key.
*
* @throws {ResultError} with code `password_not_bmp_string` when the password contains a
* UTF-16 surrogate, U+FFFE or U+FFFF.
*/
async function derivePkcs12Key(e, t, n, r, i) {
	let { bytes: a, blockBytes: s } = A, c = new Uint8Array(s).fill(r), l = encodePkcs12Password(e), u = concatBytes([repeatToMultiple(t, s), repeatToMultiple(l, s)]), d = Math.ceil(i / a), f = new Uint8Array(d * a);
	for (let e = 0; e < d; e += 1) {
		let t = await digestSha256(concatBytes([c, u]));
		for (let e = 1; e < n; e += 1) t = await digestSha256(t);
		if (f.set(t, e * a), e + 1 === d) break;
		let r = repeatToLength(t, s);
		for (let e = 0; e < u.length; e += s) addBlockInPlace(u.subarray(e, e + s), r);
	}
	return f.slice(0, i);
}
/** SHA-256 hash via WebCrypto. */
async function digestSha256(e) {
	return new Uint8Array(await getCrypto().subtle.digest(A.name, toArrayBuffer(e)));
}
/** Encodes a password as a null-terminated BMPString, two big-endian bytes per character (RFC 7292 B.1). */
function encodePkcs12Password(e) {
	let t = new Uint8Array((e.length + 1) * 2);
	for (let n = 0; n < e.length; n += 1) {
		let r = e.charCodeAt(n);
		r >= 55296 && r <= 57343 && throwPkcs12MacError("password_not_bmp_string", `PKCS#12 password is not a BMPString: UTF-16 surrogate 0x${r.toString(16)} at index ${n}`), r >= 65534 && throwPkcs12MacError("password_not_bmp_string", `PKCS#12 password is not a BMPString: U+${r.toString(16).toUpperCase()} at index ${n}`), t[n * 2] = r >> 8, t[n * 2 + 1] = r & 255;
	}
	return t;
}
/** Repeats `bytes` to the nearest multiple of `size`. */
function repeatToMultiple(e, t) {
	return e.length === 0 ? /* @__PURE__ */ new Uint8Array() : repeatToLength(e, t * Math.ceil(e.length / t));
}
/** Cyclically repeats `bytes` to fill exactly `length` bytes. */
function repeatToLength(e, t) {
	let n = new Uint8Array(t);
	for (let r = 0; r < t; r += 1) n[r] = e[r % e.length] ?? 0;
	return n;
}
/** Big-endian add-with-carry of `addend` into `block`, modifying `block` in place. */
function addBlockInPlace(e, t) {
	let n = 1;
	for (let r = e.length - 1; r >= 0; --r) {
		let i = (e[r] ?? 0) + (t[r] ?? 0) + n;
		e[r] = i & 255, n = i >> 8;
	}
}
// ../../dist/pkcs/pkcs12/pfx.js
/**
* PKCS#12/PFX container creation and parsing.
*
* Builds and decodes PFX archives containing certificate bags, private-key bags,
* optional PBES2 encryption, and PKCS#12 MAC integrity verification.
*
* @module
*/
/**
* Builds a PKCS#12/PFX archive containing certificates and/or private keys.
*
* When `encryption` is provided, the key-bag ContentInfo is PBES2-encrypted.
* When `mac` is provided, a PKCS#12 MAC integrity block is appended.
*
* Returns a {@linkcode CreatePfxResult}: the container material on success, or a
* typed `invalid_certificate` failure when a certificate source is not a single
* PEM/DER certificate.
*
* When `mac` is provided, `mac.type` selects the RFC 7292 MAC (the default) or
* RFC 9879 PBMAC1.
*
* @throws {ResultError} with a {@linkcode CreatePkcs12MacDataErrorCode} when `mac.iterations`
* is out of range or `mac.password` cannot be encoded for the selected MAC, and with
* {@linkcode PfxEncoderErrorCode} `invalid_friendly_name` when a bag `friendlyName` is not a
* BMPString of 1 to 255 characters.
*
* @example
* ```ts
* import { createPfx, unwrap } from 'micro509';
*
* const result = await createPfx({
*   certificates: [{ certificate: certPem }],
*   privateKeys: [{ privateKey: keyPair.privateKey }],
*   encryption: { password: 's3cret' },
*   mac: { password: 's3cret' },
* });
* if (result.ok) {
*   const pfx = result.value; // pfx.der, pfx.pem, pfx.base64
* }
* // or, when inputs are already validated: const pfx = unwrap(result);
* ```
*/
async function createPfx(e) {
	let t = [], n = [];
	for (let n of e.certificates ?? []) {
		let e;
		try {
			e = normalizeCertificate(n.certificate);
		} catch {
			return pfxCreationFailure("invalid_certificate", "Each PFX certificate source must be a single PEM or DER certificate");
		}
		t.push(createCertificateBag(e, n.attributes));
	}
	for (let t of e.privateKeys ?? []) n.push(createPrivateKeyBag(await normalizePrivateKey(t.privateKey), t.attributes));
	let r = [];
	if (t.length > 0 && r.push(createDataContentInfo(sequence(t))), n.length > 0) {
		let t = sequence(n);
		r.push(e.encryption === void 0 ? createDataContentInfo(t) : await createEncryptedDataContentInfo(t, e.encryption));
	}
	let i = sequence(r), a = e.mac === void 0 ? void 0 : await createPkcs12MacData(i, e.mac), o = sequence([
		integerFromNumber(3),
		createDataContentInfo(i),
		...a === void 0 ? [] : [a.der]
	]);
	return {
		ok: !0,
		value: {
			der: o,
			pem: pemEncode("PKCS12", o),
			base64: base64Encode(o)
		}
	};
}
/** Shorthand for constructing a PFX creation failure result. */
function pfxCreationFailure(e, t) {
	return failureResult(e, t);
}
/**
* Decodes a BER- or DER-encoded PKCS#12/PFX container into its constituent bags.
*
* The PFX, AuthenticatedSafe and SafeContents layers accept BER: indefinite and
* non-minimal lengths and constructed OCTET STRINGs. The MAC is verified over the
* AuthenticatedSafe octets as received. Certificates and private keys inside the
* bags must be DER.
*
* Returns a result union — check `ok` before accessing `value`.
* Encrypted containers require `options.password`. MAC verification uses
* `options.macPassword` (falls back to `options.password`).
*
* @example
* ```ts
* import { parsePfxDer } from 'micro509';
*
* const result = await parsePfxDer(pfxBytes, { password: 's3cret' });
* if (result.ok) {
*   console.log(result.value.certificates.length);
* }
* ```
*/
async function parsePfxDer(e, t) {
	return await parsePfxDerWithBudget(e, t, createKdfBudget(t));
}
async function parsePfxDerWithBudget(t, i, s) {
	try {
		let c = berSequenceChildren(readBerRoot(t));
		if (c.length < 2 || c.length > 3) return pfxFailure("malformed", "Malformed PFX structure");
		let l = c[0], u = c[1];
		if (l === void 0 || u === void 0) return pfxFailure("malformed", "Malformed PFX structure");
		if (decodeIntegerNumber(berPrimitiveContent(t, l, 2)) !== 3) return pfxFailure("malformed", "Unsupported PFX version");
		let d = extractContentInfoData(t, u), f = c[2], p;
		if (f !== void 0) {
			let e = await verifyPfxMacData(berToDefiniteLength(t, f), d, i);
			if (e.error !== void 0) return e.error;
			p = e.macData;
		}
		let m = [];
		for (let e of berSequenceChildren(readBerRoot(d))) {
			let t = await extractSafeContents(d, e, i, s);
			if (t.error !== void 0) return t.error;
			let n = t.data;
			for (let e of berSequenceChildren(t.root)) m.push(parseSafeBag(n, e));
		}
		return {
			ok: !0,
			value: {
				bags: m,
				certificates: m.flatMap((e) => e.kind === "certificate" ? [e.certificate] : []),
				privateKeys: m.flatMap((e) => e.kind === "privateKey" ? [e.pkcs8Der] : []),
				...p === void 0 ? {} : { macData: p }
			}
		};
	} catch (e) {
		rethrowIfInvariant(e);
		let t = decodeRefusalOf(e, n);
		return t === void 0 ? pfxFailure("malformed", "Malformed PFX structure") : pfxFailure(t.code, t.message);
	}
}
/**
* Decodes a PEM-armored PKCS#12/PFX container. Expects exactly one `PKCS12` block.
*
* Delegates to {@linkcode parsePfxDer} after PEM decoding.
*
* @example
* ```ts
* import { parsePfxPem } from 'micro509';
*
* const result = await parsePfxPem(pfxPemString, { password: 's3cret' });
* if (result.ok) {
*   console.log(result.value.privateKeys.length);
* }
* ```
*/
async function parsePfxPem(e, t) {
	let n = createKdfBudget(t), r;
	try {
		let t = splitPemBlocksOrThrow(e).filter((e) => e.label === "PKCS12"), n = t[0];
		if (n === void 0 || t.length !== 1) return pfxFailure("malformed", "Expected exactly one PKCS12 PEM block");
		r = n.bytes;
	} catch {
		return pfxFailure("malformed", "Expected exactly one PKCS12 PEM block");
	}
	return await parsePfxDerWithBudget(r, t, n);
}
/** Shorthand for constructing a PFX parse failure result. */
function pfxFailure(e, t) {
	return failureResult(e, t);
}
/** Unwraps a `data` ContentInfo to its inner OCTET STRING payload. */
function extractContentInfoData(e, t$6) {
	let { oid: n, content: r } = readContentInfo(e, t$6);
	if (n !== t.pkcs7Data) throw Error("Only passwordless data ContentInfo is supported");
	return extractContextOctetString(e, r);
}
function readContentInfo(e, i) {
	let a = berSequenceChildren(i), o = a[0], s = a[1];
	if (o === void 0 || s === void 0 || a.length !== 2) throw Error("Malformed ContentInfo");
	return {
		oid: decodeObjectIdentifier(berPrimitiveContent(e, o, 6)),
		content: s
	};
}
/** Extracts SafeContents bytes from a ContentInfo, decrypting if EncryptedData. */
async function extractSafeContents(e, t$7, n, i$2) {
	let a, l;
	try {
		({oid: a, content: l} = readContentInfo(e, t$7));
	} catch (e) {
		rethrowIfInvariant(e);
		let t = decodeRefusalOf(e, i);
		return { error: t === void 0 ? pfxFailure("malformed", "Malformed ContentInfo") : pfxFailure(t.code, t.message) };
	}
	if (a === t.pkcs7Data) {
		let t = extractContextOctetString(e, l);
		return {
			data: t,
			root: readBerRoot(t)
		};
	}
	if (a !== t.pkcs7EncryptedData) return { error: pfxFailure("malformed", "Unsupported PFX ContentInfo type") };
	if (n?.password === void 0) return { error: pfxFailure("password_required", "Password required for encrypted PFX content") };
	let u = extractContextChild(l), d;
	try {
		d = await decryptEncryptedData(e, u, n.password, i$2);
	} catch (e) {
		if (rethrowIfInvariant(e), isResultError(e) && e.code === "provider_failure") return { error: pfxFailure("provider_failure", e.error.message) };
		if (isWrongPasswordError(e)) return { error: pfxFailure("invalid_password", "Invalid PFX password or encrypted content") };
		if (isKdfIterationLimitError(e)) return { error: pfxFailure("kdf_iterations_exceeded", e.message) };
		let t = decodeRefusalOf(e, i);
		return { error: t === void 0 ? pfxFailure("malformed", "Malformed PFX encrypted content") : pfxFailure(t.code, t.message) };
	}
	try {
		let e = readBerRoot(d);
		return berSequenceChildren(e), {
			data: d,
			root: e
		};
	} catch (e) {
		rethrowIfInvariant(e);
		let t = decodeRefusalOf(e, i);
		return t === void 0 ? { error: pfxFailure("invalid_password", "Invalid PFX password or encrypted content") } : { error: pfxFailure(t.code, t.message) };
	}
}
/** Wraps raw bytes in a `pkcs7-data` ContentInfo SEQUENCE. */
function createDataContentInfo(e) {
	return sequence([objectIdentifier(t.pkcs7Data), explicitContext(0, octetString(e))]);
}
/** PBES2-encrypts data and wraps it in a `pkcs7-encryptedData` ContentInfo. */
async function createEncryptedDataContentInfo(e, t$8) {
	let n = await encryptPbes2(e, t$8), r = sequence([integerFromNumber(0), sequence([
		objectIdentifier(t.pkcs7Data),
		n.algorithmIdentifierDer,
		tlv(128, n.encryptedData)
	])]);
	return sequence([objectIdentifier(t.pkcs7EncryptedData), explicitContext(0, r)]);
}
/** Exports a `CryptoKey` to PKCS#8 DER, or passes raw bytes through. */
function normalizePrivateKey(e) {
	return e instanceof CryptoKey ? exportPkcs8Der(e) : Promise.resolve(new Uint8Array(e));
}
/** Extracts DER bytes from a PEM string, or passes raw DER through. */
function normalizeCertificate(e) {
	if (typeof e == "string") {
		let t = splitPemBlocksOrThrow(e).find((e) => e.label === "CERTIFICATE");
		if (t === void 0) throw Error("Certificate PEM required");
		return new Uint8Array(t.bytes);
	}
	return e instanceof Uint8Array ? new Uint8Array(e) : new Uint8Array(e.der);
}
/** Parses the MacData block and verifies it against the AuthenticatedSafe when a password is given. */
async function verifyPfxMacData(e, t, n) {
	let r = await parsePkcs12MacData(e, t, n?.macPassword ?? n?.password, n);
	return r.ok ? r.value.verification === "invalid" ? { error: pfxFailure("invalid_password", "Invalid PFX MAC password or corrupted content") } : { macData: r.value } : { error: r.code === "malformed" ? pfxFailure("malformed", "Malformed PFX MacData") : pfxFailure(r.code, r.message) };
}
/** Decrypts a PKCS#7 EncryptedData structure using PBES2 with the given password. */
function decryptEncryptedData(t, o, s, c) {
	let l = berSequenceChildren(o), u = l[0], d = l[1];
	if (l.length !== 2 || u === void 0 || d === void 0 || decodeIntegerNumber(berPrimitiveContent(t, u, 2)) !== 0) throw Error("Malformed EncryptedData");
	let f = berSequenceChildren(d), p = f[0], m = f[1], h = f[2];
	if (p === void 0 || m === void 0 || h === void 0 || f.length !== 3) throw Error("Malformed EncryptedContentInfo");
	return berPrimitiveContent(t, p, 6), decryptPbes2(berToDefiniteLength(t, m), berStringContent(t, h, 128, 4), s, c);
}
// ../../dist/pkcs/cms/attributes.js
/**
* RFC 5652 signed attributes and the exact bytes covered by a signature.
*
* @module
*/
/**
* Builds CMS signed attributes (contentType + messageDigest) in two forms:
* `setForSigning` (SET OF, tag 0x31) is what the signature covers per RFC 5652
* Section 5.4; `implicitForEmit` (IMPLICIT [0], tag 0xa0) is what goes in the
* SignerInfo. The two differ only in the leading tag byte.
*/
function buildSignedAttributes(e, t$5) {
	let n = setOf([sequence([objectIdentifier(t.cmsContentType), setOf([objectIdentifier(e)])]), sequence([objectIdentifier(t.cmsMessageDigest), setOf([octetString(t$5)])])]), r = new Uint8Array(n);
	return r[0] = 160, {
		setForSigning: n,
		implicitForEmit: r
	};
}
/** Maps a digest algorithm OID to the WebCrypto hash name. */
function digestAlgorithmHash(e) {
	let t = digestByOid(e);
	if (t === void 0 || t.name === "SHA-1") throw Error(`Unsupported digest algorithm OID: ${e}`);
	return t.name;
}
/** Parses required signed attributes and enforces uniqueness + exact-one-value shape. */
function parseSignedAttributeRequirements(t) {
	let n = readElement(t);
	if (n.tag !== 160) throw Error("signedAttrs must use IMPLICIT [0] tag");
	let r = {};
	for (let i of childrenOf(t, n)) parseSignedAttributeRequirement(t, i, r);
	if (r.messageDigest === void 0) throw Error("Missing messageDigest attribute in signedAttrs");
	if (r.contentTypeOid === void 0) throw Error("Missing contentType attribute in signedAttrs");
	return {
		messageDigest: r.messageDigest,
		contentTypeOid: r.contentTypeOid
	};
}
function parseSignedAttributeRequirement(n, r, i) {
	let a = n.slice(r.start - r.headerLength, r.end), o = readSequenceChildren(a), s = o[0], l = o[1];
	if (s === void 0 || l === void 0 || o.length !== 2 || l.tag !== 49) throw Error("Malformed signedAttrs attribute");
	let u = decodeObjectIdentifier(s.value), f = childrenOf(a, l);
	u === t.cmsMessageDigest && (i.messageDigest = parseUniqueSignedAttributeOctetString(i.messageDigest, f, "messageDigest")), u === t.cmsContentType && (i.contentTypeOid = parseUniqueSignedAttributeOid(i.contentTypeOid, f, "contentType"));
}
function parseUniqueSignedAttributeOctetString(e, t, r) {
	if (e !== void 0 || t.length !== 1) throw Error(`${r} attribute must appear exactly once with one value`);
	let i = requireElement(t[0], `${r} attribute value`);
	if (i.tag !== 4) throw Error(`${r} attribute value must use OCTET STRING`);
	return i.value;
}
function parseUniqueSignedAttributeOid(e, r, i) {
	if (e !== void 0 || r.length !== 1) throw Error(`${i} attribute must appear exactly once with one value`);
	let a = requireElement(r[0], `${i} attribute value`);
	if (a.tag !== 6) throw Error(`${i} attribute value must use OBJECT IDENTIFIER`);
	return decodeObjectIdentifier(a.value);
}
/** Replaces the IMPLICIT [0] tag (0xa0) with SET OF (0x31) per RFC 5652 Section 5.4. */
function retagSignedAttrsAsSet(e) {
	let t = new Uint8Array(e);
	return t[0] = 49, t;
}
/**
* Check the required attributes against the content. The signature covers
* the received attribute encoding with only its outer tag changed to SET.
*/
async function signedAttributeBytesForVerification(e, t, n$5, a) {
	let o;
	try {
		o = parseSignedAttributeRequirements(e);
	} catch (e) {
		rethrowIfInvariant(e);
		let t = decodeRefusalOf(e, n);
		return t === void 0 ? failureResult("malformed", "Malformed signedAttrs in SignedData") : failureResult(t.code, t.message);
	}
	if (o.contentTypeOid !== a) return failureResult("malformed", "SignedData contentType attribute does not match");
	let s;
	try {
		let e = digestAlgorithmHash(t);
		s = new Uint8Array(await getCrypto().subtle.digest(e, toArrayBuffer(n$5)));
	} catch {
		return failureResult("malformed", "Unsupported digest algorithm in SignedData");
	}
	if (!equalDigestBytes(s, o.messageDigest)) return failureResult("message_digest_mismatch", "Content digest does not match messageDigest attribute");
	try {
		return {
			ok: !0,
			value: retagSignedAttrsAsSet(e)
		};
	} catch {
		return failureResult("malformed", "Malformed signedAttrs in SignedData");
	}
}
// ../../dist/pkcs/cms/create.js
/**
* Create PKCS#7 certificate bags and CMS SignedData.
*
* @module
*/
/**
* Creates a degenerate PKCS#7 SignedData structure containing only
* certificates (no signers), returning DER, PEM, and base64 forms, or a
* typed `invalid_certificate` failure when a certificate source is not
* valid PEM/DER.
*/
function createPkcs7CertBag(e) {
	let t$3;
	try {
		t$3 = e.flatMap(normalizeCertificateSource);
		for (let e of t$3) parseCertificateDerOrThrow(e);
	} catch (e) {
		let t = decodeRefusalOf(e, n);
		return t === void 0 ? createCertBagFailure("invalid_certificate", "Each PKCS#7 certificate source must be valid PEM or DER") : createCertBagFailure(t.code, t.message);
	}
	let n$3 = sequence([
		integerFromNumber(1),
		setOf([]),
		sequence([objectIdentifier(t.pkcs7Data)]),
		encodeCertificateSet(t$3),
		setOf([])
	]), a = sequence([objectIdentifier(t.pkcs7SignedData), explicitContext(0, n$3)]);
	return {
		ok: !0,
		value: {
			der: a,
			pem: pemEncode("PKCS7", a),
			base64: base64Encode(a)
		}
	};
}
/**
* Creates a PKCS#7/CMS SignedData with one or more signers over `content`.
*
* Each signer uses the RFC 5652 Section 5.4 signed-attributes flow: the
* signature covers a `SET OF` authenticated attributes carrying `contentType`
* and `messageDigest` (the digest of the encapsulated content). By default the
* content is embedded (attached signature), so the result verifies with
* {@linkcode verifyPkcs7SignedData} without any external data. With
* `detached: true` the `eContent` is omitted (RFC 5652 Section 5.2) and the
* verifier must supply the content externally.
*
* The content digest is derived from each signer's key (P-256/RSA-SHA256 →
* SHA-256, P-384 → SHA-384, P-521 → SHA-512, Ed25519 → SHA-512 per RFC 8419).
*
* Returns a {@linkcode CreatePkcs7SignedDataResult}: DER, PEM, and base64
* forms on success, or a typed failure for caller-correctable input (no
* signers, a signer source that is not exactly one certificate, a signer
* certificate whose public key cannot verify the signer key's algorithm, or an
* unsupported signer key).
*/
async function createPkcs7SignedData(e) {
	if (e.signers.length === 0) return createPkcs7Failure("no_signers", "createPkcs7SignedData requires at least one signer");
	let t$4 = e.encapsulatedContentTypeOid ?? t.pkcs7Data, a = new Uint8Array(e.content), f = [], p = /* @__PURE__ */ new Set(), addCertificate = (e) => {
		let t = toHex(e);
		p.has(t) || (p.add(t), f.push(e));
	}, m = /* @__PURE__ */ new Set(), h = [];
	for (let n of e.signers) {
		let e = await buildPkcs7SignerInfo(n, a, t$4);
		if (!e.ok) return e;
		addCertificate(e.certificateDer), m.add(e.digestOid), h.push(e.signerInfoDer);
	}
	for (let t of e.additionalCertificates ?? []) try {
		for (let e of normalizeCertificateSource(t)) parseCertificateDerOrThrow(e), addCertificate(e);
	} catch (e) {
		let t = decodeRefusalOf(e, n);
		return t === void 0 ? createPkcs7Failure("invalid_certificate", "Each additional PKCS#7 certificate source must be valid PEM or DER") : createPkcs7Failure(t.code, t.message);
	}
	let g = t$4 === t.pkcs7Data ? 1 : 3, _ = sequence([
		integerFromNumber(g),
		setOf([...m].map((e) => sequence([objectIdentifier(e)]))),
		e.detached === !0 ? sequence([objectIdentifier(t$4)]) : sequence([objectIdentifier(t$4), explicitContext(0, octetString(a))]),
		encodeCertificateSet(f),
		setOf(h)
	]), v = sequence([objectIdentifier(t.pkcs7SignedData), explicitContext(0, _)]);
	return {
		ok: !0,
		value: {
			der: v,
			pem: pemEncode(g === 1 ? "PKCS7" : "CMS", v),
			base64: base64Encode(v)
		}
	};
}
/**
* Builds one signer's SignerInfo over `content` (RFC 5652 Section 5.4
* signed-attributes flow). Every throwing step here reacts to
* caller-correctable input — malformed PEM/DER, unsupported key — so each is
* mapped to a typed failure rather than rejecting the public Promise.
*/
async function buildPkcs7SignerInfo(n$4, i, u) {
	let d;
	try {
		d = normalizeCertificateSource(n$4.certificate);
	} catch {
		return createPkcs7Failure("invalid_signer_certificate", "Each PKCS#7 signer certificate source must be valid PEM or DER");
	}
	let y = d[0];
	if (y === void 0 || d.length !== 1) return createPkcs7Failure("invalid_signer_certificate", "Each PKCS#7 signer must provide exactly one certificate");
	let b;
	try {
		b = parseCertificateDerOrThrow(y);
	} catch (e) {
		let t = decodeRefusalOf(e, n);
		return t === void 0 ? createPkcs7Failure("invalid_signer_certificate", "Each PKCS#7 signer certificate must be a parseable X.509 certificate") : createPkcs7Failure(t.code, t.message);
	}
	let x;
	try {
		x = getSignatureAlgorithm(n$4.privateKey, n$4.signature);
	} catch {
		return createPkcs7Failure("unsupported_signer_key", "Unsupported signer key or signature profile");
	}
	if (!getVerifySignatureConfigResult(x.algorithmOid, x.parameters, b.publicKeyAlgorithmOid, b.publicKeyParametersOid, "signer").ok) return createPkcs7Failure("signer_certificate_key_mismatch", "Each PKCS#7 signer certificate must carry a public key that verifies the signer key algorithm");
	let w = x.algorithmOid === n$1.oid ? "SHA-512" : x.hash;
	if (w === void 0) return createPkcs7Failure("unsupported_signer_key", "Unsupported signer key algorithm for content digest");
	let E = i$1[w], { setForSigning: O, implicitForEmit: k } = buildSignedAttributes(u, new Uint8Array(await getCrypto().subtle.digest(E.name, toArrayBuffer(i)))), A;
	try {
		A = await signBytes(n$4.privateKey, x, O);
	} catch {
		return createPkcs7Failure("unsupported_signer_key", "Signer key could not produce a PKCS#7 signature");
	}
	return {
		ok: !0,
		signerInfoDer: sequence([
			integerFromNumber(1),
			sequence([hexToBytes(b.issuer.derHex), integer(hexToBytes(b.serialNumberHex))]),
			sequence([objectIdentifier(E.oid)]),
			k,
			encodeAlgorithmIdentifier(x),
			octetString(A)
		]),
		digestOid: E.oid,
		certificateDer: y
	};
}
/** RFC 5652 certificates [0] IMPLICIT CertificateSet keeps the DER SET OF ordering. */
function encodeCertificateSet(e) {
	let t = new Uint8Array(setOf(e));
	return t[0] = 160, t;
}
/** Shorthand for constructing a PKCS#7 certificate bag creation failure result. */
function createCertBagFailure(e, t) {
	return failureResult(e, t);
}
/** Shorthand for constructing a PKCS#7 SignedData creation failure result. */
function createPkcs7Failure(e, t) {
	return failureResult(e, t);
}
/** Converts PEM text to an array of DER certificate blobs, or wraps raw DER. */
function normalizeCertificateSource(e) {
	if (typeof e == "string") {
		let t = splitPemBlocksOrThrow(e).filter((e) => e.label === "CERTIFICATE").map((e) => new Uint8Array(e.bytes));
		if (t.length === 0) throw Error("Certificate PEM required");
		return t;
	}
	return e instanceof Uint8Array ? [new Uint8Array(e)] : [new Uint8Array(e.der)];
}
// ../../dist/pkcs/cms/read.js
/**
* Read PKCS#7/CMS SignedData and preserve every CertificateChoices alternative.
*
* @module
*/
/** RFC 7468 Section 8 armors an RFC 2315 ContentInfo; Section 9 armors an RFC 5652 one. */
const C = ["PKCS7", "CMS"];
/** Parses a DER-encoded PKCS#7 cert bag, returning the contained certificates. */
function parsePkcs7CertBagDer(e) {
	let t = parsePkcs7SignedDataDer(e);
	return t.ok ? {
		ok: !0,
		value: x509CertificatesOf(t.value.certificateChoices)
	} : t;
}
/** The DER of the single `PKCS7` or `CMS` block in `pem`, or a typed failure. */
function contentInfoPemBytes(e) {
	try {
		let t = splitPemBlocksOrThrow(e).filter((e) => C.some((t) => t === e.label)), n = t[0];
		return n === void 0 || t.length !== 1 ? pkcs7Failure("malformed", "Expected exactly one PKCS7 or CMS PEM block") : {
			ok: !0,
			bytes: n.bytes
		};
	} catch {
		return pkcs7Failure("malformed", "Expected exactly one PKCS7 or CMS PEM block");
	}
}
/** Parses a PEM-armored PKCS#7/CMS cert bag. Expects exactly one `PKCS7` or `CMS` PEM block. */
function parsePkcs7CertBagPem(e) {
	let t = contentInfoPemBytes(e);
	return t.ok ? parsePkcs7CertBagDer(t.bytes) : t;
}
/** Decodes a DER-encoded PKCS#7 ContentInfo expecting `signedData` content type. */
function parsePkcs7SignedDataDer(e) {
	try {
		let t$2 = readSequenceChildren(e, { maxDepth: 64 }), n = t$2[0], o = t$2[1];
		if (n === void 0 || t$2.length > 2 || n.tag !== 6) return pkcs7Failure("malformed", "Malformed PKCS#7 content info");
		let s = o?.tag === 160 ? childrenOf(e, o) : [];
		if (o !== void 0 && s.length !== 1) return pkcs7Failure("malformed", "Malformed PKCS#7 content info");
		let c = decodeObjectIdentifier(n.value);
		if (c !== t.pkcs7SignedData) return pkcs7Failure("not_signed_data", "PKCS#7 content is not signedData");
		let l = s[0];
		if (l === void 0) return pkcs7Failure("malformed", "PKCS#7 signedData content info carries no content");
		let u = childrenOf(e, l), m = u[0], h = u[1], g = u[2], _ = u.slice(3), v = _[_.length - 1], y = parseSignedDataOptionalFields(_.slice(0, -1));
		if (!y.ok) return y;
		if (m === void 0 || h === void 0 || g === void 0 || v === void 0 || v.tag !== 49) return pkcs7Failure("malformed", "Malformed SignedData");
		let b = e.slice(g.start - g.headerLength, g.end), x = readSequenceChildren(b), S = x[0], C = x[1], w = parseDigestAlgorithms(e, h);
		return S === void 0 || x.length > 2 || S.tag !== 6 ? pkcs7Failure("malformed", "Malformed EncapsulatedContentInfo") : {
			ok: !0,
			value: {
				der: new Uint8Array(e),
				contentTypeOid: c,
				version: decodeIntegerNumber(m.value),
				digestAlgorithmOids: w,
				digestAlgorithmNames: w.map((e) => describeHashAlgorithm(e)),
				encapsulatedContentTypeOid: decodeObjectIdentifier(S.value),
				...C === void 0 ? {} : { encapsulatedContent: extractEncapsulatedContent(b, C) },
				certificateChoices: parseCertificateSet(e, y.value.certificates),
				signerInfos: parseSignerInfos(e, v)
			}
		};
	} catch (e) {
		rethrowIfInvariant(e);
		let t = decodeRefusalOf(e, n);
		return t === void 0 ? pkcs7Failure("malformed", "Malformed PKCS#7 structure") : pkcs7Failure(t.code, t.message);
	}
}
function parseSignedDataOptionalFields(e) {
	let t, n;
	for (let r of e) if (r.tag === 160) {
		if (n !== void 0) return pkcs7Failure("malformed", "SignedData certificates field must precede CRLs field");
		if (t !== void 0) return pkcs7Failure("malformed", "SignedData certificates field must not repeat");
		t = r;
	} else if (r.tag === 161) {
		if (n !== void 0) return pkcs7Failure("malformed", "SignedData CRLs field must not repeat");
		n = r;
	} else return pkcs7Failure("malformed", "Malformed SignedData optional field");
	return {
		ok: !0,
		value: {
			...t === void 0 ? {} : { certificates: t },
			...n === void 0 ? {} : { crls: n }
		}
	};
}
/** Decodes a PEM-armored PKCS#7/CMS SignedData. Expects exactly one `PKCS7` or `CMS` PEM block. */
function parsePkcs7SignedDataPem(e) {
	let t = contentInfoPemBytes(e);
	return t.ok ? parsePkcs7SignedDataDer(t.bytes) : t;
}
/** Shorthand for constructing a PKCS#7 parse failure result. */
function pkcs7Failure(e, t) {
	return failureResult(e, t);
}
/** The X.509 subset of a decoded CertificateSet. */
function x509CertificatesOf(e) {
	return e.flatMap((e) => e.type === "certificate" ? [e.certificate] : []);
}
/**
* `otherCertFormat` from an `other [3] IMPLICIT OtherCertificateFormat` entry.
*
* The IMPLICIT tag replaces the SEQUENCE tag, so the OID and the `ANY DEFINED BY`
* value are direct children of the `[3]` element.
*/
function parseOtherCertificateFormatOid(e, t) {
	let n = requireElement(childrenOf(e, t)[0], "otherCertFormat");
	if (n.tag !== 6) throw Error("otherCertFormat must be an OBJECT IDENTIFIER");
	return decodeObjectIdentifier(n.value);
}
/** Decodes one RFC 5652 §10.2.2 CertificateChoices alternative. */
function parseCertificateChoice(e, t, n) {
	switch (t.tag) {
		case 48: return {
			type: "certificate",
			certificate: parseCertificateDerOrThrow(n)
		};
		case 160: return {
			type: "extendedCertificate",
			der: n
		};
		case 161: return {
			type: "attributeCertificateV1",
			der: n
		};
		case 162: return {
			type: "attributeCertificateV2",
			der: n
		};
		case 163: return {
			type: "other",
			formatOid: parseOtherCertificateFormatOid(e, t),
			der: n
		};
		default: throw Error(`Unsupported CertificateChoices tag: ${t.tag}`);
	}
}
/**
* Parses the IMPLICIT [0] certificate set from a SignedData structure as
* RFC 5652 §10.2.3 `CertificateSet ::= SET OF CertificateChoices`.
*/
function parseCertificateSet(e, t) {
	return t === void 0 || t.tag !== 160 ? [] : childrenOf(e, t).map((t) => parseCertificateChoice(e, t, e.slice(t.start - t.headerLength, t.end)));
}
/** Extracts the list of digest algorithm OIDs from the digestAlgorithms SET. */
function parseDigestAlgorithms(t, n) {
	let i = [];
	if (n.tag !== 49) throw Error("digestAlgorithms must use SET");
	for (let a of childrenOf(t, n)) {
		if (a.tag !== 48) throw Error("digestAlgorithm must use AlgorithmIdentifier SEQUENCE");
		let n = t.slice(a.start - a.headerLength, a.end), r = readSequenceChildren(n);
		i.push(algorithmIdentifierFields(r, "digest AlgorithmIdentifier").oid);
	}
	return i;
}
/** Decodes the signerInfos SET OF from a SignedData structure. */
function parseSignerInfos(e, t) {
	return childrenOf(e, t).map((t) => parseSignerInfo(e, t));
}
function parseSignerInfo(e, r) {
	let a = e.slice(r.start - r.headerLength, r.end), o = readSequenceChildren(a), c = o[0], l = o[1], u = o[2], f = 3, h = o[f]?.tag === 160 ? o[f] : void 0;
	h !== void 0 && (f += 1);
	let g = o[f], _ = o[f + 1], v = o[f + 2];
	if (c === void 0 || l === void 0 || u === void 0 || g === void 0 || _ === void 0 || _.tag !== 4 || o.length > f + 3 || v !== void 0 && v.tag !== 161) throw Error("Malformed SignerInfo");
	let y = a.slice(u.start - u.headerLength, u.end), { oid: b } = decodeAlgorithmFields(readSequenceChildren(y), "digest algorithm OID"), x = a.slice(g.start - g.headerLength, g.end), { oid: S, parametersDer: C } = encodedAlgorithmIdentifier(x, decodeAlgorithmFields(readSequenceChildren(x), "signature algorithm OID")), w = C === void 0 ? void 0 : new Uint8Array(C);
	return {
		version: decodeIntegerNumber(c.value),
		signerIdentifier: parseSignerIdentifier(a.slice(l.start - l.headerLength, l.end)),
		digestAlgorithmOid: b,
		digestAlgorithmName: describeHashAlgorithm(b),
		signatureAlgorithmOid: S,
		signatureAlgorithmName: describeSignatureAlgorithm(S, w),
		...w === void 0 ? {} : { signatureAlgorithmParametersDer: w },
		signatureHex: toHex(_.value),
		signature: new Uint8Array(_.value),
		...h === void 0 ? { hasSignedAttrs: !1 } : {
			hasSignedAttrs: !0,
			signedAttrsDer: new Uint8Array(a.slice(h.start - h.headerLength, h.end))
		}
	};
}
/** Unwraps the OCTET STRING inside the EXPLICIT [0] encapsulated content. */
function extractEncapsulatedContent(e, t) {
	if (t.tag !== 160) throw Error("Unexpected encapsulated content tag");
	let n = readElement(e, t.start);
	if (n.tag !== 4) throw Error("Expected encapsulated OCTET STRING");
	if (n.end !== t.end) throw Error("Encapsulated content must hold exactly one element");
	return n.value;
}
/** Extracts issuer Name and serial number from an issuerAndSerialNumber SEQUENCE, or subjectKeyIdentifier from [0] IMPLICIT. */
function parseSignerIdentifier(e) {
	let t = readRootElement(e, { maxDepth: 64 });
	if (t.tag === 128) {
		if (t.value.length === 0) throw Error("SignerIdentifier subjectKeyIdentifier must not be empty");
		return {
			type: "subjectKeyIdentifier",
			subjectKeyIdentifier: toHex(t.value)
		};
	}
	if (t.tag === 48) {
		let t = readSequenceChildren(e), n = t[0], r = t[1];
		if (n === void 0 || r === void 0 || t.length !== 2) throw Error("SignerIdentifier issuerAndSerialNumber is malformed");
		if (n.tag !== 48) throw Error("SignerIdentifier issuer must use Name SEQUENCE");
		if (r.tag !== 2) throw Error("SignerIdentifier serialNumber must use INTEGER");
		return validateImplicitSerialNumberEncoding(r.value, "SignerIdentifier serialNumber"), {
			type: "issuerAndSerialNumber",
			issuer: readName(e, n, (e, t) => readIssuerAttribute(e, t, "signer issuer attribute")),
			serialNumberHex: toHex(r.value)
		};
	}
	throw Error(`Unsupported SignerIdentifier tag: ${String(t.tag)}`);
}
// ../../dist/pkcs/cms/signers.js
/**
* Resolve a CMS signer certificate and verify the SignerInfo signature.
*
* @module
*/
/** Resolves and verifies one signer entry in a parsed PKCS#7 SignedData value. */
async function verifyPkcs7SignerInfo(a, o, s, c, l) {
	let u = o.find((e) => signerIdentifierMatches(e, a));
	if (u === void 0) return failureResult("signer_not_found", "Signer certificate not found in SignedData certificates");
	let d = s;
	if (a.hasSignedAttrs) {
		let e = await signedAttributeBytesForVerification(a.signedAttrsDer, a.digestAlgorithmOid, s, c);
		if (!e.ok) return e;
		d = e.value;
	}
	try {
		let t = await verifySignedDataDetailed(a.signatureAlgorithmOid, a.signatureAlgorithmParametersDer, u.publicKeyAlgorithmOid, u.publicKeyParametersOid, u.subjectPublicKeyInfoDer, a.signature, 0, d, l);
		return t.ok ? t.valid ? {
			ok: !0,
			value: {
				signerInfo: a,
				certificate: u
			}
		} : failureResult("signature_invalid", a.hasSignedAttrs ? "SignedData signature over signedAttrs does not verify" : "SignedData signature does not verify") : t.code === "verification_error" ? failureResult("malformed", "SignedData signature verification failed") : failureResult("malformed", "Unsupported signature algorithm in SignedData");
	} catch (e) {
		let n$2 = decodeRefusalOf(e, n);
		return n$2 === void 0 ? failureResult("malformed", "Unsupported signature algorithm in SignedData") : failureResult(n$2.code, n$2.message);
	}
}
function signerIdentifierMatches(e, t) {
	let n = t.signerIdentifier;
	return n.type === "issuerAndSerialNumber" ? e.serialNumberHex === n.serialNumberHex && compareDistinguishedNames(e.issuer, n.issuer) : e.subjectKeyIdentifier === n.subjectKeyIdentifier;
}
// ../../dist/pkcs/cms/verify.js
/**
* CMS content and attribute policy and verification of all signers.
*
* @module
*/
/**
* Verifies all signer signatures in a PKCS#7 SignedData structure.
*
* Accepts PEM text, raw DER, or an already-parsed {@linkcode ParsedPkcs7SignedData}.
* For each signer, locates the matching certificate in the embedded set and
* verifies the signature (including signed-attribute digest checks per RFC 5652 Section 5.4).
* Defaults to id-data and requires signed attributes on every signer. Select
* `expectedContentTypeOid` from the application's protocol, not the input envelope.
* Legacy bare id-data signatures require `signedAttributes: 'allowed'` or 'forbidden'.
* Non-id-data always requires attributes (RFC 5652 §5.3).
*
* For a detached SignedData (absent `eContent`), pass the externally-held
* content via `options.content`; without it, verification fails with the
* typed `detached_content_required` code. When the SignedData embeds its own
* content, that embedded content is verified and `options.content` is ignored.
*
* @example
* ```ts
* import { verifyPkcs7SignedData } from 'micro509';
*
* const result = await verifyPkcs7SignedData(pkcs7Pem);
* if (result.ok) {
*   for (const { signerInfo, certificate } of result.signers) {
*     console.log(signerInfo.digestAlgorithmOid, certificate.subject);
*   }
* }
*
* // Detached signature: supply the content externally
* const detached = await verifyPkcs7SignedData(cmsBlob, { content: signedBytes });
* ```
*/
async function verifyPkcs7SignedData(e, t$1 = {}) {
	let n = resolvePkcs7VerifyPolicy(t$1);
	if (!n.ok) return n;
	let { expectedContentTypeOid: i, signedAttributes: a, verification: o } = n, l = normalizePkcs7SignedDataForVerification(e);
	if (!l.ok) return l;
	let u = l.value, d = u.encapsulatedContent ?? (t$1.content === void 0 ? void 0 : new Uint8Array(t$1.content));
	if (d === void 0) return verifyPkcs7Failure("detached_content_required", "SignedData has no encapsulated content; supply the detached content via options.content");
	if (u.signerInfos.length === 0) return verifyPkcs7Failure("no_signers", "SignedData contains no signer information");
	if (u.encapsulatedContentTypeOid !== i) return verifyPkcs7Failure("content_type_mismatch", "Unexpected SignedData content type");
	for (let e of u.signerInfos) {
		if (!e.hasSignedAttrs && (a === "required" || u.encapsulatedContentTypeOid !== t.pkcs7Data)) return verifyPkcs7Failure("signed_attributes_required", "Signed attributes are required");
		if (e.hasSignedAttrs && a === "forbidden") return verifyPkcs7Failure("signed_attributes_forbidden", "Signed attributes are forbidden");
	}
	let f = [], p = x509CertificatesOf(u.certificateChoices);
	for (let e of u.signerInfos) {
		let t = await verifyPkcs7SignerInfo(e, p, d, u.encapsulatedContentTypeOid, o);
		if (!t.ok) return t;
		f.push(t.value);
	}
	return {
		ok: !0,
		value: u,
		signers: f
	};
}
/** Normalizes encoded or parsed SignedData into a freshly parsed verification input. */
function normalizePkcs7SignedDataForVerification(e) {
	return typeof e == "string" ? parsePkcs7SignedDataPem(e) : e instanceof Uint8Array ? parsePkcs7SignedDataDer(e) : hasReparseablePkcs7SignedData(e) ? parsePkcs7SignedDataDer(new Uint8Array(e.der)) : verifyPkcs7Failure("malformed", "SignedData parsed input is malformed");
}
/** Validates the caller policy in {@linkcode VerifyPkcs7SignedDataOptions}. */
function resolvePkcs7VerifyPolicy(a) {
	let o = a.signedAttributes ?? "required";
	if (![
		"required",
		"allowed",
		"forbidden"
	].includes(o)) return verifyPkcs7Failure("invalid_options", "Unknown signed-attribute policy");
	let s;
	try {
		s = decodeObjectIdentifier(readElement(objectIdentifier(a.expectedContentTypeOid ?? t.pkcs7Data)).value);
	} catch {
		return verifyPkcs7Failure("invalid_options", "Expected content type must be an OID");
	}
	try {
		let e = callerVerification(a.signatureVerifiers);
		return {
			ok: !0,
			expectedContentTypeOid: s,
			signedAttributes: o,
			verification: e
		};
	} catch (e) {
		if (e instanceof RangeError) return verifyPkcs7Failure("invalid_options", e.message);
		throw e;
	}
}
function verifyPkcs7Failure(e, t) {
	return failureResult(e, t);
}
function hasReparseablePkcs7SignedData(e) {
	return "der" in e && e.der instanceof Uint8Array;
}
export { parsePkcs7SignedDataPem as a, createPfx as c, createPkcs12MacData as d, parsePkcs12MacData as f, parsePkcs7SignedDataDer as i, parsePfxDer as l, parsePkcs7CertBagDer as n, createPkcs7CertBag as o, parsePkcs12MacDataOrThrow as p, parsePkcs7CertBagPem as r, createPkcs7SignedData as s, verifyPkcs7SignedData as t, parsePfxPem as u };
