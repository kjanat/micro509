import { i } from "./digests-a92bf516.js";
// ../../dist/internal/crypto/hash.js
/**
* Synchronous digest implementations for MD5 and SHA-1, used where WebCrypto's
* async API is impractical (e.g. `EVP_BytesToKey` key derivation, PKCS#12 MAC).
*
* @module
*/
/** Unsigned 32-bit left-rotate. */
function rotl(e, t) {
	return (e << t | e >>> 32 - t) >>> 0;
}
/**
* Merkle–Damgård padding: append 0x80, zero-pad to 56 mod 64,
* append original bit-length as 64-bit integer.
*/
function mdPad(e, t) {
	let n = BigInt(e.length) * 8n, r = new Uint8Array(Math.ceil((e.length + 1 + 8) / 64) * 64);
	return r.set(e), r[e.length] = 128, new DataView(r.buffer, r.byteOffset, r.byteLength).setBigUint64(r.length - 8, n, t), r;
}
/** Bounds-checked read from a readonly number table. */
function tbl(e, t) {
	let n = e[t];
	if (n === void 0) throw RangeError(`table index ${t}`);
	return n;
}
/** Bounds-checked read from a Uint32Array. */
function w32(e, t) {
	let n = e[t];
	if (n === void 0) throw RangeError(`word index ${t}`);
	return n;
}
/** Per-round left-rotate amounts for MD5 (RFC 1321 §3.4). */
const t = [
	7,
	12,
	17,
	22,
	7,
	12,
	17,
	22,
	7,
	12,
	17,
	22,
	7,
	12,
	17,
	22,
	5,
	9,
	14,
	20,
	5,
	9,
	14,
	20,
	5,
	9,
	14,
	20,
	5,
	9,
	14,
	20,
	4,
	11,
	16,
	23,
	4,
	11,
	16,
	23,
	4,
	11,
	16,
	23,
	4,
	11,
	16,
	23,
	6,
	10,
	15,
	21,
	6,
	10,
	15,
	21,
	6,
	10,
	15,
	21,
	6,
	10,
	15,
	21
];
const n = [
	0xd76aa478,
	0xe8c7b756,
	606105819,
	0xc1bdceee,
	0xf57c0faf,
	0x4787c62a,
	0xa8304613,
	0xfd469501,
	0x698098d8,
	0x8b44f7af,
	0xffff5bb1,
	0x895cd7be,
	0x6b901122,
	0xfd987193,
	0xa679438e,
	0x49b40821,
	0xf61e2562,
	0xc040b340,
	643717713,
	0xe9b6c7aa,
	0xd62f105d,
	38016083,
	0xd8a1e681,
	0xe7d3fbc8,
	568446438,
	0xc33707d6,
	0xf4d50d87,
	0x455a14ed,
	0xa9e3e905,
	0xfcefa3f8,
	0x676f02d9,
	0x8d2a4c8a,
	0xfffa3942,
	0x8771f681,
	0x6d9d6122,
	0xfde5380c,
	0xa4beea44,
	0x4bdecfa9,
	0xf6bb4b60,
	0xbebfbc70,
	681279174,
	0xeaa127fa,
	0xd4ef3085,
	76029189,
	0xd9d4d039,
	0xe6db99e5,
	530742520,
	0xc4ac5665,
	0xf4292244,
	0x432aff97,
	0xab9423a7,
	0xfc93a039,
	0x655b59c3,
	0x8f0ccc92,
	0xffeff47d,
	0x85845dd1,
	0x6fa87e4f,
	0xfe2ce6e0,
	0xa3014314,
	0x4e0811a1,
	0xf7537e82,
	0xbd3af235,
	718787259,
	0xeb86d391
];
/** Compute a 16-byte MD5 digest (RFC 1321). Used by `EVP_BytesToKey` key derivation. */
function md5(e) {
	let r = mdPad(e, !0), [i, a, o, s] = [
		0x67452301,
		0xefcdab89,
		0x98badcfe,
		271733878
	], c = /* @__PURE__ */ new Uint32Array(16);
	for (let e = 0; e < r.length; e += 64) {
		let l = new DataView(r.buffer, r.byteOffset + e, 64);
		for (let e = 0; e < 16; e++) c[e] = l.getUint32(e * 4, !0);
		let [u, d, f, p] = [
			i,
			a,
			o,
			s
		];
		for (let e = 0; e < 64; e++) {
			let r, i;
			e < 16 ? (r = (d & f | ~d & p) >>> 0, i = e) : e < 32 ? (r = (p & d | ~p & f) >>> 0, i = 5 * e + 1 & 15) : e < 48 ? (r = (d ^ f ^ p) >>> 0, i = 3 * e + 5 & 15) : (r = (f ^ (d | ~p)) >>> 0, i = 7 * e & 15), r = r + u + tbl(n, e) + w32(c, i) >>> 0;
			let a = p;
			p = f, f = d, d = d + rotl(r, tbl(t, e)) >>> 0, u = a;
		}
		i = i + u >>> 0, a = a + d >>> 0, o = o + f >>> 0, s = s + p >>> 0;
	}
	let l = /* @__PURE__ */ new Uint8Array(16), u = new DataView(l.buffer, l.byteOffset, l.byteLength);
	return u.setUint32(0, i, !0), u.setUint32(4, a, !0), u.setUint32(8, o, !0), u.setUint32(12, s, !0), l;
}
/** Compute a 20-byte SHA-1 digest (RFC 3174). Used by PKCS#12 MAC verification. */
function sha1(t) {
	let n = mdPad(t, !1), [r, i$1, a, o, s] = [
		0x67452301,
		0xefcdab89,
		0x98badcfe,
		271733878,
		0xc3d2e1f0
	], c = /* @__PURE__ */ new Uint32Array(80), l = new DataView(n.buffer, n.byteOffset, n.byteLength);
	for (let e = 0; e < n.length; e += 64) {
		for (let t = 0; t < 16; t++) c[t] = l.getUint32(e + t * 4, !1);
		for (let e = 16; e < 80; e++) c[e] = rotl(w32(c, e - 3) ^ w32(c, e - 8) ^ w32(c, e - 14) ^ w32(c, e - 16), 1);
		let [t, n, u, d, f] = [
			r,
			i$1,
			a,
			o,
			s
		];
		for (let e = 0; e < 80; e++) {
			let r, i;
			e <= 19 ? (r = (n & u | ~n & d) >>> 0, i = 0x5a827999) : e <= 39 ? (r = (n ^ u ^ d) >>> 0, i = 0x6ed9eba1) : e <= 59 ? (r = (n & u | n & d | u & d) >>> 0, i = 0x8f1bbcdc) : (r = (n ^ u ^ d) >>> 0, i = 0xca62c1d6);
			let a = rotl(t, 5) + r + f + i + w32(c, e) >>> 0;
			f = d, d = u, u = rotl(n, 30), n = t, t = a;
		}
		r = r + t >>> 0, i$1 = i$1 + n >>> 0, a = a + u >>> 0, o = o + d >>> 0, s = s + f >>> 0;
	}
	let u = new Uint8Array(i["SHA-1"].bytes), d = new DataView(u.buffer, u.byteOffset, u.byteLength);
	return d.setUint32(0, r, !1), d.setUint32(4, i$1, !1), d.setUint32(8, a, !1), d.setUint32(12, o, !1), d.setUint32(16, s, !1), u;
}
export { sha1 as n, md5 as t };
