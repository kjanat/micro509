import { E as concatBytes, y as toArrayBuffer } from "./asn1-af62fcb0.js";
import { a as sha2ByName, d as primeEcByName, l as i, p as primeEcYSquared, s as n$1 } from "./digests-a92bf516.js";
import { C as getCrypto, S as validRsaPublicExponent, T as runProviderOperation, v as rsaModulusBits } from "./import-717fc2cb.js";
import { t as bytesEqual } from "./bytes-ec139519.js";
import { t as verifyKeyPair } from "./pair-58c0e21b.js";
import { f as base64Decode, o as pemDecodeOrThrow, p as base64Encode, s as pemEncode } from "./pem-e3dff8ac.js";
import { a as isResultError, c as rethrowIfInvariant, d as unwrap, l as successResult, n as failureResult, u as throwMicro509Error } from "./result-7929c1dd.js";
import { t as base64UrlEncode } from "./base64url-b8e31128.js";
import { n as exportPublicJwk, o as importPublicJwkOrThrow, r as importPrivateJwk, t as exportPrivateJwk } from "./jwk-e6a092af.js";
// ../../dist/ssh/wire.js
/**
* All SSH import failures, including the signature challenge on private files.
* The decoder uses this same list when it translates a ResultError.
*/
const n = [
	"invalid_options",
	"malformed",
	"unsupported",
	"limit_exceeded",
	"backend_rejected",
	"key_mismatch",
	"key_type_mismatch",
	"key_unsuitable",
	"provider_failure"
];
Object.freeze(n);
function asSshErrorCode(e) {
	return n.find((t) => t === e);
}
/** Throws a `ResultError` carrying an {@linkcode SshErrorCode}. */
function sshFail(e, n) {
	return throwMicro509Error(e, n);
}
/** Creates an {@linkcode SshReader} over `data`. */
function createSshReader(e) {
	let t = 0, remaining = () => e.length - t, raw = (n) => {
		if (n > remaining()) return sshFail("malformed", "SSH data is truncated");
		let r = e.subarray(t, t + n);
		return t += n, r;
	}, uint32 = () => {
		let e = raw(4);
		return new DataView(e.buffer, e.byteOffset, 4).getUint32(0, !1);
	}, string = (e) => {
		let t = uint32();
		return t > e ? sshFail("limit_exceeded", `SSH string of ${t} bytes exceeds ${e}`) : raw(t);
	};
	return {
		remaining,
		uint32,
		raw,
		string,
		name: () => {
			let e = string(64);
			return e.length === 0 || e.some((e) => e < 33 || e > 126) ? sshFail("malformed", "SSH name is not printable US-ASCII") : String.fromCharCode(...e);
		},
		text: (e) => {
			let t = string(e);
			return t.includes(0) ? sshFail("malformed", "SSH text contains a NUL byte") : decodeUtf8(t);
		},
		mpint: (e) => {
			let t = string(e), n = t[0], r = t[1];
			return n === void 0 ? sshFail("malformed", "SSH key integer is zero") : n >= 128 ? sshFail("malformed", "SSH key integer is negative") : n === 0 ? r === void 0 || r < 128 ? sshFail("malformed", "SSH integer has a redundant leading zero byte") : t.subarray(1) : t;
		}
	};
}
/** Strict UTF-8 decode; invalid sequences are malformed input. */
function decodeUtf8(e) {
	try {
		return new TextDecoder("utf-8", {
			fatal: !0,
			ignoreBOM: !0
		}).decode(e);
	} catch {
		return sshFail("malformed", "SSH text is not valid UTF-8");
	}
}
/** Encodes a `uint32` (RFC 4251 §5). */
function sshUint32(e) {
	let t = /* @__PURE__ */ new Uint8Array(4);
	return new DataView(t.buffer).setUint32(0, e, !1), t;
}
/** Encodes a `string` (RFC 4251 §5). */
function sshString(t) {
	return concatBytes([sshUint32(t.length), t]);
}
/** Encodes a US-ASCII or UTF-8 text `string`. */
function sshTextString(e) {
	return sshString(new TextEncoder().encode(e));
}
/** Encodes a non-negative integer, given as a big-endian magnitude, as an `mpint` (RFC 4251 §5). */
function sshMpint(t) {
	let n = t.findIndex((e) => e !== 0);
	if (n === -1) return sshUint32(0);
	let r = t.subarray(n);
	return sshString((r[0] ?? 0) >= 128 ? concatBytes([Uint8Array.of(0), r]) : r);
}
/** Big-endian magnitude of a non-negative `bigint`. */
function bigintToBytes(e, t) {
	let n = e.toString(16);
	n.length % 2 == 1 && (n = `0${n}`);
	let r = new Uint8Array(n.length / 2);
	for (let e = 0; e < r.length; e++) r[e] = Number.parseInt(n.slice(e * 2, e * 2 + 2), 16);
	if (t === void 0) return r;
	if (r.length > t) return sshFail("malformed", "SSH integer is larger than its field");
	let i = new Uint8Array(t);
	return i.set(r, t - r.length), i;
}
/** The non-negative `bigint` of a big-endian magnitude. */
function bytesToBigint(e) {
	let t = 0n;
	for (let n of e) t = t << 8n | BigInt(n);
	return t;
}
// ../../dist/ssh/options.js
/** Shared import limits, comment handling and SSH errors. @module */
const l = 2049;
const u = 8192;
const d = 16384;
function resolveImportOptions(t) {
	if (typeof t != "object" || !t || Array.isArray(t)) return sshFail("invalid_options", "SSH import options must be an object");
	let n = t.minRsaModulusBits === void 0 ? 2048 : t.minRsaModulusBits;
	if (!Number.isSafeInteger(n) || n < 1 || n > 16384) return sshFail("invalid_options", "minRsaModulusBits must be an integer from 1 to 16384");
	let r = t.acceptCompressedEcPoints !== void 0 && t.acceptCompressedEcPoints;
	if (typeof r != "boolean") return sshFail("invalid_options", "acceptCompressedEcPoints must be a boolean");
	let i = t.rsa === void 0 ? {} : t.rsa;
	if (typeof i != "object" || !i || Array.isArray(i)) return sshFail("invalid_options", "rsa must be an object");
	let a = i.scheme === void 0 ? "pkcs1-v1_5" : i.scheme, o = i.hash === void 0 ? "SHA-256" : i.hash;
	return a !== "pkcs1-v1_5" && a !== "pss" ? sshFail("invalid_options", "Unsupported RSA signature scheme") : sha2ByName(o) === void 0 ? sshFail("invalid_options", "Unsupported RSA signature hash") : {
		minRsaModulusBits: n,
		acceptCompressedEcPoints: r,
		rsaScheme: a,
		rsaHash: o
	};
}
function textOf(e, t) {
	return typeof e == "string" ? e.length > t || new TextEncoder().encode(e).length > t ? sshFail("limit_exceeded", `SSH key input exceeds ${t} bytes`) : e : e.length > t ? sshFail("limit_exceeded", `SSH key input exceeds ${t} bytes`) : decodeUtf8(e);
}
function decodeSshBytes(e) {
	try {
		return e();
	} catch (e) {
		return rethrowIfInvariant(e), sshFail("malformed", "Invalid SSH key text encoding");
	}
}
async function toSshResult(e) {
	try {
		return successResult(await e());
	} catch (e) {
		if (!isResultError(e)) throw e;
		let r = asSshErrorCode(e.code);
		if (r === void 0) throw e;
		return failureResult(r, e.error.message);
	}
}
function exportFail(e, t) {
	return throwMicro509Error(e, t);
}
function validCommentText(e) {
	return typeof e == "string" && e.isWellFormed() && !/[\r\n\0]/.test(e);
}
function oversizedComment(e) {
	return e.length > 8192 || new TextEncoder().encode(e).length > 8192;
}
function assertImportedComment(e) {
	validCommentText(e) || sshFail("malformed", "Comment must be well-formed Unicode without CR, LF or NUL"), oversizedComment(e) && sshFail("limit_exceeded", "Comment exceeds 8192 UTF-8 bytes");
}
function assertComment(e) {
	(!validCommentText(e) || oversizedComment(e)) && exportFail("invalid_comment", "Comment must be well-formed Unicode without CR, LF or NUL and at most 8192 UTF-8 bytes");
}
function assertExportable(e, t) {
	e.type !== t && exportFail("invalid_key", `Expected a ${t} key`), e.extractable || exportFail("not_extractable", "The key must be extractable");
}
// ../../dist/ssh/public-blob.js
/** OpenSSH binary public key material, shared by public lines and private key files. @module */
const x$1 = {
	"P-256": "nistp256",
	"P-384": "nistp384",
	"P-521": "nistp521"
};
function sshCurveIdentifier(e) {
	return x$1[e];
}
function ecdsaKeyType(e) {
	return `ecdsa-sha2-${x$1[e]}`;
}
const S = Object.values(i).map(({ name: e }) => ({
	curve: e,
	keyType: ecdsaKeyType(e)
}));
function asSshKeyType(e) {
	return e === "ssh-rsa" || e === "ssh-ed25519" ? e : S.find(({ keyType: t }) => t === e)?.keyType;
}
function unhandledKey(e) {
	throw Error(`Unhandled SSH key: ${String(e)}`);
}
function keyTypeOf(e) {
	switch (e.kind) {
		case "rsa": return "ssh-rsa";
		case "ed25519": return "ssh-ed25519";
		case "ecdsa": return ecdsaKeyType(e.curve);
		default: return unhandledKey(e);
	}
}
function algorithmOf(e) {
	switch (e.kind) {
		case "rsa": return {
			kind: "rsa",
			modulusBits: rsaModulusBits(e.n)
		};
		case "ecdsa": return {
			kind: "ecdsa",
			curve: e.curve
		};
		case "ed25519": return { kind: "ed25519" };
		default: return unhandledKey(e);
	}
}
function modPow(e, t, n) {
	let r = 1n, i = e % n, a = t;
	for (; a > 0n;) (a & 1n) == 1n && (r = r * i % n), i = i * i % n, a >>= 1n;
	return r;
}
function decompressPoint(e, t, i$2) {
	let { prime: a, size: o } = i[e], s = bytesToBigint(i$2);
	if (s >= a) return sshFail("malformed", "ECDSA point coordinate is out of range");
	let c = primeEcYSquared(e, s), l = modPow(c, (a + 1n) / 4n, a);
	if (l * l % a !== c) return sshFail("malformed", "ECDSA point is not on the curve");
	let u = t === 3;
	return bigintToBytes((l & 1n) == 1n === u ? l : a - l, o);
}
function readPoint(e, t, r) {
	let { size: i$3 } = i[e], a = t[0];
	if (a === 4 && t.length === 1 + 2 * i$3) return {
		x: t.subarray(1, 1 + i$3),
		y: t.subarray(1 + i$3)
	};
	if ((a === 2 || a === 3) && t.length === 1 + i$3) {
		if (!r.acceptCompressedEcPoints) return sshFail("unsupported", "Compressed ECDSA points need acceptCompressedEcPoints");
		let n = t.subarray(1);
		return {
			x: n,
			y: decompressPoint(e, a, n)
		};
	}
	return sshFail("malformed", "ECDSA point encoding is invalid");
}
function readRsaPublic(e, t, n) {
	let r = e.mpint(l), o = e.mpint(l), [s, c] = t === "e-n" ? [r, o] : [o, r], l$1 = rsaModulusBits(c);
	return l$1 > 16384 ? sshFail("limit_exceeded", `RSA modulus of ${l$1} bits exceeds ${d}`) : l$1 < n.minRsaModulusBits ? sshFail("unsupported", `RSA modulus of ${l$1} bits is below ${n.minRsaModulusBits}`) : validRsaPublicExponent(s, c) ? {
		kind: "rsa",
		e: s,
		n: c
	} : sshFail("malformed", "RSA public exponent is invalid");
}
function readEcdsaPublic(e, t, n) {
	let r = S.find((e) => e.keyType === t)?.curve;
	return r === void 0 || e.name() !== x$1[r] ? sshFail("key_mismatch", "ECDSA curve identifier disagrees with the key type") : {
		kind: "ecdsa",
		curve: r,
		...readPoint(r, e.string(u), n)
	};
}
function readEd25519Public(e) {
	let t = e.string(u);
	return t.length === n$1.keyBytes ? {
		kind: "ed25519",
		x: t
	} : sshFail("malformed", `Ed25519 public key is not ${n$1.keyBytes} bytes`);
}
function decodePublicBlob(e, t) {
	let n = createSshReader(e), r = asSshKeyType(n.name());
	if (r === void 0) return sshFail("unsupported", "Unsupported SSH key type");
	let i;
	switch (r) {
		case "ssh-rsa":
			i = readRsaPublic(n, "e-n", t);
			break;
		case "ssh-ed25519":
			i = readEd25519Public(n);
			break;
		default: i = readEcdsaPublic(n, r, t);
	}
	return n.remaining() === 0 ? i : sshFail("malformed", "SSH public key has trailing data");
}
function ecPoint(e) {
	return concatBytes([
		Uint8Array.of(4),
		e.x,
		e.y
	]);
}
function encodePublicBlob(e) {
	let n = sshTextString(keyTypeOf(e));
	switch (e.kind) {
		case "rsa": return concatBytes([
			n,
			sshMpint(e.e),
			sshMpint(e.n)
		]);
		case "ed25519": return concatBytes([n, sshString(e.x)]);
		case "ecdsa": return concatBytes([
			n,
			sshTextString(sshCurveIdentifier(e.curve)),
			sshString(ecPoint(e))
		]);
		default: return unhandledKey(e);
	}
}
function samePublicMaterial(e, t) {
	return bytesEqual(encodePublicBlob(e), encodePublicBlob(t));
}
async function sha256Fingerprint(t) {
	let n = await runProviderOperation("WebCrypto could not fingerprint the SSH key", () => getCrypto().subtle.digest("SHA-256", toArrayBuffer(t))), r = new Uint8Array(n);
	return `SHA256:${base64Encode(r).replace(/=+$/, "")}`;
}
// ../../dist/ssh/jwk.js
/** Bridge decoded SSH key material to WebCrypto using JWK. @module */
function fromBase64Url(e) {
	let t = e.replace(/-/g, "+").replace(/_/g, "/");
	return base64Decode(t.padEnd(Math.ceil(t.length / 4) * 4, "="));
}
function publicJwk(e) {
	switch (e.kind) {
		case "rsa": return {
			kty: "RSA",
			n: base64UrlEncode(e.n),
			e: base64UrlEncode(e.e)
		};
		case "ecdsa": return {
			kty: "EC",
			crv: e.curve,
			x: base64UrlEncode(e.x),
			y: base64UrlEncode(e.y)
		};
		case "ed25519": return {
			kty: "OKP",
			crv: n$1.name,
			x: base64UrlEncode(e.x)
		};
		default: return unhandledKey(e);
	}
}
function privateJwk(t) {
	switch (t.kind) {
		case "rsa": {
			let e = bytesToBigint(t.d), n = bytesToBigint(t.p), r = bytesToBigint(t.q);
			return {
				...publicJwk(t.pub),
				d: base64UrlEncode(t.d),
				p: base64UrlEncode(t.p),
				q: base64UrlEncode(t.q),
				dp: base64UrlEncode(bigintToBytes(e % (n - 1n))),
				dq: base64UrlEncode(bigintToBytes(e % (r - 1n))),
				qi: base64UrlEncode(t.iqmp)
			};
		}
		case "ecdsa": return {
			...publicJwk(t.pub),
			d: base64UrlEncode(bigintToBytes(bytesToBigint(t.d), i[t.pub.curve].size))
		};
		case "ed25519": return {
			...publicJwk(t.pub),
			d: base64UrlEncode(t.seed)
		};
		default: return unhandledKey(t);
	}
}
function importInputFor(e, t) {
	switch (e.kind) {
		case "rsa": return {
			kind: "rsa",
			scheme: t.rsaScheme,
			hash: t.rsaHash
		};
		case "ecdsa": return {
			kind: "ecdsa",
			curve: e.curve
		};
		case "ed25519": return { kind: "ed25519" };
		default: return unhandledKey(e);
	}
}
async function importPublicMaterial(e, t) {
	return await importPublicJwkOrThrow(publicJwk(e), importInputFor(e, t));
}
async function importPrivateMaterial(e, t, n) {
	let r = await importPrivateJwk(privateJwk(e), importInputFor(t, n));
	return !r.ok && r.code === "malformed" && r.details?.reason === "backend_rejected" ? sshFail("backend_rejected", "WebCrypto rejected the private JWK before pair verification") : unwrap(r);
}
function jwkBytes(e, t) {
	let n = e[t];
	if (typeof n != "string") throw Error(`WebCrypto key export lacks JWK member ${t}`);
	return fromBase64Url(n);
}
function publicMaterialFromJwk(e, r) {
	if (e.kty === "RSA") return {
		kind: "rsa",
		e: jwkBytes(e, "e"),
		n: jwkBytes(e, "n")
	};
	if (e.kty === "OKP" && e.crv === n$1.name && r === n$1.name) return {
		kind: "ed25519",
		x: jwkBytes(e, "x")
	};
	if (e.kty === "EC" && r === "ECDSA") {
		let n = primeEcByName(e.crv)?.name;
		if (n !== void 0) return {
			kind: "ecdsa",
			curve: n,
			x: jwkBytes(e, "x"),
			y: jwkBytes(e, "y")
		};
	}
	return exportFail("unsupported_algorithm", "Only RSA, ECDSA P-256/384/521 and Ed25519 are supported");
}
function exportSshJwk(e) {
	return runProviderOperation("WebCrypto could not export the SSH key", () => e.type === "private" ? exportPrivateJwk(e) : exportPublicJwk(e));
}
// ../../dist/ssh/private-key.js
/** Unencrypted openssh-key-v1 private key records. @module */
const U = 32768;
const W = "OPENSSH PRIVATE KEY";
const G = Uint8Array.from("openssh-key-v1", (e) => e.charCodeAt(0));
function readPrivateMaterial(e, r, i$1) {
	if (e.name() !== r) return sshFail("key_mismatch", "Private section key type disagrees with the public key");
	switch (r) {
		case "ssh-rsa": return {
			kind: "rsa",
			pub: readRsaPublic(e, "n-e", i$1),
			d: e.mpint(l),
			iqmp: e.mpint(l),
			p: e.mpint(l),
			q: e.mpint(l)
		};
		case "ssh-ed25519": {
			let t = readEd25519Public(e), r = e.string(u);
			return r.length === 2 * n$1.keyBytes ? bytesEqual(r.subarray(n$1.keyBytes), t.x) ? {
				kind: "ed25519",
				pub: t,
				seed: r.subarray(0, n$1.keyBytes)
			} : sshFail("key_mismatch", "Ed25519 private key suffix differs from the public key") : sshFail("malformed", `Ed25519 private key is not ${2 * n$1.keyBytes} bytes`);
		}
		default: {
			let n = readEcdsaPublic(e, r, i$1), a = e.mpint(l);
			return a.length > i[n.curve].size ? sshFail("malformed", "ECDSA private scalar is larger than the curve order") : {
				kind: "ecdsa",
				pub: n,
				d: a
			};
		}
	}
}
function assertRsaConsistent(e) {
	let t = bytesToBigint(e.pub.n), n = bytesToBigint(e.pub.e), r = bytesToBigint(e.d), i = bytesToBigint(e.p), a = bytesToBigint(e.q), o = bytesToBigint(e.iqmp);
	(i < 3n || a < 3n || i * a !== t) && sshFail("key_mismatch", "RSA primes do not multiply to the modulus"), (r >= t || r * n % (i - 1n) != 1n || r * n % (a - 1n) != 1n) && sshFail("key_mismatch", "RSA private exponent does not match the public exponent"), (o >= i || o * a % i !== 1n) && sshFail("key_mismatch", "RSA coefficient is not the inverse of q modulo p");
}
function assertPadding(e) {
	let t = e.raw(e.remaining());
	t.length >= 8 && sshFail("malformed", "OpenSSH private key padding is too long"), t.forEach((e, t) => {
		e !== t + 1 && sshFail("malformed", "OpenSSH private key padding is invalid");
	});
}
async function decodePrivateKey(e, t) {
	let n = textOf(e, U), r = decodeSshBytes(() => pemDecodeOrThrow(W, n));
	try {
		return await decodePrivateBinary(r, t);
	} finally {
		r.fill(0);
	}
}
async function decodePrivateBinary(e, t) {
	let n = createSshReader(e), r = n.raw(G.length + 1);
	if (!bytesEqual(r.subarray(0, G.length), G) || r[G.length] !== 0) return sshFail("malformed", "Missing openssh-key-v1 magic");
	let i = n.name(), s = n.name();
	if (i !== "none" || s !== "none") return sshFail("unsupported", "Encrypted OpenSSH private keys are not supported");
	if (n.string(8192).length !== 0) return sshFail("malformed", "KDF options must be empty for kdf none");
	let c = n.uint32();
	if (c === 0) return sshFail("malformed", "OpenSSH private key file holds no keys");
	if (c > 1) return sshFail("unsupported", "OpenSSH private key files with several keys are not supported");
	let p = decodePublicBlob(n.string(u), t), m = n.string(U);
	if (n.remaining() !== 0) return sshFail("malformed", "OpenSSH private key file has trailing data");
	if (m.length === 0 || m.length % 8 != 0) return sshFail("malformed", "OpenSSH private section is not a multiple of the block size");
	let h = createSshReader(m);
	if (h.uint32() !== h.uint32()) return sshFail("malformed", "OpenSSH check integers differ");
	let _ = readPrivateMaterial(h, keyTypeOf(p), t), v = h.text(u);
	if (assertImportedComment(v), assertPadding(h), !samePublicMaterial(p, _.pub)) return sshFail("key_mismatch", "Private section public key differs from the file public key");
	_.kind === "rsa" && assertRsaConsistent(_);
	let b = await importPublicMaterial(p, t), x = await importPrivateMaterial(_, p, t);
	return unwrap(await verifyKeyPair(b, x)), {
		keyType: keyTypeOf(p),
		algorithm: algorithmOf(p),
		publicKey: b,
		privateKey: x,
		comment: v,
		fingerprint: await sha256Fingerprint(encodePublicBlob(p))
	};
}
/**
* Import an unencrypted single-key `openssh-key-v1` private key file.
*
* Accepts the `-----BEGIN OPENSSH PRIVATE KEY-----` PEM that `ssh-keygen`
* writes for RSA, Ed25519 and ECDSA P-256/P-384/P-521 keys. The cipher and
* KDF must both be `none` with empty KDF options; any other value returns
* `unsupported`, as does a file holding several keys. The check integers,
* the `1, 2, 3, ...` padding, the block alignment, and the absence of trailing
* bytes are verified, and RSA integers must be canonical positive `mpint`s.
*
* The public key embedded in the file must equal the public half of the
* private section and its key type, or the result is `key_mismatch`.
* For every key type, a signature made with the private key must verify
* under the embedded public key. For RSA, the importer also checks
* `p × q = n`, `d × e ≡ 1` modulo both `p-1` and `q-1`, and
* `iqmp × q ≡ 1 (mod p)`. For Ed25519 the 32-byte suffix of the private
* field must equal the public key. If WebCrypto rejects the private JWK
* before the challenge, `backend_rejected` leaves the relationship unknown.
*
* Both keys are returned extractable. The decoded binary copy of the file is
* zeroed before returning. JavaScript strings, including the PEM text and the
* JWK members used for the import, cannot be zeroed, and `input` is never
* modified.
*
* @param input - The PEM file as text or UTF-8 bytes, at most 32 KiB
* @param options - Policy options; see {@linkcode SshImportOptions}
*
* @see {@linkcode importOpenSshPrivateKeyOrThrow} for the throwing variant
* @see {@linkcode exportOpenSshPrivateKey} for the inverse operation
*/
function importOpenSshPrivateKey(e, t = {}) {
	return toSshResult(() => decodePrivateKey(e, resolveImportOptions(t)));
}
/**
* Throwing variant of {@linkcode importOpenSshPrivateKey}.
*
* @throws {ResultError} Carrying an {@linkcode SshErrorCode} as `code`
*/
async function importOpenSshPrivateKeyOrThrow(e, t = {}) {
	return unwrap(await importOpenSshPrivateKey(e, t));
}
/**
* Export a private key as an unencrypted `openssh-key-v1` PEM file.
*
* The file holds one key, cipher `none` and KDF `none`, with the check
* integers drawn from the WebCrypto random source and the public key derived
* from the private key. `ssh-keygen` reads it directly. Check integers are
* random, so compare keys, not file bytes, between two exports.
*
* The private `CryptoKey` must be extractable. The binary encoding is zeroed
* after the PEM text is built; the returned string and the JWK used for the
* export cannot be zeroed.
*
* @throws {ResultError} Carrying an {@linkcode SshExportErrorCode} as `code`
*
* @see {@linkcode importOpenSshPrivateKey} for the inverse operation
*/
async function exportOpenSshPrivateKey(t, n = {}) {
	let a = n.comment === void 0 ? "" : n.comment;
	assertComment(a), assertExportable(t, "private");
	let o = await exportSshJwk(t), s = publicMaterialFromJwk(o, t.algorithm.name), l = privateFields(s, o), d = await runProviderOperation("WebCrypto could not generate the SSH check integer", () => getCrypto().getRandomValues(/* @__PURE__ */ new Uint32Array(1))[0] ?? 0), f = concatBytes([
		sshUint32(d),
		sshUint32(d),
		sshTextString(keyTypeOf(s)),
		l,
		sshTextString(a)
	]), p = (8 - f.length % 8) % 8, h = concatBytes([f, Uint8Array.from({ length: p }, (e, t) => t + 1)]), g = concatBytes([
		G,
		Uint8Array.of(0),
		sshTextString("none"),
		sshTextString("none"),
		sshUint32(0),
		sshUint32(1),
		sshString(encodePublicBlob(s)),
		sshString(h)
	]);
	try {
		return pemEncode(W, g);
	} finally {
		f.fill(0), h.fill(0), g.fill(0), l.fill(0);
	}
}
function privateFields(t, n) {
	switch (t.kind) {
		case "rsa": return concatBytes([
			sshMpint(t.n),
			sshMpint(t.e),
			sshMpint(jwkBytes(n, "d")),
			sshMpint(jwkBytes(n, "qi")),
			sshMpint(jwkBytes(n, "p")),
			sshMpint(jwkBytes(n, "q"))
		]);
		case "ecdsa": return concatBytes([
			sshTextString(sshCurveIdentifier(t.curve)),
			sshString(ecPoint(t)),
			sshMpint(jwkBytes(n, "d"))
		]);
		case "ed25519": return concatBytes([sshString(t.x), sshString(concatBytes([jwkBytes(n, "d"), t.x]))]);
		default: return unhandledKey(t);
	}
}
// ../../dist/ssh/public-line.js
/**
* OpenSSH public-key lines, unencrypted `openssh-key-v1` private keys, and
* `SHA256:` fingerprints for RSA, Ed25519, and ECDSA on P-256, P-384 and P-521.
*
* Keys move through the existing WebCrypto, JWK and PKCS#8/SPKI APIs of
* `micro509/keys`. Nothing here opens a connection, speaks the SSH transport,
* reads SSH certificates, evaluates `authorized_keys` options, or decrypts a
* private key.
*
* The `ssh-rsa` key type names the RSA public-key encoding (RFC 4253 §6.6). It
* does not select a signature hash: RFC 8332 §3 keeps the `ssh-rsa` key format
* for the `rsa-sha2-256` and `rsa-sha2-512` signature algorithms. Importing an
* `ssh-rsa` key enables no SHA-1 signature.
*
* @example
* ```ts
* import { generateKeyPair, unwrap } from 'micro509';
* import {
* 	exportOpenSshPrivateKey,
* 	exportSshPublicKey,
* 	importOpenSshPrivateKey,
* } from 'micro509/ssh';
*
* const keys = await generateKeyPair({ kind: 'ed25519' });
* const line = await exportSshPublicKey(keys.publicKey, { comment: 'me@host' });
* const pem = await exportOpenSshPrivateKey(keys.privateKey, { comment: 'me@host' });
* const imported = unwrap(await importOpenSshPrivateKey(pem));
* console.log(line, imported.fingerprint);
* ```
*
* @module
*/
const x = /^([^ \t]+)[ \t]+([A-Za-z0-9+/]+={0,2})(?:[ \t]+(.*))?$/s;
async function decodePublicKeyLine(t, n) {
	let r = textOf(t, 16384).replace(/\r?\n$/, "");
	if (/[\r\n]/.test(r)) return sshFail("malformed", "SSH public key must be a single line");
	let a = x.exec(r);
	if (a === null) return sshFail("malformed", "SSH public key line is not \"<type> <base64> [comment]\"");
	let [, o = "", s = "", u = ""] = a;
	assertImportedComment(u);
	let d = asSshKeyType(o);
	if (d === void 0) return sshFail("unsupported", "Unsupported SSH key type");
	let S = decodePublicBlob(decodeSshBytes(() => base64Decode(s)), n);
	return keyTypeOf(S) === d ? {
		keyType: d,
		algorithm: algorithmOf(S),
		publicKey: await importPublicMaterial(S, n),
		comment: u,
		fingerprint: await sha256Fingerprint(encodePublicBlob(S))
	} : sshFail("key_mismatch", "Line key type disagrees with the key blob");
}
/**
* Import an OpenSSH public-key line (`<type> <base64> [comment]`).
*
* Reads `ssh-rsa`, `ssh-ed25519`, and `ecdsa-sha2-nistp256/384/521` keys as
* written by `ssh-keygen` into `.pub` files. The line key type must equal the
* type inside the blob (RFC 4253 §6.6), an ECDSA curve identifier must equal
* its key type suffix (RFC 5656 §3.1), and trailing data after the blob is
* rejected. Fields are separated by spaces or tabs, one trailing line break
* is allowed, and everything after the base64 field is the comment.
* `authorized_keys` options and SSH certificate types are not read.
*
* Input is capped at 16 KiB and RSA moduli at 16384 bits. `input` is never
* modified.
*
* @param input - The line as text or UTF-8 bytes
* @param options - Policy options; see {@linkcode SshImportOptions}
* @returns The WebCrypto verification key, its comment and its SHA-256 fingerprint
*
* @see {@linkcode importSshPublicKeyOrThrow} for the throwing variant
* @see {@linkcode exportSshPublicKey} for the inverse operation
*/
function importSshPublicKey(e, t = {}) {
	return toSshResult(() => decodePublicKeyLine(e, resolveImportOptions(t)));
}
/**
* Throwing variant of {@linkcode importSshPublicKey}.
*
* @throws {ResultError} Carrying an {@linkcode SshErrorCode} as `code`
*/
async function importSshPublicKeyOrThrow(e, t = {}) {
	return unwrap(await importSshPublicKey(e, t));
}
/**
* Export a public key as an OpenSSH public-key line.
*
* Writes `<type> <base64> [comment]` with padded base64 and no trailing line
* break, the form `ssh-keygen` puts in `.pub` files. ECDSA points are written
* uncompressed. The key must be an extractable RSA, ECDSA (P-256, P-384,
* P-521) or Ed25519 public `CryptoKey`.
*
* @throws {ResultError} Carrying an {@linkcode SshExportErrorCode} as `code`
*
* @see {@linkcode importSshPublicKey} for the inverse operation
*/
async function exportSshPublicKey(e, n = {}) {
	let i = n.comment === void 0 ? "" : n.comment;
	assertComment(i), assertExportable(e, "public");
	let c = publicMaterialFromJwk(await exportSshJwk(e), e.algorithm.name), l = `${keyTypeOf(c)} ${base64Encode(encodePublicBlob(c))}`;
	return i === "" ? l : `${l} ${i}`;
}
/**
* The `SHA256:` fingerprint `ssh-keygen -l -E sha256` prints for a key.
*
* It is the SHA-256 digest of the SSH public-key blob (RFC 4253 §6.6 layout),
* base64-encoded without padding and prefixed with `SHA256:`. It differs from a
* certificate fingerprint and from a digest of the SPKI encoding. Pass a
* public or private `CryptoKey`, or the raw blob bytes (the decoded base64
* field of a public-key line). A private key must be extractable.
*
* @throws {ResultError} Carrying an {@linkcode SshExportErrorCode} when a `CryptoKey` cannot be encoded
*/
async function sshFingerprintSha256(e) {
	if (e instanceof Uint8Array) return await sha256Fingerprint(e);
	e.type === "secret" && exportFail("invalid_key", "Expected a public or private key"), assertExportable(e, e.type);
	return await sha256Fingerprint(encodePublicBlob(publicMaterialFromJwk(await exportSshJwk(e), e.algorithm.name)));
}
export { n as SSH_ERROR_CODES, exportOpenSshPrivateKey, exportSshPublicKey, importOpenSshPrivateKey, importOpenSshPrivateKeyOrThrow, importSshPublicKey, importSshPublicKeyOrThrow, sshFingerprintSha256 };
