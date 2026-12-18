import { a as isResultError, c as rethrowIfInvariant, l as successResult, n as failureResult, u as throwMicro509Error } from "./result-7929c1dd.js";
import { at as decodeRefusalOf, ot as i, u as decodeObjectIdentifier } from "./asn1-af62fcb0.js";
import { _ as e, d as primeEcByName, f as primeEcByOid, s as n, v as isDigestName } from "./digests-a92bf516.js";
import { t } from "./oids-f369440c.js";
// ../../dist/internal/crypto/webcrypto.js
/**
* Shared WebCrypto runtime access helper.
*
* @module
*/
/** Return the global `Crypto` object. Throws when WebCrypto is unavailable. */
function getCrypto() {
	let e = globalThis.crypto;
	if (e?.subtle === void 0) throw Error("WebCrypto subtle API is required");
	return e;
}
/** Read a key's bound hash without assuming the runtime supplies RSA metadata. */
function keyHashName(e) {
	if ("hash" in e && typeof e.hash == "object" && e.hash !== null && "name" in e.hash && typeof e.hash.name == "string") return e.hash.name;
}
/**
* Run a provider operation after validating the key and its usages.
* Importing untrusted bytes needs a separate boundary in importBackendStage
* because a native rejection there can also mean invalid key data.
*/
async function runProviderOperation(n, r) {
	try {
		return await r();
	} catch (r) {
		rethrowIfInvariant(r), throwMicro509Error("provider_failure", n);
	}
}
// ../../dist/internal/crypto/rsa.js
const r = {
	"pkcs1-v1_5": "RSASSA-PKCS1-v1_5",
	pss: "RSA-PSS",
	oaep: "RSA-OAEP"
};
function isRsaAlgorithm(e) {
	return e === r.pss || e === r["pkcs1-v1_5"] || e === r.oaep;
}
function modulusBits(e) {
	return "modulusLength" in e && typeof e.modulusLength == "number" ? e.modulusLength : 0;
}
/** RFC 8017 §7.1.1 limits OAEP plaintext to k − 2hLen − 2 octets. */
function rsaOaepCapacity(r) {
	let i = keyHashName(r);
	return isDigestName(i) ? Math.ceil(modulusBits(r) / 8) - 2 * e[i] - 2 : 0;
}
/**
* RFC 8017 §9.2 requires 11 octets of padding and framing in addition to
* DigestInfo. Its prefix is 19 octets for SHA-256, SHA-384 and SHA-512.
*/
function rsaPkcs1DigestFits(t, n) {
	return Math.ceil(modulusBits(t) / 8) >= 30 + e[n];
}
/** RFC 8017 §§8.1.1, 9.1.1 use emBits = modBits − 1 and emLen ≥ hLen + sLen + 2. */
function rsaPssMaxSaltLength(t, n) {
	return Math.ceil((modulusBits(t) - 1) / 8) - e[n] - 2;
}
/** Exact bit length of a minimally encoded, unsigned, big-endian RSA modulus. */
function rsaModulusBits(e) {
	return (e.length - 1) * 8 + 32 - Math.clz32(e[0] ?? 0);
}
/** Checks the observable RSA exponent constraints in RFC 8017 section 3.1. */
function validRsaPublicExponent(e, t) {
	let n = e.findIndex((e) => e !== 0), r = e[e.length - 1] ?? 0;
	if (n < 0 || !(r & 1)) return !1;
	let i = e.length - n;
	if (i === 1 && r < 3) return !1;
	if (t === void 0) return !0;
	if (i !== t.length) return i < t.length;
	for (let r = 0; r < i; r++) {
		let i = e[n + r] ?? 0, a = t[r] ?? 0;
		if (i !== a) return i < a;
	}
	return !1;
}
// ../../dist/keys/algorithms.js
function assertRuntimeImportKind(e, t) {
	if (e !== void 0 && e.kind !== "rsa" && e.kind !== "ecdsa" && e.kind !== "ed25519") throw Error(`Unhandled ${t ? "PrivateKeyImportInput" : "PublicKeyImportInput"} kind: ${String(e)}`);
}
/** Map a {@linkcode KeyAlgorithmInput} to the WebCrypto `generateKey` algorithm parameter. */
function toGenerateKeyAlgorithm(e) {
	switch (e.kind) {
		case "rsa": return {
			name: rsaAlgorithmName(e.scheme),
			modulusLength: e.modulusLength ?? 2048,
			publicExponent: Uint8Array.of(1, 0, 1),
			hash: e.hash ?? "SHA-256"
		};
		case "ecdsa": return {
			name: "ECDSA",
			namedCurve: e.curve ?? "P-256"
		};
		case "ed25519": return { name: n.name };
		default: throw Error(`Unhandled KeyAlgorithmInput kind: ${String(e)}`);
	}
}
/** Map a {@linkcode PublicKeyImportInput} to the WebCrypto `importKey` algorithm parameter. */
function toImportAlgorithm(e) {
	switch (e.kind) {
		case "rsa": return {
			name: rsaAlgorithmName(e.scheme),
			hash: e.hash ?? "SHA-256"
		};
		case "ecdsa": return {
			name: "ECDSA",
			namedCurve: e.curve
		};
		case "ed25519": return { name: n.name };
		default: throw Error(`Unhandled PublicKeyImportInput kind: ${String(e)}`);
	}
}
function curveToOid(e) {
	let t = primeEcByName(e);
	if (t === void 0) throw Error(`Unsupported EC curve: ${e}`);
	return t.oid;
}
function rsaAlgorithmName(e) {
	return e === "pss" || e === "oaep" ? r[e] : r["pkcs1-v1_5"];
}
/** `true` when the algorithm input selects RSA-OAEP, whose keys carry encrypt/decrypt usages. */
function isRsaOaepInput(e) {
	return e.kind === "rsa" && e.scheme === "oaep";
}
/** Key usages for an imported public key: `verify`, or `encrypt` for RSA-OAEP. */
function publicKeyUsages(e) {
	return isRsaOaepInput(e) ? ["encrypt"] : ["verify"];
}
/** Key usages for an imported private key: `sign`, or `decrypt` for RSA-OAEP. */
function privateKeyUsages(e) {
	return isRsaOaepInput(e) ? ["decrypt"] : ["sign"];
}
function keyAlgorithmMetadata({ oid: t, parameters: n }) {
	return {
		algorithmOid: t,
		...n === void 0 ? {} : { parametersTag: n.tag },
		...n?.tag === 6 ? { parametersOid: decodeObjectIdentifier(n.value) } : {}
	};
}
/**
* Derive the import algorithm from a key envelope's own AlgorithmIdentifier
* (SPKI `algorithm` or PKCS#8 `privateKeyAlgorithm` — both share the shape).
*
* RSA keys default to the `pkcs1-v1_5`/`SHA-256` import parameters (a plain
* `rsaEncryption` AlgorithmIdentifier does not encode padding scheme or hash);
* EC keys carry their curve in the DER; Ed25519 is fully determined by its OID.
*/
function inferKeyImportInput(e) {
	switch (e.algorithmOid) {
		case t.rsaEncryption:
			if (e.parametersTag === void 0 || e.parametersTag === 5) return { kind: "rsa" };
			break;
		case t.ecPublicKey: {
			let t = e.parametersTag === 6 && e.parametersOid !== void 0 ? primeEcByOid(e.parametersOid)?.name : void 0;
			if (t !== void 0) return {
				kind: "ecdsa",
				curve: t
			};
			break;
		}
		case n.oid: if (e.parametersTag === void 0) return { kind: "ed25519" };
	}
	throw Error("Unsupported algorithm");
}
/**
* SPKI and PKCS#8 carry the same algorithm information. An explicit RSA
* descriptor also selects padding and hash, which rsaEncryption leaves open.
*/
function resolveKeyImportInput(e, n$1, r) {
	if (n$1 === void 0) return inferKeyImportInput(e);
	let i = r === "spki" ? "SubjectPublicKeyInfo" : "PKCS#8 private key";
	switch (n$1.kind) {
		case "rsa":
			if (e.algorithmOid === t.rsaEncryption && (e.parametersTag === void 0 || e.parametersTag === 5)) return n$1;
			break;
		case "ecdsa":
			if (e.algorithmOid === t.ecPublicKey && e.parametersTag === 6 && e.parametersOid === curveToOid(n$1.curve)) return n$1;
			break;
		case "ed25519":
			if (e.algorithmOid === n.oid && e.parametersTag === void 0) return n$1;
			break;
		default: throw Error(`Unhandled ${r === "spki" ? "PublicKeyImportInput" : "PrivateKeyImportInput"} kind: ${String(n$1)}`);
	}
	throw Error(`${i} algorithm does not match requested import algorithm`);
}
// ../../dist/keys/import.js
/** Structured key import diagnostics and error boundaries. @module */
/**
* Diagnostics a key importer can report at each stage. A runtime may lack
* support for an algorithm the library recognizes during parsing.
*/
const c = {
	container: [
		"unsupported_container",
		"multiple_blocks",
		"encrypted_key"
	],
	pem: [
		"invalid_input_limit",
		"input_too_large",
		"invalid_armor"
	],
	base64: ["invalid_base64"],
	asn1: [
		"invalid_asn1",
		"decode_limit",
		"public_key_mismatch"
	],
	algorithm: [
		"unsupported_algorithm",
		"algorithm_mismatch",
		"decode_limit"
	],
	backend: [
		"backend_rejected",
		"unsupported_algorithm",
		"provider_failure"
	]
};
for (let e of Object.values(c)) Object.freeze(e);
Object.freeze(c);
function isImportStage(e) {
	return typeof e == "string" && Object.hasOwn(c, e);
}
function importDiagnostic(e) {
	if (!isResultError(e)) return;
	let t = e.code;
	if (t !== "malformed" && t !== "limit_exceeded" && t !== "provider_failure" && t !== "backend_rejected") return;
	let n = e.error.details;
	if (typeof n != "object" || !n || !("stage" in n) || !("reason" in n)) return;
	let { stage: r } = n;
	if (!isImportStage(r)) return;
	let a = c[r].find((e) => e === n.reason), o = "container" in n ? [
		"pkcs8",
		"pkcs1",
		"sec1",
		"spki",
		"jwk"
	].find((e) => e === n.container) : void 0;
	return a === void 0 ? void 0 : {
		code: t,
		details: {
			stage: r,
			reason: a,
			...o === void 0 ? {} : { container: o }
		}
	};
}
function throwImportFailure(e, t, n, r = "malformed") {
	return throwMicro509Error(r, `Key import refused at ${t}: ${n}`, {
		stage: t,
		reason: n,
		...e === void 0 ? {} : { container: e }
	});
}
function refuseImportStage(n, r, o, s) {
	rethrowIfInvariant(n);
	let c = importDiagnostic(n);
	if (c !== void 0) {
		let { code: e, details: t } = c;
		throwImportFailure(r, t.stage, t.reason, e);
	}
	isResultError(n) && n.code === "provider_failure" && throwImportFailure(r, "backend", "provider_failure", "provider_failure"), decodeRefusalOf(n, i) !== void 0 && throwImportFailure(r, o === "algorithm" ? "algorithm" : "asn1", "decode_limit", "limit_exceeded"), throwImportFailure(r, o, s);
}
function importStage(e, t, n, r) {
	try {
		return r();
	} catch (r) {
		return refuseImportStage(r, e, t, n);
	}
}
async function importAsyncStage(e, t, n, r) {
	try {
		return await r();
	} catch (r) {
		return refuseImportStage(r, e, t, n);
	}
}
/** Only the native import call is inside this boundary. Web IDL key-data validation may
* throw TypeError (for example an invalid JWK key_ops enum); that is untrusted input,
* not a JavaScript invariant failure. Algorithm/usage/buffer preparation stays outside.
*/
async function importBackendStage(e, t) {
	try {
		return await t(getCrypto().subtle);
	} catch (t) {
		if (t instanceof TypeError && throwImportFailure(e, "backend", "backend_rejected"), rethrowIfInvariant(t), t instanceof DOMException) switch (t.name) {
			case "DataError":
			case "SyntaxError": return throwImportFailure(e, "backend", "backend_rejected");
			case "OperationError": return throwImportFailure(e, "backend", "backend_rejected", "backend_rejected");
			case "NotSupportedError": throwImportFailure(e, "backend", "unsupported_algorithm", "provider_failure");
		}
		throwImportFailure(e, "backend", "provider_failure", "provider_failure");
	}
}
/** Return structured refusals while allowing programmer errors to escape. */
async function importResult(e) {
	try {
		return successResult(await e());
	} catch (e) {
		rethrowIfInvariant(e);
		let t = importDiagnostic(e);
		if (t !== void 0 && isResultError(e)) return failureResult(t.code, e.error.message, t.details);
		throw e;
	}
}
export { getCrypto as C, validRsaPublicExponent as S, runProviderOperation as T, r as _, importStage as a, rsaPkcs1DigestFits as b, curveToOid as c, privateKeyUsages as d, publicKeyUsages as f, isRsaAlgorithm as g, toImportAlgorithm as h, importResult as i, isRsaOaepInput as l, toGenerateKeyAlgorithm as m, importAsyncStage as n, throwImportFailure as o, resolveKeyImportInput as p, importBackendStage as r, assertRuntimeImportKind as s, c as t, keyAlgorithmMetadata as u, rsaModulusBits as v, keyHashName as w, rsaPssMaxSaltLength as x, rsaOaepCapacity as y };
