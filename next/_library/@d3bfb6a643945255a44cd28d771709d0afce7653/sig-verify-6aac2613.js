import { H as readElement, ot as i, st as rethrowDecodeRefusal, t as canonicalizeOid, y as toArrayBuffer } from "./asn1-af62fcb0.js";
import { t } from "./oids-f369440c.js";
import { d as primeEcByName, f as primeEcByOid, h as ecdsaSignatureBytes, o as sha2SignatureByOid, s as n } from "./digests-a92bf516.js";
import { n as derEcdsaSignatureToRaw, t as alternateEcdsaSignatureEncoding } from "./ecdsa-7f5a08a9.js";
import { C as getCrypto, _ as r, w as keyHashName } from "./import-717fc2cb.js";
import { n as parseRsaPssParameters } from "./rsa-pss-4f049975.js";
// ../../dist/internal/crypto/sig-verify.js
/**
* Signature-verification helpers that resolve parsed algorithm OIDs into WebCrypto
* verification configuration for higher-level validators.
*
* @module
*/
/** Use the same dispatch for verification and reservation of native OIDs. */
function nativeSignature(e) {
	return e === t.rsassaPss ? { kind: "pss" } : e === n.oid ? { kind: "ed25519" } : sha2SignatureByOid(e);
}
/**
* Validates caller verifiers and indexes them by canonical OID.
*
* @throws RangeError for a key that is no encodable OID, a natively verified
* algorithm, or a value that is no function.
*/
function resolveSignatureVerifiers(e) {
	let t = /* @__PURE__ */ new Map();
	if (e === void 0) return t;
	for (let [n, r] of Object.entries(e)) {
		let e = canonicalVerifierOid(n);
		if (nativeSignature(e) !== void 0) throw RangeError(`signatureVerifiers cannot replace native verification of ${n}`);
		if (typeof r != "function") throw RangeError(`signatureVerifiers value for ${n} is not a function`);
		if (t.has(e)) throw RangeError(`signatureVerifiers names ${e} twice`);
		t.set(e, r);
	}
	return t;
}
/**
* `oid` in its canonical spelling, so dispatch and the caller verifier lookup
* compare OIDs canonically. A string that is no OID stays as given, and
* dispatch refuses it.
*/
function canonicalSignatureOid(t) {
	try {
		return canonicalizeOid(t);
	} catch (e) {
		return rethrowDecodeRefusal(e, i), t;
	}
}
function canonicalVerifierOid(t) {
	if (!/^\d+(?:\.\d+)+$/.test(t)) throw RangeError(`signatureVerifiers key is not an OID: ${t}`);
	try {
		return canonicalizeOid(t);
	} catch (e) {
		throw rethrowDecodeRefusal(e, i), RangeError(`signatureVerifiers key is not an OID: ${t}`);
	}
}
/** No caller verifiers: every signature goes through WebCrypto. */
const _ = { verifiers: /* @__PURE__ */ new Map() };
/** Caller verification with `verifiers` and the signer's own key parameters. */
function callerVerification(e) {
	return { verifiers: resolveSignatureVerifiers(e) };
}
/** DER key parameters, or `undefined` when they are absent or NULL (RFC 5280 §6.1.4 (e)). */
function explicitParameters(e) {
	if (e !== void 0) return e.length === 2 && e[0] === 5 && e[1] === 0 ? void 0 : e;
}
/** Non-throwing variant of {@linkcode getVerifySignatureConfig} — returns a typed result union. */
function getVerifySignatureConfigResult(e, t, n$1, r, i = "issuer") {
	let a = nativeSignature(e);
	if (a === void 0) return unsupported(e, "unrecognized signature algorithm OID");
	switch (a.kind) {
		case "rsa": return requireDerNullOrAbsentSignatureAlgorithmParameters(t, `${a.hash} with RSA`) ?? requireRsaPublicKey(n$1, a.hash, "pkcs1-v1_5", i);
		case "pss": return requireRsaPssVerifyConfig(t, n$1, i);
		case "ecdsa": return requireAbsentSignatureAlgorithmParameters(t, `ECDSA with ${a.hash}`) ?? requireEcPublicKey(n$1, r, a.hash, i);
		case "ed25519": {
			let e = requireAbsentSignatureAlgorithmParameters(t, n.name);
			return e === void 0 ? n$1 === n.oid ? ok({
				importAlgorithm: { kind: "ed25519" },
				verifyParams: { name: n.name }
			}) : unsupported(n.name, `requires Ed25519 ${i} public key`) : e;
		}
	}
}
/** Validate that the public key OID is `rsaEncryption` and return an RSA verification config result. */
function requireRsaPublicKey(e, t$1, n = "pkcs1-v1_5", r$1 = "issuer", i) {
	if (e !== t.rsaEncryption) return unsupported("RSA", `requires RSA ${r$1} public key`);
	let o = n === "pss" ? {
		name: r.pss,
		saltLength: i ?? 0
	} : { name: r["pkcs1-v1_5"] };
	return ok({
		importAlgorithm: {
			kind: "rsa",
			hash: t$1,
			scheme: n
		},
		verifyParams: o
	});
}
/** Validate that the public key OID is `ecPublicKey`, resolve the curve, and return an ECDSA verification config result. */
function requireEcPublicKey(e, t$2, n, r = "issuer") {
	if (e !== t.ecPublicKey) return unsupported("ECDSA", `requires EC ${r} public key`);
	let i = primeEcByOid(t$2);
	return i === void 0 ? unsupported("ECDSA", `unsupported EC curve OID: ${t$2 ?? "missing"}`) : ok({
		importAlgorithm: {
			kind: "ecdsa",
			curve: i.name
		},
		verifyParams: {
			name: "ECDSA",
			hash: n
		},
		ecdsaRawSignatureBytes: ecdsaSignatureBytes(i)
	});
}
/** Execute verification for imported SPKI and caller-owned keys with the same configuration. */
async function verifyWithConfiguredKey(e, i$1, a, o, s) {
	try {
		if (s === "der" && i$1.ecdsaRawSignatureBytes !== void 0) try {
			a = derEcdsaSignatureToRaw(a, i$1.ecdsaRawSignatureBytes / 2);
		} catch (e) {
			return rethrowDecodeRefusal(e, i), {
				ok: !0,
				valid: !1
			};
		}
		let u = getCrypto().subtle, d = toArrayBuffer(a), f = toArrayBuffer(o);
		if (await u.verify(i$1.verifyParams, e, d, f)) return {
			ok: !0,
			valid: !0
		};
		if (s === "auto" && i$1.ecdsaRawSignatureBytes !== void 0) {
			let n = alternateEcdsaSignatureEncoding(a, i$1.ecdsaRawSignatureBytes / 2);
			if (n !== void 0) return {
				ok: !0,
				valid: await u.verify(i$1.verifyParams, e, toArrayBuffer(n), f)
			};
		}
		return {
			ok: !0,
			valid: !1
		};
	} catch (e) {
		return rethrowDecodeRefusal(e, i), verificationError(e instanceof Error ? e.message : "signature verification failed");
	}
}
/** Resolve a caller-owned key without exporting it, then run the shared verifier. */
async function verifySignedDataWithKeyDetailed(e, t$3, n$2, r$2, i, o) {
	if (e.type !== "public" || !e.usages.includes("verify")) return verificationError("Signature verification requires a public key with verify usage");
	let s = e.algorithm, c, l;
	switch (s.name) {
		case r["pkcs1-v1_5"]:
		case r.pss:
			c = t.rsaEncryption;
			break;
		case "ECDSA":
			c = t.ecPublicKey, "namedCurve" in s && (l = primeEcByName(s.namedCurve)?.oid);
			break;
		case n.name:
			c = n.oid;
			break;
		default: return unsupported(s.name, "unsupported public key algorithm");
	}
	let d = getVerifySignatureConfigResult(t$3, n$2, c, l);
	return d.ok ? o !== "raw" && o !== "der" ? unsupported(t$3, "signature encoding must be raw or der") : o === "der" && d.value.ecdsaRawSignatureBytes === void 0 ? unsupported(t$3, "DER signature encoding requires ECDSA") : s.name === d.value.verifyParams.name ? d.value.importAlgorithm.kind === "rsa" && keyHashName(s) !== d.value.importAlgorithm.hash ? unsupported(t$3, "signature hash does not match the RSA public key") : await verifyWithConfiguredKey(e, d.value, r$2, i, o) : unsupported(t$3, "signature scheme does not match the public key") : d;
}
/** Parse RSA-PSS algorithm parameters and build a verification config, or return failure. */
function requireRsaPssVerifyConfig(e, t, n) {
	let r = parseRsaPssParameters(e);
	return r.ok ? requireRsaPublicKey(t, r.value.hash, "pss", n, r.value.saltLength) : unsupported("RSA-PSS", r.reason);
}
/** RFC 4055 §5 requires generators to encode NULL and implementations to accept absent parameters too. */
function requireDerNullOrAbsentSignatureAlgorithmParameters(e, t) {
	if (e === void 0) return;
	let a = "signature AlgorithmIdentifier parameters must be DER NULL or absent";
	try {
		let n = readElement(e);
		return n.tag !== 5 || n.length !== 0 || n.end !== e.length ? unsupported(t, a) : void 0;
	} catch (e) {
		return rethrowDecodeRefusal(e, i), unsupported(t, a);
	}
}
function requireAbsentSignatureAlgorithmParameters(e, t) {
	if (e !== void 0) return unsupported(t, "signature AlgorithmIdentifier parameters must be absent");
}
/** Wrap a config in a success result. */
function ok(e) {
	return {
		ok: !0,
		value: e
	};
}
/** Build an unsupported-algorithm failure result. */
function unsupported(e, t) {
	return {
		ok: !1,
		code: "unsupported_signature_algorithm_parameters",
		reason: `${e} parameters unsupported: ${t}`
	};
}
function verificationError(e) {
	return {
		ok: !1,
		code: "verification_error",
		reason: e
	};
}
export { getVerifySignatureConfigResult as a, verifySignedDataWithKeyDetailed as c, explicitParameters as i, verifyWithConfiguredKey as l, callerVerification as n, resolveSignatureVerifiers as o, canonicalSignatureOid as r, verificationError as s, _ as t };
