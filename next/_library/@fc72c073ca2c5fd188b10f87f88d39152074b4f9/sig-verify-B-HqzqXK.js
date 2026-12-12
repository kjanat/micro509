import { K as readSequenceChildren, U as readElement, ot as i, st as rethrowDecodeRefusal, t as canonicalizeOid, y as toArrayBuffer } from "./asn1-CXeQseYf.js";
import { $ as importSpkiDerOrThrow, Dt as keyHashName, Et as getCrypto, Ft as t, Pt as sha2SignatureByOid, at as t$1, dt as primeEcByName, ft as primeEcByOid, lt as ecdsaSignatureBytes, ot as e } from "./keys-DMC5SkgG.js";
import { a as derEcdsaSignatureToRaw, i as alternateEcdsaSignatureEncoding } from "./signing-DabY7cVF.js";
import { n as parseRsaPssParameters } from "./rsa-pss--br9dJxR.js";
// ../../dist/internal/crypto/sig-verify.js
/**
* Signature-verification helpers that resolve parsed algorithm OIDs into WebCrypto
* verification configuration for higher-level validators.
*
* @module
*/
/** Use the same dispatch for verification and reservation of native OIDs. */
function nativeSignature(e) {
	return e === t.rsassaPss ? { kind: "pss" } : e === t$1.oid ? { kind: "ed25519" } : sha2SignatureByOid(e);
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
function canonicalVerifierOid(t) {
	if (!/^\d+(?:\.\d+)+$/.test(t)) throw RangeError(`signatureVerifiers key is not an OID: ${t}`);
	try {
		return canonicalizeOid(t);
	} catch (e) {
		throw rethrowDecodeRefusal(e, i), RangeError(`signatureVerifiers key is not an OID: ${t}`);
	}
}
/** No caller verifiers: every signature goes through WebCrypto. */
const y = { verifiers: /* @__PURE__ */ new Map() };
/** Caller verification with `verifiers` and the signer's own key parameters. */
function callerVerification(e) {
	return { verifiers: resolveSignatureVerifiers(e) };
}
/** DER key parameters, or `undefined` when they are absent or NULL (RFC 5280 §6.1.4 (e)). */
function explicitParameters(e) {
	if (e !== void 0) return e.length === 2 && e[0] === 5 && e[1] === 0 ? void 0 : e;
}
/** The AlgorithmIdentifier parameters of a SubjectPublicKeyInfo; a malformed one has none. */
function spkiAlgorithmParametersDer(e) {
	try {
		let [t] = readSequenceChildren(e);
		if (t === void 0) return;
		let n = e.subarray(t.start - t.headerLength, t.end), [, r] = readSequenceChildren(n);
		return r === void 0 ? void 0 : n.subarray(r.start - r.headerLength, r.end);
	} catch (e) {
		rethrowDecodeRefusal(e, i);
		return;
	}
}
/** Non-throwing variant of {@linkcode getVerifySignatureConfig} — returns a typed result union. */
function getVerifySignatureConfigResult(e, t, n, r, i = "issuer") {
	let a = nativeSignature(e);
	if (a === void 0) return unsupported(e, "unrecognized signature algorithm OID");
	switch (a.kind) {
		case "rsa": return requireDerNullOrAbsentSignatureAlgorithmParameters(t, `${a.hash} with RSA`) ?? requireRsaPublicKey(n, a.hash, "pkcs1-v1_5", i);
		case "pss": return requireRsaPssVerifyConfig(t, n, i);
		case "ecdsa": return requireAbsentSignatureAlgorithmParameters(t, `ECDSA with ${a.hash}`) ?? requireEcPublicKey(n, r, a.hash, i);
		case "ed25519": {
			let e = requireAbsentSignatureAlgorithmParameters(t, t$1.name);
			return e === void 0 ? n === t$1.oid ? ok({
				importAlgorithm: { kind: "ed25519" },
				verifyParams: { name: t$1.name }
			}) : unsupported(t$1.name, `requires Ed25519 ${i} public key`) : e;
		}
	}
}
/** Validate that the public key OID is `rsaEncryption` and return an RSA verification config result. */
function requireRsaPublicKey(e$1, t$2, n = "pkcs1-v1_5", r = "issuer", i) {
	if (e$1 !== t.rsaEncryption) return unsupported("RSA", `requires RSA ${r} public key`);
	let a = n === "pss" ? {
		name: e.pss,
		saltLength: i ?? 0
	} : { name: e["pkcs1-v1_5"] };
	return ok({
		importAlgorithm: {
			kind: "rsa",
			hash: t$2,
			scheme: n
		},
		verifyParams: a
	});
}
/** Validate that the public key OID is `ecPublicKey`, resolve the curve, and return an ECDSA verification config result. */
function requireEcPublicKey(e, t$3, n, r = "issuer") {
	if (e !== t.ecPublicKey) return unsupported("ECDSA", `requires EC ${r} public key`);
	let i = primeEcByOid(t$3);
	return i === void 0 ? unsupported("ECDSA", `unsupported EC curve OID: ${t$3 ?? "missing"}`) : ok({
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
/**
* Verifies a signature against the signer's SPKI and the signed bytes. Returns
* a typed {@linkcode VerifySignedDataResult} for unsupported algorithms and
* runtime verification failures.
*
* Tries both DER and raw ECDSA encodings when the first attempt fails.
*
* @throws `limit_exceeded` on algorithm parameters or a public key that exceed
* a micro509 decoding limit.
*/
async function verifySignedDataDetailed(e, t, i$1, a, o, s, c, l, u = y) {
	let d = getVerifySignatureConfigResult(e, t, i$1, a);
	if (!d.ok) {
		let n = u.verifiers.get(e);
		if (n === void 0) return d;
		let r = u.workingParameters === void 0 ? explicitParameters(spkiAlgorithmParametersDer(o)) : u.workingParameters.parametersDer;
		return await runCallerVerifier(n, {
			signatureAlgorithm: {
				oid: e,
				...t === void 0 ? {} : { parametersDer: new Uint8Array(t) }
			},
			signerSpkiDer: new Uint8Array(o),
			...r === void 0 ? {} : { signerPublicKeyParametersDer: new Uint8Array(r) },
			signature: new Uint8Array(s),
			signatureUnusedBits: c,
			data: new Uint8Array(l)
		});
	}
	if (c !== 0) return {
		ok: !0,
		valid: !1
	};
	try {
		return await verifyWithConfiguredKey(await importSpkiDerOrThrow(o, d.value.importAlgorithm), d.value, s, l, "auto");
	} catch (e) {
		return rethrowDecodeRefusal(e, i), verificationError(e instanceof Error ? e.message : "signature verification failed");
	}
}
async function runCallerVerifier(e, t) {
	try {
		return {
			ok: !0,
			valid: await e(t) === !0
		};
	} catch (e) {
		return verificationError(e instanceof Error ? `signature verifier failed: ${e.message}` : "signature verifier failed");
	}
}
/** Execute verification for imported SPKI and caller-owned keys with the same configuration. */
async function verifyWithConfiguredKey(e, i$2, a, o, s) {
	try {
		if (s === "der" && i$2.ecdsaRawSignatureBytes !== void 0) try {
			a = derEcdsaSignatureToRaw(a, i$2.ecdsaRawSignatureBytes / 2);
		} catch (e) {
			return rethrowDecodeRefusal(e, i), {
				ok: !0,
				valid: !1
			};
		}
		let u = getCrypto().subtle, d = toArrayBuffer(a), f = toArrayBuffer(o);
		if (await u.verify(i$2.verifyParams, e, d, f)) return {
			ok: !0,
			valid: !0
		};
		if (s === "auto" && i$2.ecdsaRawSignatureBytes !== void 0) {
			let n = alternateEcdsaSignatureEncoding(a, i$2.ecdsaRawSignatureBytes / 2);
			if (n !== void 0) return {
				ok: !0,
				valid: await u.verify(i$2.verifyParams, e, toArrayBuffer(n), f)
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
async function verifySignedDataWithKeyDetailed(e$2, t$4, n, r, i, a) {
	if (e$2.type !== "public" || !e$2.usages.includes("verify")) return verificationError("Signature verification requires a public key with verify usage");
	let s = e$2.algorithm, c, l;
	switch (s.name) {
		case e["pkcs1-v1_5"]:
		case e.pss:
			c = t.rsaEncryption;
			break;
		case "ECDSA":
			c = t.ecPublicKey, "namedCurve" in s && (l = primeEcByName(s.namedCurve)?.oid);
			break;
		case t$1.name:
			c = t$1.oid;
			break;
		default: return unsupported(s.name, "unsupported public key algorithm");
	}
	let u = getVerifySignatureConfigResult(t$4, n, c, l);
	return u.ok ? a !== "raw" && a !== "der" ? unsupported(t$4, "signature encoding must be raw or der") : a === "der" && u.value.ecdsaRawSignatureBytes === void 0 ? unsupported(t$4, "DER signature encoding requires ECDSA") : s.name === u.value.verifyParams.name ? u.value.importAlgorithm.kind === "rsa" && keyHashName(s) !== u.value.importAlgorithm.hash ? unsupported(t$4, "signature hash does not match the RSA public key") : await verifyWithConfiguredKey(e$2, u.value, r, i, a) : unsupported(t$4, "signature scheme does not match the public key") : u;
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
export { spkiAlgorithmParametersDer as a, y as c, resolveSignatureVerifiers as i, explicitParameters as n, verifySignedDataDetailed as o, getVerifySignatureConfigResult as r, verifySignedDataWithKeyDetailed as s, callerVerification as t };
