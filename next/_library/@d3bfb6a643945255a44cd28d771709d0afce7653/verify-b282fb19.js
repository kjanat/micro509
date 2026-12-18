import { at as decodeRefusalOf, ot as i, st as rethrowDecodeRefusal } from "./asn1-af62fcb0.js";
import { r as spkiAlgorithmParametersDer } from "./spki-0efcb032.js";
import { a as getVerifySignatureConfigResult, i as explicitParameters, l as verifyWithConfiguredKey, n as callerVerification, r as canonicalSignatureOid, s as verificationError, t as _ } from "./sig-verify-6aac2613.js";
import { r as importSpkiDerOrThrow } from "./spki-200426a7.js";
// ../../dist/crypto/verify.js
/**
* Verifies a detached signature against the signer's DER `SubjectPublicKeyInfo`.
*
* Supports RSA PKCS#1 v1.5 (SHA-256/384/512), RSA-PSS with parsed parameters,
* ECDSA P-256/P-384/P-521, and Ed25519. When an ECDSA signature fails to
* verify under one encoding, the alternate DER/raw encoding is retried.
*
* Returns a typed union: `{ ok: true, valid }` when verification ran,
* `unsupported_signature_algorithm_parameters`, `verification_error` or
* `limit_exceeded` failures otherwise.
*/
async function verifySignature(n) {
	try {
		return await verifySignedDataDetailed(canonicalSignatureOid(n.signatureAlgorithm.oid), n.signatureAlgorithm.parametersDer, n.publicKeyAlgorithm.oid, n.publicKeyAlgorithm.parametersOid, n.signerSpkiDer, n.signature, 0, n.data, callerVerification(n.signatureVerifiers));
	} catch (n) {
		let r = decodeRefusalOf(n, i);
		if (r === void 0) throw n;
		return {
			ok: !1,
			code: r.code,
			reason: r.message
		};
	}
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
async function verifySignedDataDetailed(t, a, o, f, p, m, h, g, _$1 = _) {
	let v = getVerifySignatureConfigResult(t, a, o, f);
	if (!v.ok) {
		let e = _$1.verifiers.get(t);
		if (e === void 0) return v;
		let n = _$1.workingParameters === void 0 ? explicitParameters(spkiAlgorithmParametersDer(p)) : _$1.workingParameters.parametersDer;
		return await runCallerVerifier(e, {
			signatureAlgorithm: {
				oid: t,
				...a === void 0 ? {} : { parametersDer: new Uint8Array(a) }
			},
			signerSpkiDer: new Uint8Array(p),
			...n === void 0 ? {} : { signerPublicKeyParametersDer: new Uint8Array(n) },
			signature: new Uint8Array(m),
			signatureUnusedBits: h,
			data: new Uint8Array(g)
		});
	}
	if (h !== 0) return {
		ok: !0,
		valid: !1
	};
	try {
		let e = await importSpkiDerOrThrow(p, v.value.importAlgorithm);
		return await verifyWithConfiguredKey(e, v.value, m, g, "auto");
	} catch (t) {
		return rethrowDecodeRefusal(t, i), verificationError(t instanceof Error ? t.message : "signature verification failed");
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
export { verifySignedDataDetailed as n, verifySignature as t };
