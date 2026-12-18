import { C as getCrypto, _ as r, b as rsaPkcs1DigestFits, w as keyHashName, x as rsaPssMaxSaltLength, y as rsaOaepCapacity } from "./import-717fc2cb.js";
import { t as signatureOperation } from "./signature-operation-b4fc1013.js";
import { t as bytesEqual } from "./bytes-ec139519.js";
import { i as encryptOaepBytes, s as oaepDecryptionFailure, t as decryptOaepBytes } from "./oaep-d3fa9b40.js";
import { c as rethrowIfInvariant, l as successResult, n as failureResult } from "./result-7929c1dd.js";
// ../../dist/keys/pair.js
/** Check an existing WebCrypto key pair without exporting either key. @module */
/**
* Check that a public and private key work together before calling {@linkcode wrapKeyPair}.
* Signs and verifies a random challenge for ECDSA, Ed25519, RSA-PSS and
* RSASSA-PKCS1-v1_5, or encrypts and decrypts one for RSA-OAEP.
* Neither key needs to be extractable. RSA keys must use the same scheme and hash.
* Success means these keys can perform complementary operations. For an exact
* SPKI comparison against a certificate, use `matchCertificatePrivateKey`.
*
* WebCrypto reports an OAEP decryption rejection as `OperationError`. This
* maps to `decryption_failed` because a wrong key and an internal failure
* can produce the same error. Distinct operational errors map to `provider_failure`.
*/
async function verifyKeyPair(o, s) {
	if (o.type !== "public" || s.type !== "private") return failureResult("key_unsuitable", "Expected a public key followed by a private key");
	let u = s.algorithm;
	if (!compatibleAlgorithms(o.algorithm, u)) return failureResult("key_type_mismatch", "The keys use different algorithms or parameters");
	let f = u.name === r.oaep;
	if (!o.usages.includes(f ? "encrypt" : "verify") || !s.usages.includes(f ? "decrypt" : "sign")) return failureResult("key_unsuitable", "The keys lack the required usages");
	try {
		let e = getCrypto();
		if (f) {
			let n = Math.min(32, rsaOaepCapacity(o.algorithm));
			if (n <= 0) return failureResult("key_unsuitable", "RSA-OAEP cannot fit a challenge");
			let r = e.getRandomValues(new Uint8Array(n)), i = await encryptOaepBytes(o, r.buffer);
			return checkOaepResponse(r, decryptOaepBytes(s, i));
		}
		let p = signatureOperation(u);
		if (p.kind === "unsupported") return failureResult("key_unsuitable", p.message);
		if (p.kind === "pkcs1-v1_5" && !rsaPkcs1DigestFits(u, p.hash)) return failureResult("key_unsuitable", "RSA PKCS#1 v1.5 cannot fit the encoded digest");
		let m = p.params;
		if (p.kind === "pss") {
			let e = rsaPssMaxSaltLength(u, p.hash);
			if (e < 0) return failureResult("key_unsuitable", "RSA-PSS cannot fit the digest");
			m = {
				...p.params,
				saltLength: Math.min(p.params.saltLength, e)
			};
		}
		let h = e.getRandomValues(/* @__PURE__ */ new Uint8Array(32)), g = await e.subtle.sign(m, s, h);
		return challengeResult(await e.subtle.verify(m, o, g, h));
	} catch (e) {
		return providerFailure(e);
	}
}
function compatibleAlgorithms(e, t) {
	return e.name !== t.name || keyHashName(e) !== keyHashName(t) ? !1 : ("namedCurve" in e ? e.namedCurve : void 0) === ("namedCurve" in t ? t.namedCurve : void 0);
}
/** Only the decryption step can reject a fresh ciphertext for a wrong key. */
async function checkOaepResponse(e, t) {
	try {
		return challengeResult(bytesEqual(e, new Uint8Array(await t)));
	} catch (e) {
		return oaepDecryptionFailure(e);
	}
}
function challengeResult(e) {
	return e ? successResult(void 0) : failureResult("key_mismatch", "The public and private keys did not complete the challenge");
}
function providerFailure(e) {
	return rethrowIfInvariant(e), failureResult("provider_failure", "WebCrypto could not check the key pair");
}
export { verifyKeyPair as t };
