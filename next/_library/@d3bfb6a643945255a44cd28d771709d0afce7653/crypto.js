import { C as getCrypto, w as keyHashName } from "./import-717fc2cb.js";
import { l as successResult, n as failureResult, u as throwMicro509Error } from "./result-7929c1dd.js";
import { i as verifySignatureWithKey, n as ecdsaSignatureRawToDer, r as signData, t as ecdsaSignatureDerToRaw } from "./crypto-9ca32f31.js";
import { t as verifySignature } from "./verify-b282fb19.js";
import { b as normalizeSha2Digest } from "./digests-a92bf516.js";
// ../../dist/crypto/bytes.js
/** Byte operations that need no certificate or token codecs. @module */
/** Preserve view boundaries and copy only when WebCrypto cannot accept a shared buffer. */
function cryptoBytes(e) {
	return e.buffer instanceof ArrayBuffer ? new Uint8Array(e.buffer, e.byteOffset, e.byteLength) : new Uint8Array(e);
}
/** Compute the 32-byte SHA-256 digest of exactly the supplied bytes with WebCrypto. */
async function sha256(t) {
	return new Uint8Array(await getCrypto().subtle.digest("SHA-256", cryptoBytes(t)));
}
/**
* Fill a fresh array using WebCrypto. Length must be an integer from 1 through
* 65,536 bytes (one getRandomValues call). Throws a ResultError with code
* `invalid_length` for invalid sizes or `random_unavailable` on provider failure.
*/
function randomBytes(e) {
	(!Number.isSafeInteger(e) || e < 1 || e > 65536) && throwMicro509Error("invalid_length", "Expected a byte count from 1 through 65536");
	try {
		return globalThis.crypto.getRandomValues(new Uint8Array(e));
	} catch {
		throwMicro509Error("random_unavailable", "WebCrypto could not generate random bytes");
	}
}
// ../../dist/crypto/hmac.js
function usable(e, t) {
	return e?.type === "secret" && e.algorithm.name === "HMAC" && keyHashName(e.algorithm) === "SHA-256" && e.usages.includes(t);
}
function providerFailure() {
	return failureResult("provider_failure", "WebCrypto could not perform the HMAC operation");
}
/** Import a nonempty raw secret as a non-extractable, reusable signing and verification key. */
async function importHmacSha256Key(n) {
	if (n.byteLength === 0) return failureResult("key_unsuitable", "Expected a nonempty HMAC secret");
	try {
		return successResult(await getCrypto().subtle.importKey("raw", cryptoBytes(n), {
			name: "HMAC",
			hash: "SHA-256"
		}, !1, ["sign", "verify"]));
	} catch {
		return providerFailure();
	}
}
/** Compute a full 32-byte tag over the original message with an HMAC-SHA-256 signing key. */
async function signHmacSha256(n, a) {
	if (!usable(n, "sign")) return failureResult("key_unsuitable", "Expected an HMAC-SHA-256 signing key");
	try {
		let r = await getCrypto().subtle.sign("HMAC", n, cryptoBytes(a));
		return r.byteLength === 32 ? successResult(new Uint8Array(r)) : providerFailure();
	} catch {
		return providerFailure();
	}
}
/**
* Verify a full tag with WebCrypto. Only `ok: true` authenticates the message.
* Truncated, oversized and incorrect tags all return `tag_mismatch`.
*/
async function verifyHmacSha256(n, a, o) {
	if (!usable(n, "verify")) return failureResult("key_unsuitable", "Expected an HMAC-SHA-256 verification key");
	try {
		return o.byteLength === 32 && await getCrypto().subtle.verify("HMAC", n, cryptoBytes(o), cryptoBytes(a)) ? successResult(!0) : failureResult("tag_mismatch", "The HMAC tag does not match");
	} catch {
		return providerFailure();
	}
}
export { ecdsaSignatureDerToRaw, ecdsaSignatureRawToDer, importHmacSha256Key, normalizeSha2Digest, randomBytes, sha256, signData, signHmacSha256, verifyHmacSha256, verifySignature, verifySignatureWithKey };
