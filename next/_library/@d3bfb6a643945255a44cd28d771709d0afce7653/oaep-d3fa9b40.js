import { y as toArrayBuffer } from "./asn1-af62fcb0.js";
import { C as getCrypto, _ as r, y as rsaOaepCapacity } from "./import-717fc2cb.js";
import { c as rethrowIfInvariant, d as unwrap, l as successResult, n as failureResult } from "./result-7929c1dd.js";
// ../../dist/keys/oaep.js
/** RSA-OAEP encryption and decryption. @module */
/**
* Encrypt a small message with an RSA-OAEP public key.
*
* The key must have been generated or imported with `{ kind: 'rsa', scheme: 'oaep' }`.
* RSA-OAEP encrypts at most modulus bytes − 2 × hash bytes − 2 per call
* (190 bytes for a 2048-bit key with SHA-256) — encrypt a symmetric key, not
* bulk data.
*
* @param publicKey - RSA-OAEP public `CryptoKey` with `encrypt` usage
* @param plaintext - Message bytes, at most the OAEP capacity of the key
* @param options - Optional OAEP label bound to the ciphertext
*
* @throws {ResultError} For an invalid key, oversized message or provider failure.
*
* @example
* ```ts
* const keys = await generateKeyPair({ kind: 'rsa', scheme: 'oaep' });
* const ciphertext = await encryptRsaOaepOrThrow(
* 	keys.publicKey,
* 	new TextEncoder().encode('session key'),
* );
* ```
*
* @see {@linkcode decryptRsaOaepOrThrow} for the inverse operation
* @see `encryptRsaOaep` for the Result-returning variant
*/
async function encryptRsaOaepOrThrow(e, t, n = {}) {
	return unwrap(await encryptRsaOaep(e, t, n));
}
/**
* Encrypt a small message with an RSA-OAEP public key.
*
* @example
* ```ts
* const keys = await generateKeyPair({ kind: 'rsa', scheme: 'oaep' });
* const encrypted = await encryptRsaOaep(keys.publicKey, plaintext);
* if (!encrypted.ok) {
* 	// encrypted.code: 'invalid_key' | 'message_too_long' | 'provider_failure'
* 	throw new Error(encrypted.message);
* }
* const ciphertext = encrypted.value;
* ```
*
* @see `encryptRsaOaepOrThrow` for the throwing variant
*/
async function encryptRsaOaep(t, r, s = {}) {
	let c = validateRsaOaepKey(t, "public", "encrypt");
	if (c !== void 0) return failureResult("invalid_key", c);
	if (r.byteLength > rsaOaepCapacity(t.algorithm)) return failureResult("message_too_long", "Plaintext exceeds the RSA-OAEP capacity of the key (modulus bytes − 2 × hash bytes − 2)");
	try {
		let n = await encryptOaepBytes(t, toArrayBuffer(r), s);
		return successResult(new Uint8Array(n));
	} catch (e) {
		return rethrowIfInvariant(e), failureResult("provider_failure", "WebCrypto could not encrypt the RSA-OAEP message");
	}
}
/**
* Decrypt an RSA-OAEP ciphertext with the matching private key.
*
* The key must have been generated or imported with `{ kind: 'rsa', scheme: 'oaep' }`,
* and `options.label` must repeat the label used at encryption time (if any).
*
* @param privateKey - RSA-OAEP private `CryptoKey` with `decrypt` usage
* @param ciphertext - Ciphertext produced by {@linkcode encryptRsaOaep} (or any RSA-OAEP encryptor)
* @param options - OAEP label matching the one bound at encryption
*
* @throws {ResultError} For an invalid key, ciphertext rejection or provider failure.
* OAEP deliberately conceals whether the key, label or ciphertext was wrong.
*
* @example
* ```ts
* const plaintext = await decryptRsaOaepOrThrow(keys.privateKey, ciphertext);
* ```
*
* @see {@linkcode encryptRsaOaepOrThrow} for the inverse operation
* @see `decryptRsaOaep` for the Result-returning variant
*/
async function decryptRsaOaepOrThrow(e, t, n = {}) {
	return unwrap(await decryptRsaOaep(e, t, n));
}
/**
* Decrypt an RSA-OAEP ciphertext with the matching private key.
*
* @example
* ```ts
* const decrypted = await decryptRsaOaep(keys.privateKey, ciphertext);
* if (!decrypted.ok) {
* 	// decrypted.code: 'invalid_key' | 'decryption_failed' | 'provider_failure'
* 	throw new Error(decrypted.message);
* }
* const plaintext = decrypted.value;
* ```
*
* @see `decryptRsaOaepOrThrow` for the throwing variant
*/
async function decryptRsaOaep(t, n, r = {}) {
	let a = validateRsaOaepKey(t, "private", "decrypt");
	if (a !== void 0) return failureResult("invalid_key", a);
	try {
		let i = await decryptOaepBytes(t, toArrayBuffer(n), r);
		return successResult(new Uint8Array(i));
	} catch (e) {
		return oaepDecryptionFailure(e);
	}
}
/**
* WebCrypto uses OperationError for every OAEP ciphertext rejection. Keep
* that outcome opaque for application data and fresh pair challenges alike.
*/
function oaepDecryptionFailure(e) {
	return rethrowIfInvariant(e), e instanceof DOMException && e.name === "OperationError" ? failureResult("decryption_failed", "RSA-OAEP decryption failed") : failureResult("provider_failure", "WebCrypto could not decrypt the RSA-OAEP message");
}
/**
* Diagnose a key unfit for the given RSA-OAEP operation.
*
* Returns a human-readable problem description, or `undefined` when the key is
* usable — keeping key-level failures (`'invalid_key'`) separable from
* ciphertext-level failures before WebCrypto is ever called.
*/
function validateRsaOaepKey(e, n, r$1) {
	let i = r$1 === "encrypt" ? "encryption" : "decryption";
	if (e.type !== n) return `RSA-OAEP ${i} requires a ${n} CryptoKey`;
	if (e.algorithm.name !== r.oaep) return `RSA-OAEP ${i} requires an RSA-OAEP key (got ${e.algorithm.name}); generate or import the key with scheme: 'oaep'`;
	if (!e.usages.includes(r$1)) return `RSA-OAEP ${i} requires a key with '${r$1}' usage`;
}
function encryptOaepBytes(e, t, n = {}) {
	return getCrypto().subtle.encrypt(toRsaOaepParams(n), e, t);
}
function decryptOaepBytes(e, t, n = {}) {
	return getCrypto().subtle.decrypt(toRsaOaepParams(n), e, t);
}
/** Build the WebCrypto RSA-OAEP params, attaching the optional label. */
function toRsaOaepParams(n) {
	return {
		name: r.oaep,
		...n.label === void 0 ? {} : { label: toArrayBuffer(n.label) }
	};
}
export { encryptRsaOaep as a, encryptOaepBytes as i, decryptRsaOaep as n, encryptRsaOaepOrThrow as o, decryptRsaOaepOrThrow as r, oaepDecryptionFailure as s, decryptOaepBytes as t };
