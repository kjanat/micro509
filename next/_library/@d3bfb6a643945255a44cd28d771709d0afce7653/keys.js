import { r as parsePbes2AlgorithmIdentifier } from "./pbes2-f70a96f1.js";
import { a as importPkcs8Der, c as importPkcs8Pem, i as importPkcs8Base64OrThrow, l as importPkcs8PemOrThrow, n as exportPkcs8Pem, p as derivePublicKey, r as importPkcs8Base64, s as importPkcs8DerOrThrow, t as exportPkcs8Der } from "./pkcs8-cfd5dbfb.js";
import { n as generateKeyPair, r as wrapKeyPair, t as exportBinaryBase64 } from "./generate-a7c62751.js";
import { C as getCrypto, _ as r, g as isRsaAlgorithm, t as c, w as keyHashName } from "./import-717fc2cb.js";
import { a as importPublicJwk, i as importPrivateJwkOrThrow, n as exportPublicJwk, o as importPublicJwkOrThrow, r as importPrivateJwk, t as exportPrivateJwk } from "./jwk-e6a092af.js";
import { a as encryptRsaOaep, n as decryptRsaOaep, o as encryptRsaOaepOrThrow, r as decryptRsaOaepOrThrow } from "./oaep-d3fa9b40.js";
import { t as verifyKeyPair } from "./pair-58c0e21b.js";
import { A as importPkcs1DerOrThrow, C as importSec1Der, D as exportPkcs1Der, E as importSec1PemOrThrow, M as importPkcs1PemOrThrow, O as exportPkcs1Pem, S as exportSec1Pem, T as importSec1Pem, _ as importEncryptedPkcs1Pem, a as importSpkiBase64OrThrow, b as importEncryptedSec1PemOrThrow, c as exportEncryptedPkcs8Der, d as importEncryptedPkcs8DerOrThrow, f as importEncryptedPkcs8Pem, g as exportEncryptedSec1Pem, h as exportEncryptedPkcs1Pem, i as importSpkiBase64, j as importPkcs1Pem, k as importPkcs1Der, l as exportEncryptedPkcs8Pem, m as inspectEncryptedPkcs8Der, n as importPrivateKeyPemOrThrow, o as importSpkiPem, p as importEncryptedPkcs8PemOrThrow, r as exportSpkiPem, s as importSpkiPemOrThrow, t as importPrivateKeyPem, u as importEncryptedPkcs8Der, v as importEncryptedPkcs1PemOrThrow, w as importSec1DerOrThrow, x as exportSec1Der, y as importEncryptedSec1Pem } from "./pem-b8477ae9.js";
import { b as normalizeSha2Digest } from "./digests-a92bf516.js";
import { c as rethrowIfInvariant, l as successResult, n as failureResult } from "./result-7929c1dd.js";
import { n as importSpkiDer, r as importSpkiDerOrThrow, t as exportSpkiDer } from "./spki-200426a7.js";
// ../../dist/keys/rsa-hash.js
/** Select the digest bound to an RSA key. @module */
/**
* Bind an RSA-PSS, RSASSA-PKCS1-v1_5 or RSA-OAEP key to a SHA-2 digest.
* Use this to correct an import binding. RFC 8017 §§7.1 and 9.1 recommend
* keeping the hash and mask generation function fixed per OAEP or PSS key.
*
* Reimport preserves the key material, scheme and usages. A matching digest
* returns the original key, even when it cannot be exported. Both peers must
* agree on the new digest. Keep the original binding to verify earlier
* signatures or decrypt existing OAEP ciphertext. A longer OAEP digest
* reduces the plaintext capacity of the same modulus. Use only a digest
* permitted by the key's certificate and the application protocol.
*/
async function rebindRsaHash(t, c) {
	let { name: l } = t.algorithm;
	if (!isRsaAlgorithm(l)) return failureResult("key_unsuitable", "Expected an RSA-PSS, RSASSA-PKCS1-v1_5 or RSA-OAEP key");
	let u = normalizeSha2Digest(c);
	if (u === void 0) return failureResult("unsupported_hash", "Expected SHA-256, SHA-384 or SHA-512");
	if (u === keyHashName(t.algorithm)) return successResult(t);
	if (!t.extractable) return failureResult("key_not_extractable", "Changing the RSA digest requires an extractable key");
	let d = t.type === "private" ? "pkcs8" : "spki";
	try {
		let e = await reimportRsaExport(d, new Uint8Array(await getCrypto().subtle.exportKey(d, t)), {
			name: l,
			hash: u
		}, t.usages);
		return successResult(e);
	} catch (e) {
		return rethrowIfInvariant(e), failureResult("provider_failure", "WebCrypto could not reimport the RSA key");
	}
}
/**
* Consume a fresh, extractable WebCrypto export. This operation owns the
* supplied buffer and clears it on every exit, including a failed retry.
*/
async function reimportRsaExport(e, n, i, a) {
	let o, importWithHash = (t) => getCrypto().subtle.importKey(e, t, i, !0, a);
	try {
		return await importWithHash(n);
	} catch (r$1) {
		if (!(r$1 instanceof DOMException) || r$1.name !== "DataError" || i.name === r["pkcs1-v1_5"]) throw r$1;
		let { rsaRebindDer: a } = await import("./pem-b8477ae9.js").then((n) => n.N);
		if (o = a(n, e, i.name), o === n) throw r$1;
		return await importWithHash(o);
	} finally {
		n.fill(0), o !== n && o?.fill(0);
	}
}
export { c as KEY_IMPORT_REASONS, decryptRsaOaep, decryptRsaOaepOrThrow, derivePublicKey, encryptRsaOaep, encryptRsaOaepOrThrow, exportBinaryBase64, exportEncryptedPkcs1Pem, exportEncryptedPkcs8Der, exportEncryptedPkcs8Pem, exportEncryptedSec1Pem, exportPkcs1Der, exportPkcs1Pem, exportPkcs8Der, exportPkcs8Pem, exportPrivateJwk, exportPublicJwk, exportSec1Der, exportSec1Pem, exportSpkiDer, exportSpkiPem, generateKeyPair, importEncryptedPkcs1Pem, importEncryptedPkcs1PemOrThrow, importEncryptedPkcs8Der, importEncryptedPkcs8DerOrThrow, importEncryptedPkcs8Pem, importEncryptedPkcs8PemOrThrow, importEncryptedSec1Pem, importEncryptedSec1PemOrThrow, importPkcs1Der, importPkcs1DerOrThrow, importPkcs1Pem, importPkcs1PemOrThrow, importPkcs8Base64, importPkcs8Base64OrThrow, importPkcs8Der, importPkcs8DerOrThrow, importPkcs8Pem, importPkcs8PemOrThrow, importPrivateJwk, importPrivateJwkOrThrow, importPrivateKeyPem, importPrivateKeyPemOrThrow, importPublicJwk, importPublicJwkOrThrow, importSec1Der, importSec1DerOrThrow, importSec1Pem, importSec1PemOrThrow, importSpkiBase64, importSpkiBase64OrThrow, importSpkiDer, importSpkiDerOrThrow, importSpkiPem, importSpkiPemOrThrow, inspectEncryptedPkcs8Der, parsePbes2AlgorithmIdentifier, rebindRsaHash, verifyKeyPair, wrapKeyPair };
