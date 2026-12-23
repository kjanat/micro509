import { parsePbes2AlgorithmIdentifier } from "./pbes2-f70a96f1.js";
import { derivePublicKey, exportPkcs8Der, exportPkcs8Pem, importPkcs8Base64, importPkcs8Base64OrThrow, importPkcs8Der, importPkcs8DerOrThrow, importPkcs8Pem, importPkcs8PemOrThrow } from "./pkcs8-cfd5dbfb.js";
import { exportBinaryBase64, generateKeyPair, wrapKeyPair } from "./generate-a7c62751.js";
import { c, getCrypto, isRsaAlgorithm, keyHashName, r } from "./import-717fc2cb.js";
import { exportPrivateJwk, exportPublicJwk, importPrivateJwk, importPrivateJwkOrThrow, importPublicJwk, importPublicJwkOrThrow } from "./jwk-e6a092af.js";
import { decryptRsaOaep, decryptRsaOaepOrThrow, encryptRsaOaep, encryptRsaOaepOrThrow } from "./oaep-d3fa9b40.js";
import { verifyKeyPair } from "./pair-58c0e21b.js";
import { exportEncryptedPkcs1Pem, exportEncryptedPkcs8Der, exportEncryptedPkcs8Pem, exportEncryptedSec1Pem, exportPkcs1Der, exportPkcs1Pem, exportSec1Der, exportSec1Pem, exportSpkiPem, importEncryptedPkcs1Pem, importEncryptedPkcs1PemOrThrow, importEncryptedPkcs8Der, importEncryptedPkcs8DerOrThrow, importEncryptedPkcs8Pem, importEncryptedPkcs8PemOrThrow, importEncryptedSec1Pem, importEncryptedSec1PemOrThrow, importPkcs1Der, importPkcs1DerOrThrow, importPkcs1Pem, importPkcs1PemOrThrow, importPrivateKeyPem, importPrivateKeyPemOrThrow, importSec1Der, importSec1DerOrThrow, importSec1Pem, importSec1PemOrThrow, importSpkiBase64, importSpkiBase64OrThrow, importSpkiPem, importSpkiPemOrThrow, inspectEncryptedPkcs8Der } from "./pem-67b91bd7.js";
import { normalizeSha2Digest } from "./digests-a92bf516.js";
import { failureResult, rethrowIfInvariant, successResult } from "./result-7929c1dd.js";
import { exportSpkiDer, importSpkiDer, importSpkiDerOrThrow } from "./spki-200426a7.js";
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
		let { rsaRebindDer: a } = await import("./pem-67b91bd7.js").then((n) => n.rsa_der_exports);
		if ((o = a(n, e, i.name)) === n) throw r$1;
		return await importWithHash(o);
	} finally {
		n.fill(0), o !== n && o?.fill(0);
	}
}
export { c as KEY_IMPORT_REASONS, decryptRsaOaep, decryptRsaOaepOrThrow, derivePublicKey, encryptRsaOaep, encryptRsaOaepOrThrow, exportBinaryBase64, exportEncryptedPkcs1Pem, exportEncryptedPkcs8Der, exportEncryptedPkcs8Pem, exportEncryptedSec1Pem, exportPkcs1Der, exportPkcs1Pem, exportPkcs8Der, exportPkcs8Pem, exportPrivateJwk, exportPublicJwk, exportSec1Der, exportSec1Pem, exportSpkiDer, exportSpkiPem, generateKeyPair, importEncryptedPkcs1Pem, importEncryptedPkcs1PemOrThrow, importEncryptedPkcs8Der, importEncryptedPkcs8DerOrThrow, importEncryptedPkcs8Pem, importEncryptedPkcs8PemOrThrow, importEncryptedSec1Pem, importEncryptedSec1PemOrThrow, importPkcs1Der, importPkcs1DerOrThrow, importPkcs1Pem, importPkcs1PemOrThrow, importPkcs8Base64, importPkcs8Base64OrThrow, importPkcs8Der, importPkcs8DerOrThrow, importPkcs8Pem, importPkcs8PemOrThrow, importPrivateJwk, importPrivateJwkOrThrow, importPrivateKeyPem, importPrivateKeyPemOrThrow, importPublicJwk, importPublicJwkOrThrow, importSec1Der, importSec1DerOrThrow, importSec1Pem, importSec1PemOrThrow, importSpkiBase64, importSpkiBase64OrThrow, importSpkiDer, importSpkiDerOrThrow, importSpkiPem, importSpkiPemOrThrow, inspectEncryptedPkcs8Der, parsePbes2AlgorithmIdentifier, rebindRsaHash, verifyKeyPair, wrapKeyPair };
