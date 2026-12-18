import { C as getCrypto, l as isRsaOaepInput, m as toGenerateKeyAlgorithm } from "./import-717fc2cb.js";
import { p as base64Encode, s as pemEncode } from "./pem-e3dff8ac.js";
import { t as exportPkcs8Der } from "./pkcs8-cfd5dbfb.js";
import { t as exportSpkiDer } from "./spki-200426a7.js";
// ../../dist/keys/generate.js
/** WebCrypto key generation and key pair export methods. @module */
/**
* Generate an asymmetric key pair for signing and verification, or — with
* `{ kind: 'rsa', scheme: 'oaep' }` — for RSA-OAEP encryption and decryption.
*
* @example
* ```ts
* const ecKeys = await generateKeyPair({ kind: 'ecdsa', curve: 'P-384' });
* const rsaKeys = await generateKeyPair({ kind: 'rsa', modulusLength: 4096 });
* const edKeys = await generateKeyPair({ kind: 'ed25519' });
* const oaepKeys = await generateKeyPair({ kind: 'rsa', scheme: 'oaep' });
*
* // Default: ECDSA P-256
* const keys = await generateKeyPair();
* const pem = await keys.exportPkcs8Pem();
* ```
*/
async function generateKeyPair(t = {
	kind: "ecdsa",
	curve: "P-256"
}) {
	let i = getCrypto().subtle, a = isRsaOaepInput(t) ? ["encrypt", "decrypt"] : ["sign", "verify"], o = await i.generateKey(toGenerateKeyAlgorithm(t), !0, a);
	if (!("publicKey" in o) || !("privateKey" in o)) throw Error("Expected an asymmetric key pair");
	return wrapKeyPair(o.publicKey, o.privateKey);
}
/**
* Give existing WebCrypto keys the same export helpers as {@linkcode generateKeyPair}.
*
* This only attaches export methods. Each key keeps its original `extractable`
* flag. If the keys came from separate sources, call {@linkcode verifyKeyPair}
* first to check that they work together.
*
* @example
* ```ts
* const privateKey = await importPrivateKeyPemOrThrow(pem);
* const publicKey = await derivePublicKey(privateKey);
* const keys = wrapKeyPair(publicKey, privateKey);
* ```
*/
function wrapKeyPair(t, n) {
	return {
		publicKey: t,
		privateKey: n,
		exportSpkiDer() {
			return exportSpkiDer(t);
		},
		async exportSpkiPem() {
			return pemEncode("PUBLIC KEY", await this.exportSpkiDer());
		},
		exportPkcs8Der() {
			return exportPkcs8Der(n);
		},
		async exportPkcs8Pem() {
			return pemEncode("PRIVATE KEY", await this.exportPkcs8Der());
		},
		exportPublicJwk() {
			return getCrypto().subtle.exportKey("jwk", t);
		},
		exportPrivateJwk() {
			return getCrypto().subtle.exportKey("jwk", n);
		}
	};
}
/**
* Export a key as raw base64 (no PEM headers).
*
* Returns SPKI-encoded base64 for public keys, PKCS#8-encoded base64 for private keys.
* Useful for compact storage or transmission where PEM overhead is undesirable.
*
* @throws {Error} If the key is a symmetric/secret key
*
* @see {@linkcode importSpkiBase64} for public key import
* @see {@linkcode importPkcs8Base64} for private key import
*/
async function exportBinaryBase64(e) {
	if (e.type === "public") return base64Encode(await exportSpkiDer(e));
	if (e.type === "private") return base64Encode(await exportPkcs8Der(e));
	throw Error("Cannot export secret/symmetric CryptoKey");
}
export { generateKeyPair as n, wrapKeyPair as r, exportBinaryBase64 as t };
