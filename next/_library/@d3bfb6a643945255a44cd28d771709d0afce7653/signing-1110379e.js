import { R as nullValue, q as sequence, z as objectIdentifier } from "./asn1-af62fcb0.js";
import { t } from "./oids-f369440c.js";
import { i, s as n } from "./digests-a92bf516.js";
import { r as ecdsaSignatureToDer } from "./ecdsa-7f5a08a9.js";
import { r as rsaPssParametersForHash, t as encodeRsaPssParameters } from "./rsa-pss-4f049975.js";
import { t as signatureOperation } from "./signature-operation-b4fc1013.js";
import { C as getCrypto } from "./import-717fc2cb.js";
// ../../dist/internal/crypto/signing.js
/**
* Signing helpers that map WebCrypto keys and signature profiles to on-wire
* `AlgorithmIdentifier` values. Used by certificate and CSR builders.
*
* @module
*/
/** Resolve a private key and optional profile into a {@linkcode SignatureAlgorithmIdentifier}. */
function getSignatureAlgorithm(t$2, n$1 = {}) {
	let a = signatureOperation(t$2.algorithm);
	if (a.kind === "unsupported") throw Error(a.message);
	let u = a.params;
	if (n$1.kind === "rsa-pss" && a.kind !== "pss") throw Error("RSA-PSS signature profile requires an RSA-PSS private key");
	switch (a.kind) {
		case "ed25519": return {
			algorithmOid: n.oid,
			signParams: u
		};
		case "ecdsa": return {
			algorithmOid: i[a.hash].ecdsaOid,
			hash: a.hash,
			signParams: u,
			ecdsaRawSignatureBytes: a.rawBytes
		};
		case "pkcs1-v1_5": return {
			algorithmOid: i[a.hash].rsaOid,
			hash: a.hash,
			parameters: nullValue(),
			signParams: u
		};
		case "pss": {
			if (n$1.kind !== "rsa-pss") throw Error("RSA-PSS signing requires an explicit signature profile");
			let e = a.hash, t$1 = rsaPssParametersForHash(e);
			if (n$1.saltLength !== void 0 && n$1.saltLength !== t$1.saltLength) throw Error(`Unsupported RSA-PSS saltLength ${n$1.saltLength} for ${e}; expected ${t$1.saltLength}`);
			return {
				algorithmOid: t.rsassaPss,
				hash: e,
				parameters: encodeRsaPssParameters(t$1),
				signParams: u
			};
		}
	}
}
/** DER-encode a {@linkcode SignatureAlgorithmIdentifier} as an ASN.1 `AlgorithmIdentifier` SEQUENCE. */
function encodeAlgorithmIdentifier(e) {
	let r = [objectIdentifier(e.algorithmOid)];
	return e.parameters !== void 0 && r.push(e.parameters), sequence(r);
}
/** Sign `data` and return a DER-encoded signature. ECDSA raw signatures are auto-converted to DER. */
async function signBytes(e, t, n) {
	let r = new Uint8Array(n), i = new Uint8Array(await getCrypto().subtle.sign(t.signParams, e, r));
	return t.ecdsaRawSignatureBytes === void 0 ? i : ecdsaSignatureToDer(i, t.ecdsaRawSignatureBytes);
}
export { getSignatureAlgorithm as n, signBytes as r, encodeAlgorithmIdentifier as t };
