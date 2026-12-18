import { at as decodeRefusalOf, ot as i } from "./asn1-af62fcb0.js";
import { m as ecdsaCurveByName } from "./digests-a92bf516.js";
import { i as rawEcdsaSignatureToDer, n as derEcdsaSignatureToRaw } from "./ecdsa-7f5a08a9.js";
import { c as verifySignedDataWithKeyDetailed, r as canonicalSignatureOid } from "./sig-verify-6aac2613.js";
import { n as getSignatureAlgorithm, r as signBytes } from "./signing-1110379e.js";
// ../../dist/crypto/crypto.js
/**
* Sign and verify with caller-supplied WebCrypto keys, and convert ECDSA
* signatures between DER `ECDSA-Sig-Value` and fixed-width raw encodings.
*
* @module
*/
/**
* Verifies a detached signature using an existing WebCrypto public key without
* exporting or importing it. Repeated calls may reuse non-extractable keys.
* Signature algorithms and parameters follow {@linkcode verifySignature}; RSA
* scheme and hash must match the key. ECDSA encoding is explicit and never retried.
* Returns the same validity, unsupported-parameter, operational-error and decoding-limit
* branches as {@linkcode verifySignature}.
*/
async function verifySignatureWithKey(n) {
	try {
		return await verifySignedDataWithKeyDetailed(n.publicKey, canonicalSignatureOid(n.signatureAlgorithm.oid), n.signatureAlgorithm.parametersDer, n.signature, n.data, n.signatureEncoding);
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
* Signs `data` with a WebCrypto private key and returns the signature beside
* the resolved `AlgorithmIdentifier` material for embedding in a signed
* structure.
*
* The algorithm is inferred from the key (RSASSA-PKCS1-v1_5, ECDSA, Ed25519);
* RSA-PSS keys require an explicit `{ kind: 'rsa-pss' }` profile. ECDSA
* signatures are returned DER-encoded. Throws on unsupported key algorithms.
*/
async function signData(e, t, n) {
	let r = getSignatureAlgorithm(e, n), i = await signBytes(e, r, t);
	return r.parameters === void 0 ? {
		signature: i,
		algorithmOid: r.algorithmOid
	} : {
		signature: i,
		algorithmOid: r.algorithmOid,
		parametersDer: r.parameters
	};
}
/**
* Converts a DER `ECDSA-Sig-Value` (RFC 5480: SEQUENCE of INTEGERs r and s)
* to the fixed-width raw `r || s` encoding WebCrypto and JOSE use.
* Throws on malformed DER or integers too large for the curve.
*/
function ecdsaSignatureDerToRaw(e, t) {
	return derEcdsaSignatureToRaw(e, ecdsaPartLength(t));
}
/**
* Converts a fixed-width raw `r || s` ECDSA signature to the DER
* `ECDSA-Sig-Value` encoding X.509 and CMS structures embed.
* Throws when the input length does not match the curve.
*/
function ecdsaSignatureRawToDer(e, t) {
	return rawEcdsaSignatureToDer(e, ecdsaPartLength(t));
}
/** Byte width of one ECDSA signature integer for the given curve. */
function ecdsaPartLength(e) {
	let t = ecdsaCurveByName(e);
	if (t === void 0) throw Error(`Unhandled EcNamedCurve: ${String(e)}`);
	return t.size;
}
export { verifySignatureWithKey as i, ecdsaSignatureRawToDer as n, signData as r, ecdsaSignatureDerToRaw as t };
