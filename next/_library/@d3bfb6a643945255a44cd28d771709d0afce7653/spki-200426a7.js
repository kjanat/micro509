import { a as algorithmIdentifierFields, i as spkiFields } from "./spki-0efcb032.js";
import { K as readSequenceChildren, ot as i, p as extractBitStringValue, st as rethrowDecodeRefusal } from "./asn1-af62fcb0.js";
import { C as getCrypto, a as importStage, f as publicKeyUsages, h as toImportAlgorithm, i as importResult, p as resolveKeyImportInput, r as importBackendStage, s as assertRuntimeImportKind, u as keyAlgorithmMetadata } from "./import-717fc2cb.js";
// ../../dist/keys/spki.js
/** DER SubjectPublicKeyInfo import and export. @module */
/**
* Export a public key as DER-encoded SubjectPublicKeyInfo.
*
* @see {@linkcode importSpkiDer} for the inverse operation
* @see {@linkcode exportSpkiPem} for PEM output
*/
async function exportSpkiDer(e) {
	return new Uint8Array(await getCrypto().subtle.exportKey("spki", e));
}
/**
* Import a public key from DER-encoded SubjectPublicKeyInfo.
*
* When `algorithm` is omitted, the algorithm (and, for EC keys, the curve) is
* inferred from the SPKI's own AlgorithmIdentifier — useful for keys whose type
* isn't known ahead of time. Pass `algorithm` to additionally assert that the
* DER matches an expected algorithm.
*
* @param der - DER-encoded SubjectPublicKeyInfo bytes
* @param algorithm - Optional expected algorithm; must match key contents when given
* @returns Extractable CryptoKey with `verify` usage
*
* @throws {Error} If DER is malformed, encodes an unsupported algorithm, or doesn't match `algorithm`
*
* @see {@linkcode exportSpkiDer} for the inverse operation
* @see {@linkcode importSpkiPem} for PEM input
*/
async function importSpkiDerOrThrow(e, t) {
	assertRuntimeImportKind(t, !1);
	let n = importStage("spki", "asn1", "invalid_asn1", () => parseSpkiDer(e)), r = importStage("spki", "algorithm", t === void 0 ? "unsupported_algorithm" : "algorithm_mismatch", () => resolveKeyImportInput(n, t, "spki")), i = toImportAlgorithm(r), a = publicKeyUsages(r), o = new Uint8Array(e);
	return await importBackendStage("spki", (e) => e.importKey("spki", o, i, !0, a));
}
/**
* Import a public key from DER-encoded SubjectPublicKeyInfo.
*
* @see `importSpkiDerOrThrow` for the throwing variant
*/
function importSpkiDer(e, t) {
	return importResult(() => importSpkiDerOrThrow(e, t));
}
function parseSpkiDer(o) {
	try {
		let { algorithm: n, subjectPublicKey: r } = spkiFields(readSequenceChildren(o));
		extractBitStringValue(r);
		let s = readSequenceChildren(o.slice(n.start - n.headerLength, n.end));
		return keyAlgorithmMetadata(algorithmIdentifierFields(s));
	} catch (e) {
		throw rethrowDecodeRefusal(e, i), Error("Malformed SubjectPublicKeyInfo");
	}
}
export { importSpkiDer as n, importSpkiDerOrThrow as r, exportSpkiDer as t };
