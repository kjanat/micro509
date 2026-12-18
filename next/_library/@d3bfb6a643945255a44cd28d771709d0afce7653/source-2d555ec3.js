import { i as parseCertificateDerOrThrow, n as parseCertificateChainPemOrThrow, o as parseCertificatePemOrThrow } from "./read-853b1222.js";
// ../../dist/x509/source.js
/** Normalizes a PEM bundle or single DER certificate source into parsed certificates. */
function parseCertificatesFromSource(n, r) {
	return typeof n == "string" ? parseCertificateChainPemOrThrow(n, r) : [parseCertificateDerOrThrow(new Uint8Array(n), r)];
}
/** Normalizes a PEM, DER, or already-parsed certificate source into one parsed certificate. */
function parseCertificateFromSource(e, r) {
	return typeof e == "string" ? parseCertificatePemOrThrow(e, r) : hasParsedCertificateShape(e) ? e : parseCertificateDerOrThrow(new Uint8Array(e), r);
}
function hasParsedCertificateShape(e) {
	return "subjectPublicKeyInfoDer" in e;
}
export { parseCertificateFromSource as n, parseCertificatesFromSource as r, hasParsedCertificateShape as t };
