import { K as readSequenceChildren, _ as requireElement, it as decodeFailureResult, r as childrenOf, s as decodeIntegerNumber, u as decodeObjectIdentifier, v as signatureBits } from "./asn1-af62fcb0.js";
import { t } from "./oids-f369440c.js";
import { Z as parseName, c as projectExtensionFields, ln as describePublicKeyAlgorithm, on as parseAlgorithmIdentifier, s as parseExtensionSequence, sn as parseSubjectPublicKeyInfo, un as describeSignatureAlgorithm } from "./read-853b1222.js";
import { o as pemDecodeOrThrow } from "./pem-e3dff8ac.js";
import { c as rethrowIfInvariant, l as successResult, s as n } from "./result-7929c1dd.js";
// ../../dist/x509/csr/read.js
/**
* Decode certification requests and extensionRequest attributes.
*
* @module
*/
/**
* Decode a DER-encoded PKCS#10 CSR into a {@linkcode ParsedCertificateSigningRequest}.
*
* @param der Raw DER bytes of a PKCS#10 certificate signing request.
* @param options Custom extension decoders to apply during parsing.
*/
function parseCertificateSigningRequestDerOrThrow(e, t) {
	let n = readSequenceChildren(e, { maxDepth: 64 });
	if (n.length !== 3) throw Error("Malformed CertificationRequest");
	let a = requireElement(n[0], "CertificationRequestInfo"), s = requireElement(n[1], "signatureAlgorithm"), u = requireElement(n[2], "signatureValue"), d = parseCertificationRequestInfoFields(e, a), f = parseRequestedExtensions(e, d.attributes), p = parseSubjectPublicKeyInfo(e, d.subjectPublicKeyInfo), g = parseAlgorithmIdentifier(e, s), y = projectExtensionFields(f, t);
	return {
		version: d.version,
		certificationRequestInfoDer: e.slice(a.start - a.headerLength, a.end),
		subjectPublicKeyInfoDer: e.slice(d.subjectPublicKeyInfo.start - d.subjectPublicKeyInfo.headerLength, d.subjectPublicKeyInfo.end),
		...signatureBits(u),
		subject: parseName(e, d.subject),
		signatureAlgorithmOid: g.oid,
		signatureAlgorithmName: describeSignatureAlgorithm(g.oid, g.parametersDer),
		...g.parametersDer === void 0 ? {} : { signatureAlgorithmParametersDer: g.parametersDer },
		publicKeyAlgorithmOid: p.oid,
		publicKeyAlgorithmName: describePublicKeyAlgorithm(p.oid, p.parametersOid),
		...p.parametersDer === void 0 ? {} : { publicKeyAlgorithmParametersDer: p.parametersDer },
		...p.parametersOid === void 0 ? {} : { publicKeyParametersOid: p.parametersOid },
		requestedExtensions: f.all,
		...y
	};
}
function parseCertificationRequestInfoFields(n, i) {
	let a = childrenOf(n, i);
	if (a.length !== 4) throw Error("Malformed CertificationRequestInfo");
	let o = requireElement(a[0], "version");
	if (o.tag !== 2) throw Error("version must use INTEGER");
	let s = decodeIntegerNumber(o.value) + 1;
	if (s !== 1) throw Error(`Unsupported CertificationRequestInfo version: ${String(s)}`);
	let c = requireElement(a[3], "attributes");
	if (c.tag !== 160) throw Error("CertificationRequestInfo attributes must use [0]");
	return {
		version: s,
		subject: requireElement(a[1], "subject"),
		subjectPublicKeyInfo: requireElement(a[2], "subjectPublicKeyInfo"),
		attributes: c
	};
}
/**
* Decode a DER-encoded PKCS#10 CSR into a {@linkcode ParsedCertificateSigningRequest}.
*
* @param der Raw DER bytes of a PKCS#10 certificate signing request.
* @param options Custom extension decoders to apply during parsing.
*/
function parseCertificateSigningRequestDer(e, t) {
	try {
		return successResult(parseCertificateSigningRequestDerOrThrow(e, t));
	} catch (e) {
		return rethrowIfInvariant(e), decodeFailureResult(e, n, "Malformed certificate signing request");
	}
}
/**
* Decode a PEM-encoded PKCS#10 CSR into a {@linkcode ParsedCertificateSigningRequest}.
*
* @param pem PEM string with a CERTIFICATE REQUEST block.
* @param options Custom extension decoders to apply during parsing.
*/
function parseCertificateSigningRequestPemOrThrow(e, t) {
	return parseCertificateSigningRequestDerOrThrow(pemDecodeOrThrow("CERTIFICATE REQUEST", e), t);
}
/**
* Decode a PEM-encoded PKCS#10 CSR into a {@linkcode ParsedCertificateSigningRequest}.
*
* @param pem PEM string with a CERTIFICATE REQUEST block.
* @param options Custom extension decoders to apply during parsing.
*/
function parseCertificateSigningRequestPem(e, t) {
	try {
		return successResult(parseCertificateSigningRequestPemOrThrow(e, t));
	} catch (e) {
		return rethrowIfInvariant(e), decodeFailureResult(e, n, "Malformed certificate signing request");
	}
}
/** Extract extensions from the CSR extensionRequest attribute. */
function parseRequestedExtensions(t$1, i) {
	let a;
	for (let o of childrenOf(t$1, i)) {
		if (o.tag !== 48) throw Error("CSR attribute must use SEQUENCE");
		let i = childrenOf(t$1, o);
		if (i.length !== 2) throw Error("Malformed CSR attribute");
		let c = requireElement(i[0], "attribute OID");
		if (c.tag !== 6) throw Error("CSR attribute type must use OBJECT IDENTIFIER");
		let l = requireElement(i[1], "attribute values");
		if (l.tag !== 49) throw Error("CSR attribute values must use SET");
		let u = childrenOf(t$1, l);
		if (u.length === 0) throw Error("CSR attribute values must not be empty");
		if (decodeObjectIdentifier(c.value) !== t.extensionRequest) continue;
		if (a !== void 0) throw Error("extensionRequest attribute must not repeat");
		if (u.length !== 1) throw Error("extensionRequest attribute must contain exactly one value");
		let d = requireElement(u[0], "requested extensions");
		a = parseExtensionSequence(t$1, d, "csr");
	}
	return a ?? { all: [] };
}
export { parseCertificateSigningRequestPemOrThrow as i, parseCertificateSigningRequestDerOrThrow as n, parseCertificateSigningRequestPem as r, parseCertificateSigningRequestDer as t };
