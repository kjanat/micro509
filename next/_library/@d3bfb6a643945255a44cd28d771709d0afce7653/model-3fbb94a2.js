import { c as rethrowIfInvariant, s as n, u as throwMicro509Error } from "./result-7929c1dd.js";
import { A as generalizedTime, B as octetString, E as concatBytes, F as implicitPrimitiveContext, I as integer, L as integerFromNumber, O as enumeratedFromNumber, P as implicitConstructedContext, Q as tlv, S as bitString, Z as time, at as decodeRefusalOf, k as explicitContext, m as hexToBytes, q as sequence, st as rethrowDecodeRefusal, z as objectIdentifier } from "./asn1-af62fcb0.js";
import { t as t$1 } from "./oids-f369440c.js";
import { p as base64Encode, s as pemEncode } from "./pem-e3dff8ac.js";
import { $t as encodeExtension, B as encodeAuthorityKeyIdentifier, G as encodeCrlDistributionPoints, K as encodeDistributionPointName, V as issuerKeyIdentifier, ct as encodeDistributionPointReasonFlagsContent, rt as isNameInputEmpty, tt as encodeName } from "./read-853b1222.js";
import { a as getVerifySignatureConfigResult, n as callerVerification, o as resolveSignatureVerifiers } from "./sig-verify-6aac2613.js";
import { n as getSignatureAlgorithm, r as signBytes, t as encodeAlgorithmIdentifier } from "./signing-1110379e.js";
import { A as checkCertificateRevocationAgainstCrlsBy, B as normalizeCrl, D as encodeOcspCertId, E as encodeOcspNonceExtensions, G as e$1, K as revocationReasonFromCode, L as normalizeCertificate, M as signedCrlKey, O as findOcspEntry, R as assertClockSkew, j as distinctSignedCrls, k as hashOcspPublicKey, q as coversAllDistributionPointReasons, r as validateOcspResponseWith, z as assertCrlMaxAge } from "./chain-bd739556.js";
// ../../dist/revocation/evidence/certificate.js
/**
* Check single-certificate evidence in order, sharing delta CRLs and their attempt budget.
*
* @module
*/
/** The checks of `evidence` in order, up to the first that revokes `certificate`. */
async function checkRevocationEvidence(e, t, n) {
	let r = t.map((e) => e.kind === "crl" ? parseCrlEvidence(e) : void 0), i = distinctSignedCrls(r.flatMap((e) => [e?.crl, e?.deltaCrl].flatMap((e) => e?.kind === "parsed" && e.crl.baseCrlNumber !== void 0 ? [e.crl] : []))), a = { remaining: 32 }, s = /* @__PURE__ */ new Set(), c = [];
	for (let [o, l] of t.entries()) {
		let t = l.kind === "ocsp" ? [await checkCertificateRevocationWithOcsp(e, l, n, a)] : await checkCrlEvidenceEntry(r[o], s, (t) => checkCertificateRevocationWithCrl(e, t, i, n, a));
		if (c.push(...t), t.some((e) => e.status === "revoked")) return c;
	}
	return c;
}
/**
* The checks of one CRL evidence entry: its CRLs that do not decode, then
* `check` on each complete CRL not in `checked`, up to the first that revokes.
*/
async function checkCrlEvidenceEntry(e, t, n) {
	if (e === void 0) return [];
	let r = [e.deltaCrl, e.crl].flatMap((e) => e?.kind === "indeterminate" ? [e.check] : []);
	for (let i of completeCrlsOf(e)) {
		let e = signedCrlKey(i);
		if (t.has(e)) continue;
		t.add(e);
		let a = await n(i);
		if (r.push(a), a.status === "revoked") break;
	}
	return r;
}
/**
* The CRLs of one evidence entry to check as complete CRLs: its `crl`, and
* its `deltaCrl` when that carries no delta CRL indicator. A delta CRL in
* `crl` is still checked, which reports it as no complete CRL.
*/
function completeCrlsOf(e) {
	return [...e.crl.kind === "parsed" ? [e.crl.crl] : [], ...e.deltaCrl?.kind === "parsed" && e.deltaCrl.crl.baseCrlNumber === void 0 ? [e.deltaCrl.crl] : []];
}
function undecodableEvidence(t, n$1) {
	rethrowIfInvariant(n$1);
	let a = decodeRefusalOf(n$1, n);
	return {
		status: "indeterminate",
		detail: {
			kind: t,
			code: a?.code ?? "malformed",
			message: a?.message ?? `${t.toUpperCase()} evidence input is malformed`
		}
	};
}
/** A CRL evidence entry's complete and delta CRLs, each decoded on its own. */
function parseCrlEvidence(e) {
	return {
		crl: parseOneCrl(e.crl),
		deltaCrl: e.deltaCrl === void 0 ? void 0 : parseOneCrl(e.deltaCrl)
	};
}
function parseOneCrl(e) {
	try {
		return {
			kind: "parsed",
			crl: normalizeCrl(e)
		};
	} catch (e) {
		return {
			kind: "indeterminate",
			check: undecodableEvidence("crl", e)
		};
	}
}
/**
* Checks one complete CRL from `evidence`, updated by the newest delta CRL
* among every delta CRL in `evidence` that applies to it, as chain revocation
* does. A delta CRL that cannot settle the status yields `delta_crl_unusable`.
*/
async function checkCertificateRevocationWithCrl(e, n, r, i, o) {
	let s = await checkCertificateRevocationAgainstCrlsBy(i, n, r, {
		kind: "certificate",
		certificate: e.issuerCertificate
	}, {
		...e.at === void 0 ? {} : { at: e.at },
		...e.clockSkewMs === void 0 ? {} : { clockSkewMs: e.clockSkewMs },
		...e.crlMaxAgeMs === void 0 ? {} : { maxAgeMs: e.crlMaxAgeMs },
		...e.unrecognizedReasonCode === void 0 ? {} : { unrecognizedReasonCode: e.unrecognizedReasonCode },
		...e.unreadSupersededDeltaCrls === void 0 ? {} : { unreadSupersededDeltaCrls: e.unreadSupersededDeltaCrls }
	}, callerVerification(e.signatureVerifiers), [o]);
	return s.kind === "checked" ? crlEvidenceCheck(s.result) : {
		status: "indeterminate",
		detail: s.reason === "retry_limit" ? {
			kind: "crl",
			code: "delta_crl_retry_limit_exceeded",
			message: "A delta CRL candidate remained unread after the attempt limit"
		} : {
			kind: "crl",
			code: "delta_crl_unusable",
			message: "An applicable delta CRL could not settle the certificate status"
		}
	};
}
/** The evidence check for one CRL result. */
function crlEvidenceCheck(e) {
	return e.ok ? e.value.status === "revoked" ? {
		status: "revoked",
		result: {
			status: "revoked",
			kind: "crl",
			message: "Certificate is revoked according to CRL evidence",
			revokedAt: e.value.revocationDate,
			...e.value.reasonCode === void 0 ? {} : { revocationReason: e.value.reasonCode }
		}
	} : {
		status: "good",
		result: {
			status: "good",
			kind: "crl",
			message: "Certificate is not revoked according to CRL evidence"
		},
		coveredReasons: e.value.coveredReasons
	} : {
		status: "indeterminate",
		detail: {
			kind: "crl",
			code: e.code,
			message: e.message,
			...e.details?.reason === void 0 ? {} : { reason: e.details.reason }
		}
	};
}
/** The {@linkcode validateOcspResponseWith} input for one OCSP evidence entry. */
function ocspEvidenceValidationInput(e, t) {
	return {
		response: t.response,
		issuerCertificate: e.issuerCertificate,
		...t.request === void 0 ? {} : { request: t.request },
		...t.responderCertificate === void 0 ? {} : { responderCertificate: t.responderCertificate },
		...e.at === void 0 ? {} : { at: e.at },
		...e.clockSkewMs === void 0 ? {} : { clockSkewMs: e.clockSkewMs },
		...e.ocspProfile === void 0 ? {} : { profile: e.ocspProfile },
		...e.ocspResponderRevocation === void 0 ? {} : { responderRevocationPolicy: e.ocspResponderRevocation },
		responderRevocationCrls: (e.evidence ?? []).flatMap((e) => e.kind === "crl" ? e.deltaCrl === void 0 ? [e.crl] : [e.crl, e.deltaCrl] : []),
		...e.crlMaxAgeMs === void 0 ? {} : { responderRevocationCrlMaxAgeMs: e.crlMaxAgeMs },
		...e.unrecognizedReasonCode === void 0 ? {} : { responderRevocationUnrecognizedReasonCode: e.unrecognizedReasonCode },
		...e.unreadSupersededDeltaCrls === void 0 ? {} : { responderRevocationUnreadSupersededDeltaCrls: e.unreadSupersededDeltaCrls },
		...e.signatureVerifiers === void 0 ? {} : { signatureVerifiers: e.signatureVerifiers }
	};
}
/**
* Evaluates a single OCSP evidence entry via {@linkcode validateOcspResponseWith},
* spending delta CRL checks of a delegated responder from `budget`.
*/
async function checkCertificateRevocationWithOcsp(e, t, r, i) {
	let a = await validateOcspResponseWith(ocspEvidenceValidationInput(e, t), {
		verifiers: resolveSignatureVerifiers(e.signatureVerifiers),
		deltaBudget: i
	});
	if (!a.ok) return {
		status: "indeterminate",
		detail: {
			kind: "ocsp",
			code: a.code,
			message: a.message
		}
	};
	let o = findOcspEntry(a.value, r);
	return o === void 0 ? {
		status: "indeterminate",
		detail: {
			kind: "ocsp",
			code: "certificate_status_missing",
			message: "OCSP response does not include certificate status for the target certificate"
		}
	} : o.certStatus === "revoked" ? e.unrecognizedReasonCode === "reject" && typeof revocationReasonFromCode(o.revocationReasonCode) == "object" ? {
		status: "indeterminate",
		detail: {
			kind: "ocsp",
			code: "reason_code_unrecognized",
			message: `OCSP response carries unrecognized reason code ${String(o.revocationReasonCode)}`
		}
	} : {
		status: "revoked",
		result: {
			status: "revoked",
			kind: "ocsp",
			message: "Certificate is revoked according to OCSP evidence",
			...o.revokedAt === void 0 ? {} : { revokedAt: o.revokedAt },
			...o.revocationReasonCode === void 0 ? {} : { revocationReasonCode: o.revocationReasonCode }
		}
	} : o.certStatus === "good" ? {
		status: "good",
		result: {
			status: "good",
			kind: "ocsp",
			message: "Certificate is not revoked according to OCSP evidence"
		}
	} : {
		status: "indeterminate",
		detail: {
			kind: "ocsp",
			code: "certificate_status_unknown",
			message: "OCSP responder returned certificate status unknown"
		}
	};
}
// ../../dist/revocation/certificate.js
/**
* Settle a single certificate's status in evidence order, retaining indeterminate results.
*
* @module
*/
/**
* Evaluates all provided CRL and OCSP evidence to determine the certificate's
* revocation status. Returns the first `revoked` if any. Otherwise an OCSP
* `good` settles the status, then a CRL `good` once the CRLs together cover
* every revocation reason, else `indeterminate` with diagnostic details about
* each indeterminate evidence.
* Each CRL in `evidence` counts as a delta CRL when it carries the delta CRL
* indicator and as a complete CRL otherwise, whichever field holds it. Each
* distinct complete CRL is checked once, updated by the newest delta CRL
* among them that applies to it, as `checkChainRevocation` does, within the
* same attempt limits, which the CRL checks of delegated OCSP responders
* share. A delta CRL that cannot settle the status records
* `delta_crl_unusable` in `details.indeterminateEvidence`, and a candidate
* the limits leave unread that counts under `unreadSupersededDeltaCrls`
* records `delta_crl_retry_limit_exceeded` there; either keeps other evidence
* from settling the status as `good`. Unless other evidence revokes the
* certificate, the result is then `indeterminate` with the top-level code
* `revocation_status_indeterminate`.
* A certificate carrying noRevAvail is `skipped` without consulting evidence
* (RFC 9608 §4). One carrying id-pkix-ocsp-nocheck is still checked against
* the evidence, which may list it as revoked.
*
* @example
* ```ts
* import { checkCertificateRevocation } from 'micro509';
*
* const result = await checkCertificateRevocation({
*   certificate: leafPem,
*   issuerCertificate: caPem,
*   evidence: [{ kind: 'crl', crl: crlPem }],
* });
* if (result.ok && result.value.status === 'revoked') {
*   console.log('revoked at', result.value.revokedAt);
* }
* ```
*/
async function checkCertificateRevocation(e) {
	let n = {
		...e,
		at: e.at ?? /* @__PURE__ */ new Date()
	};
	assertCrlMaxAge(n.crlMaxAgeMs), assertClockSkew(n.clockSkewMs), resolveSignatureVerifiers(n.signatureVerifiers);
	let r = n.evidence ?? [], i = r.map((e) => e.kind);
	if (carriesNoRevAvail(n.certificate)) return revocationSuccess({
		status: "skipped",
		skipReason: "no_rev_avail",
		message: "Certificate carries noRevAvail, so no revocation evidence applies"
	});
	if (r.length === 0) return revocationSuccess({
		status: "indeterminate",
		code: "revocation_evidence_missing",
		message: "No CRL or OCSP evidence provided",
		details: {
			checkedSources: i,
			indeterminateEvidence: []
		}
	});
	let l;
	try {
		l = normalizeCertificate(n.certificate);
	} catch (e) {
		return undecodableCertificateResult(e, i);
	}
	let u, d, f = /* @__PURE__ */ new Set(), p = [];
	for (let e of await checkRevocationEvidence(n, r, l)) {
		if (e.status === "revoked") return revocationSuccess(e.result);
		if (e.status === "good") {
			if (e.coveredReasons === void 0) u ??= e.result;
			else {
				d ??= e.result;
				for (let t of e.coveredReasons) f.add(t);
			}
		} else p.push(e.detail);
	}
	return settleRevocationEvidence(u, d, f, p, i);
}
/** The result once no evidence revoked the certificate outright. */
function settleRevocationEvidence(e, t, n, r, a) {
	let o = r.some((e) => e.code === "reason_code_unrecognized" || e.code === "delta_crl_unusable" || e.code === "delta_crl_retry_limit_exceeded");
	return e !== void 0 && !o ? revocationSuccess(e) : t !== void 0 && !o && coversAllDistributionPointReasons(n) ? revocationSuccess(t) : (t !== void 0 && !coversAllDistributionPointReasons(n) && r.push({
		kind: "crl",
		code: "reason_coverage_incomplete",
		message: "CRL evidence covers only some revocation reasons"
	}), revocationSuccess({
		status: "indeterminate",
		code: "revocation_status_indeterminate",
		message: "No revocation evidence established certificate status",
		details: {
			checkedSources: a,
			indeterminateEvidence: r
		}
	}));
}
function undecodableCertificateResult(t, r) {
	let i = decodeRefusalOf(t, n);
	return revocationSuccess({
		status: "indeterminate",
		code: i?.code ?? "malformed",
		message: i?.message ?? "Certificate input is malformed",
		details: {
			checkedSources: r,
			indeterminateEvidence: []
		}
	});
}
/** Whether `source` parses and carries noRevAvail in its signed DER. */
function carriesNoRevAvail(e) {
	try {
		return normalizeCertificate(e).noRevAvail === !0;
	} catch (e) {
		return rethrowIfInvariant(e), !1;
	}
}
/** Wraps a value into a successful `CheckCertificateRevocationResult`. */
function revocationSuccess(e) {
	return {
		ok: !0,
		value: e
	};
}
// ../../dist/revocation/crl/issue.js
/**
* Issue a signed X.509 v2 complete or delta CRL with its extensions and revoked entries.
*
* @module
*/
/**
* Signs and encodes an X.509 v2 CRL.
*
* Always embeds the Authority Key Identifier and CRLNumber extensions
* (RFC 5280 §5.2), plus delta CRL indicator, issuing distribution point and
* freshest-CRL extensions as configured.
*
* @example
* ```ts
* import { createCertificateRevocationList } from 'micro509';
*
* const crl = await createCertificateRevocationList({
*   issuer: { commonName: 'Example CA' },
*   signerPrivateKey: caPrivateKey,
*   issuerCertificate: caCertificatePem,
*   thisUpdate: new Date('2025-01-01'),
*   nextUpdate: new Date('2025-02-01'),
*   crlNumber: 42,
*   revokedCertificates: [
*     { serialNumber: revokedSerial, reasonCode: 'keyCompromise' },
*   ],
* });
* // crl.pem, crl.der, crl.base64
* ```
*/
async function createCertificateRevocationList(e) {
	isNameInputEmpty(e.issuer) && throwCrlEncoderError("issuer_distinguished_name_empty", "issuer must be a non-empty distinguished name");
	let t = issuerCertificateOf(e.issuerCertificate), i = encodeCrlNumber(e.crlNumber, "crlNumber"), a = e.baseCrlNumber === void 0 ? void 0 : encodeCrlNumber(e.baseCrlNumber, "baseCrlNumber"), o = getSignatureAlgorithm(e.signerPrivateKey), s = e.thisUpdate ?? /* @__PURE__ */ new Date(), d = e.nextUpdate;
	assertCrlDate(s, "thisUpdate"), assertCrlDate(d, "nextUpdate");
	for (let t of e.revokedCertificates ?? []) assertCrlDate(t.revocationDate, "revocationDate"), assertCrlDate(t.invalidityDate, "invalidityDate");
	Math.floor(d.getTime() / 1e3) <= Math.floor(s.getTime() / 1e3) && throwCrlEncoderError("next_update_not_after_this_update", "nextUpdate must be at least one second later than thisUpdate");
	let f = buildCrlExtensions(t, i, a, e.issuingDistributionPoint, e.freshestCrlDistributionPoints), v = e.revokedCertificates ?? [], y = v.length === 0 ? [] : [sequence(v.map((e) => createRevokedCertificate(e, s)))], b = sequence([
		integerFromNumber(1),
		encodeAlgorithmIdentifier(o),
		encodeName(e.issuer),
		time(s),
		time(d),
		...y,
		explicitContext(0, sequence(f))
	]), x = await signBytes(e.signerPrivateKey, o, b), S = sequence([
		b,
		encodeAlgorithmIdentifier(o),
		bitString(x)
	]);
	return {
		der: S,
		pem: pemEncode("X509 CRL", S),
		base64: base64Encode(S)
	};
}
/** Assembles the CRL-level v2 extensions (AKI, CRLNumber, deltaCRLIndicator, IDP, freshestCRL). */
function buildCrlExtensions(e, t, n, r, i) {
	let a = [encodeExtension(t$1.authorityKeyIdentifier, encodeAuthorityKeyIdentifier(issuerKeyIdentifier(e))), encodeExtension(t$1.cRLNumber, t)];
	return n !== void 0 && a.push(encodeExtension(t$1.deltaCRLIndicator, n, !0)), r !== void 0 && a.push(encodeExtension(t$1.issuingDistributionPoint, encodeIssuingDistributionPoint(r), !0)), i !== void 0 && i.length > 0 && a.push(encodeExtension(t$1.freshestCRL, encodeCrlDistributionPoints(i))), a;
}
/** DER-encodes a single revokedCertificate SEQUENCE (serial, date, optional extensions). */
function createRevokedCertificate(e, t) {
	let n = buildRevokedCertificateExtensions(e);
	return sequence([
		integer(e.serialNumber),
		time(e.revocationDate ?? t),
		...n.length === 0 ? [] : [sequence(n)]
	]);
}
/** Encodes CRL entry extensions (reasonCode, invalidityDate). */
function buildRevokedCertificateExtensions(e) {
	let t = [];
	return e.reasonCode !== void 0 && t.push(encodeExtension(t$1.cRLReason, tlv(10, Uint8Array.of(e$1[e.reasonCode])))), e.invalidityDate !== void 0 && t.push(encodeExtension(t$1.invalidityDate, generalizedTime(e.invalidityDate))), t;
}
/** Throws a {@link ResultError} for a CRL encoder input-validation failure. */
function throwCrlEncoderError(e, t) {
	throwMicro509Error(e, t);
}
/** The parsed issuer certificate of a CRL being built. */
function issuerCertificateOf(e) {
	try {
		return normalizeCertificate(e);
	} catch (e) {
		return rethrowDecodeRefusal(e, n), throwCrlEncoderError("issuer_certificate_invalid", "issuerCertificate must be a PEM, DER or parsed certificate");
	}
}
/** RFC 5280 §5.2.3 `CRLNumber ::= INTEGER (0..MAX)` as a DER INTEGER of at most 20 content octets. */
function encodeCrlNumber(t, n) {
	let r = typeof t == "bigint" ? t : Number.isSafeInteger(t) ? BigInt(t) : -1n, i = r.toString(16), a = r < 0n ? void 0 : hexToBytes(i.length % 2 == 0 ? i : `0${i}`), o = a?.[0];
	return (a === void 0 || o === void 0 || a.length + +(o >= 128) > 20) && throwCrlEncoderError("crl_number_invalid", `${n} must be a non-negative integer of at most 20 octets (RFC 5280 §5.2.3)`), integer(a);
}
function assertCrlDate(e, t) {
	e !== void 0 && Number.isNaN(e.getTime()) && throwCrlEncoderError("invalid_date", `${t} must be a valid date`);
}
/** DER-encodes an IssuingDistributionPoint extension value. Throws on mutually-exclusive scope flags. */
function encodeIssuingDistributionPoint(e) {
	if ([
		e.onlyContainsUserCerts === !0,
		e.onlyContainsCACerts === !0,
		e.onlyContainsAttributeCerts === !0
	].filter(Boolean).length > 1) throw Error("IssuingDistributionPoint can assert at most one of user, CA, or attribute cert scope");
	let t = [];
	return e.distributionPoint !== void 0 && t.push(implicitConstructedContext(0, encodeDistributionPointName(e.distributionPoint))), e.onlyContainsUserCerts && t.push(implicitPrimitiveContext(1, Uint8Array.of(255))), e.onlyContainsCACerts && t.push(implicitPrimitiveContext(2, Uint8Array.of(255))), e.onlySomeReasons !== void 0 && e.onlySomeReasons.length > 0 && t.push(implicitPrimitiveContext(3, encodeDistributionPointReasonFlagsContent(e.onlySomeReasons))), e.indirectCrl && t.push(implicitPrimitiveContext(4, Uint8Array.of(255))), e.onlyContainsAttributeCerts && t.push(implicitPrimitiveContext(5, Uint8Array.of(255))), sequence(t);
}
// ../../dist/revocation/ocsp/issue.js
/**
* Build OCSP requests and issue signed OCSP responses using matching CertID and nonce encodings.
*
* @module
*/
/**
* Builds a DER-encoded OCSP request containing one or more CertID entries
* and an optional nonce extension.
*
* @example
* ```ts
* import { createOcspRequest } from 'micro509';
*
* const req = await createOcspRequest({
*   requests: [{ certificate: leafPem, issuerCertificate: caPem }],
*   hashAlgorithm: 'SHA-256',
*   nonce: crypto.getRandomValues(new Uint8Array(16)),
* });
* // POST req.der to the OCSP responder URI
* ```
*/
async function createOcspRequest(e) {
	let t = e.hashAlgorithm ?? "SHA-256", n = [];
	for (let r of e.requests) {
		let e = normalizeCertificate(r.certificate), i = normalizeCertificate(r.issuerCertificate);
		n.push(sequence([await encodeOcspCertId(e, i, t)]));
	}
	let i = [sequence(n)];
	e.nonce !== void 0 && i.push(explicitContext(2, encodeOcspNonceExtensions(e.nonce)));
	let a = sequence([sequence(i)]);
	return {
		der: a,
		pem: pemEncode("OCSP REQUEST", a),
		base64: base64Encode(a)
	};
}
/** Throws a {@link ResultError} for an OCSP encoder input-validation failure. */
function throwOcspEncoderError(e, t) {
	throwMicro509Error(e, t);
}
function assertOcspDate(e, t) {
	e !== void 0 && Number.isNaN(e.getTime()) && throwOcspEncoderError("invalid_date", `${t} must be a valid date`);
}
function assertOcspRevocationReasonCode(e) {
	e !== void 0 && !(Number.isSafeInteger(e) && e >= 0) && throwOcspEncoderError("invalid_revocation_reason_code", "revocationReasonCode must be a non-negative integer");
}
/**
* Signs and encodes an OCSP BasicResponse with a `successful` status.
*
* The responder is identified by key hash (SHA-1 of the signer's SubjectPublicKey).
* Use `includedCertificates` to embed the responder's chain for relying parties.
*
* @example
* ```ts
* import { createOcspResponse } from 'micro509';
*
* const resp = await createOcspResponse({
*   signerPrivateKey: responderPrivateKey,
*   signerCertificate: responderCertPem,
*   responses: [
*     {
*       certificate: leafPem,
*       issuerCertificate: caPem,
*       certStatus: 'good',
*       thisUpdate: new Date('2025-01-01'),
*       nextUpdate: new Date('2025-01-08'),
*     },
*   ],
*   nonce: requestNonce,
* });
* // resp.der, resp.pem, resp.base64
* ```
*/
async function createOcspResponse(t) {
	let n = normalizeCertificate(t.signerCertificate), g = getSignatureAlgorithm(t.signerPrivateKey);
	getVerifySignatureConfigResult(g.algorithmOid, g.parameters, n.publicKeyAlgorithmOid, n.publicKeyParametersOid, "signer").ok || throwOcspEncoderError("signer_certificate_key_mismatch", "signerCertificate must carry a public key that verifies the signer key algorithm");
	let _ = t.producedAt ?? /* @__PURE__ */ new Date();
	assertOcspDate(_, "producedAt");
	let x = t.hashAlgorithm ?? "SHA-256", S = [];
	for (let e of t.responses) {
		assertOcspDate(e.thisUpdate, "thisUpdate"), assertOcspDate(e.nextUpdate, "nextUpdate"), assertOcspDate(e.revokedAt, "revokedAt"), assertOcspRevocationReasonCode(e.revocationReasonCode);
		let t = normalizeCertificate(e.certificate), n = normalizeCertificate(e.issuerCertificate);
		S.push(await encodeSingleResponse(t, n, e, x));
	}
	let C = await hashOcspPublicKey("SHA-1", n.subjectPublicKeyInfoDer), w = [
		explicitContext(2, octetString(C)),
		generalizedTime(_),
		sequence(S)
	];
	t.nonce !== void 0 && w.push(explicitContext(1, encodeOcspNonceExtensions(t.nonce)));
	let T = sequence(w), E = await signBytes(t.signerPrivateKey, g, T), D = t.includedCertificates === void 0 ? [] : await Promise.all(t.includedCertificates.map(normalizeCertificate)), O = [
		T,
		encodeAlgorithmIdentifier(g),
		bitString(E)
	];
	D.length > 0 && O.push(explicitContext(0, sequence(D.map((e) => e.der))));
	let k = sequence(O), A = sequence([tlv(10, Uint8Array.of(0)), explicitContext(0, sequence([objectIdentifier(t$1.ocspBasicResponse), octetString(k)]))]);
	return {
		der: A,
		pem: pemEncode("OCSP RESPONSE", A),
		base64: base64Encode(A)
	};
}
/** DER-encodes a SingleResponse (certId, certStatus, thisUpdate, optional nextUpdate). */
async function encodeSingleResponse(e, t, n, a) {
	let o = await encodeOcspCertId(e, t, a), c = encodeOcspCertStatus(n);
	return sequence([
		o,
		c,
		generalizedTime(n.thisUpdate ?? /* @__PURE__ */ new Date()),
		...n.nextUpdate === void 0 ? [] : [explicitContext(0, generalizedTime(n.nextUpdate))]
	]);
}
/** DER-encodes the CertStatus CHOICE (good [0], revoked [1], unknown [2]). */
function encodeOcspCertStatus(e) {
	switch (e.certStatus) {
		case "good": return tlv(128, /* @__PURE__ */ new Uint8Array());
		case "unknown": return tlv(130, /* @__PURE__ */ new Uint8Array());
		case "revoked": {
			let a = [generalizedTime(e.revokedAt ?? e.thisUpdate ?? /* @__PURE__ */ new Date())];
			return e.revocationReasonCode !== void 0 && a.push(explicitContext(0, enumeratedFromNumber(e.revocationReasonCode))), tlv(161, concatBytes(a));
		}
		default: throw Error(`Unhandled CertStatus type: ${String(e)}`);
	}
}
// ../../dist/revocation/discovery.js
/** Extracts OCSP responder URIs from the certificate's Authority Information Access extension. */
function getCertificateOcspResponderUris(t) {
	let n;
	try {
		n = normalizeCertificate(t);
	} catch {
		return [];
	}
	let r = [], i = /* @__PURE__ */ new Set();
	for (let e of n.authorityInfoAccess ?? []) {
		if (e.method !== "ocsp" || e.location.type !== "uri") continue;
		let t = e.location.value;
		i.has(t) || (i.add(t), r.push(t));
	}
	return r;
}
/**
* Merges configured OCSP responders with those discovered from the certificate's
* AIA extension. Configured responders take priority; duplicates are deduplicated by URI.
*/
function resolveOcspResponderCandidates(e) {
	let t = [], n = /* @__PURE__ */ new Map();
	for (let t of e.configuredResponders ?? []) {
		let e = n.get(t.uri);
		(e === void 0 || e.responderCertificate === void 0 && t.responderCertificate !== void 0) && n.set(t.uri, t);
	}
	let r = /* @__PURE__ */ new Set();
	for (let e of n.values()) r.add(e.uri), t.push({
		source: "configured",
		uri: e.uri,
		...e.responderCertificate === void 0 ? {} : { responderCertificate: e.responderCertificate }
	});
	for (let n of getCertificateOcspResponderUris(e.certificate)) r.has(n) || (r.add(n), t.push({
		source: "authorityInfoAccess",
		uri: n
	}));
	return t;
}
// ../../dist/revocation/model.js
/**
* Granular reasons why revocation status could not be determined.
*
* Returned in {@linkcode CertificateRevocationStatus}'s `indeterminateReasons`
* when `status` is `'indeterminate'`. Grouped by category:
*
* - **Evidence not found**: `no_applicable_crl`, `no_applicable_ocsp`
* - **Scope mismatch**: `distribution_point_mismatch`, `issuer_name_mismatch`,
*   `reason_scope_mismatch`, `indirect_crl_scope_mismatch`, `reason_coverage_incomplete`
* - **Signer trust**: `crl_signer_not_found`, `crl_signer_not_authorized`,
*   `crl_signer_revoked`, `crl_signer_indeterminate`, and OCSP equivalents
* - **Freshness**: `crl_expired`, `ocsp_response_expired`,
*   `ocsp_next_update_missing`
* - **Delta CRL**: `delta_crl_unusable` when an authenticated, current delta
*   CRL cannot settle the status, `delta_crl_retry_limit_exceeded` when the
*   attempt limits leave a delta CRL candidate unread that counts under
*   `unreadSupersededDeltaCrls`. Either one outranks a
*   `good` verdict from other evidence.
* - **Reason code**: `crl_reason_code_unrecognized` and
*   `ocsp_reason_code_unrecognized` when evidence revokes the certificate with
*   an unrecognized CRLReason under `unrecognizedReasonCode: 'reject'`. Either
*   one outranks a `good` verdict from other evidence.
*/
const e = [
	"no_applicable_crl",
	"no_applicable_ocsp",
	"distribution_point_mismatch",
	"issuer_name_mismatch",
	"reason_scope_mismatch",
	"indirect_crl_scope_mismatch",
	"reason_coverage_incomplete",
	"crl_signer_not_found",
	"crl_signer_not_authorized",
	"crl_signer_revoked",
	"crl_signer_indeterminate",
	"ocsp_responder_not_found",
	"ocsp_responder_not_authorized",
	"ocsp_responder_revoked",
	"ocsp_responder_indeterminate",
	"crl_expired",
	"ocsp_response_expired",
	"ocsp_next_update_missing",
	"ocsp_status_unknown",
	"delta_crl_unusable",
	"delta_crl_retry_limit_exceeded",
	"crl_reason_code_unrecognized",
	"ocsp_reason_code_unrecognized"
];
const t = [
	"certificate_status_missing",
	"certificate_status_unknown",
	"crl_sign_not_permitted",
	"delta_crl_retry_limit_exceeded",
	"delta_crl_unusable",
	"issuer_mismatch",
	"malformed",
	"next_update_missing",
	"non_applicable",
	"nonce_mismatch",
	"ocsp_signing_missing",
	"reason_code_unrecognized",
	"reason_coverage_incomplete",
	"request_mismatch",
	"responder_id_mismatch",
	"responder_chain_invalid",
	"responder_revoked",
	"responder_revocation_unknown",
	"response_status_invalid",
	"signature_invalid",
	"stale_crl",
	"stale_response",
	"unsupported",
	"limit_exceeded"
];
export { createOcspRequest as a, checkCertificateRevocation as c, resolveOcspResponderCandidates as i, t as n, createOcspResponse as o, getCertificateOcspResponderUris as r, createCertificateRevocationList as s, e as t };
