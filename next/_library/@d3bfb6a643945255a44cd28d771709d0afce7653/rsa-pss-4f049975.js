import { G as readRootElement, L as integerFromNumber, R as nullValue, _ as requireElement, k as explicitContext, l as decodeNonNegativeIntegerNumber, ot as i, q as sequence, r as childrenOf, st as rethrowDecodeRefusal, u as decodeObjectIdentifier, z as objectIdentifier } from "./asn1-af62fcb0.js";
import { t } from "./oids-f369440c.js";
import { a as sha2ByName, i as i$1, t as digestByOid } from "./digests-a92bf516.js";
// ../../dist/internal/crypto/rsa-pss.js
/**
* RSA-PSS `AlgorithmIdentifier` parameter parsing, validation, and encoding.
*
* Only the three hash-matched profiles (SHA-256/384/512 with MGF1 and matching salt
* length) are accepted; SHA-1 defaults and mismatched MGF hashes are rejected.
*
* @module
*/
function requirePssDigest(e) {
	let t = sha2ByName(e);
	if (t === void 0) throw Error(`Unhandled RsaPssHash: ${String(e)}`);
	return t;
}
function pssProfile(e) {
	return {
		hash: e,
		mgfHash: e,
		saltLength: i$1[e].bytes,
		trailerField: 1
	};
}
const g = {
	"SHA-256": pssProfile("SHA-256"),
	"SHA-384": pssProfile("SHA-384"),
	"SHA-512": pssProfile("SHA-512")
};
/** Return the canonical {@linkcode RsaPssParameters} profile for a given hash algorithm. */
function rsaPssParametersForHash(e) {
	return { ...g[requirePssDigest(e).name] };
}
/** DER-encode an {@linkcode RsaPssParameters} profile as an ASN.1 RSASSA-PSS-params SEQUENCE. */
function encodeRsaPssParameters(e) {
	let t$1 = requirePssDigest(e.hash).oid, n = encodeHashAlgorithmIdentifier(t$1);
	return sequence([
		explicitContext(0, n),
		explicitContext(1, sequence([objectIdentifier(t.mgf1), encodeHashAlgorithmIdentifier(t$1)])),
		explicitContext(2, integerFromNumber(e.saltLength)),
		...e.trailerField === 1 ? [] : [explicitContext(3, integerFromNumber(e.trailerField))]
	]);
}
/**
* Parse and validate DER-encoded RSASSA-PSS-params.
*
* Returns a typed result: success with a supported profile, unsupported with
* a reason code, or malformed with an error message.
*
* @throws `limit_exceeded` on an OID sub-identifier over 64 octets.
*/
function parseRsaPssParameters(e) {
	if (e === void 0) return unsupportedResult("default_hash_sha1");
	try {
		let t = readRootElement(e, { maxDepth: 64 });
		if (t.tag !== 48) throw Error("RSA-PSS parameters must be a SEQUENCE");
		return validateRsaPssParameterProfile(parseRsaPssParameterFields(e, t));
	} catch (e) {
		return rethrowDecodeRefusal(e, i), {
			ok: !1,
			code: "malformed_rsa_pss_parameters",
			reason: e instanceof Error ? e.message : "Malformed RSA-PSS parameters"
		};
	}
}
/** Parses the optional context-specific RSA-PSS fields into their defaulted state. */
function parseRsaPssParameterFields(t$2, n) {
	let r = {
		hashOid: i$1["SHA-1"].oid,
		maskGenAlgorithm: {
			oid: t.mgf1,
			hashOid: i$1["SHA-1"].oid
		},
		saltLength: i$1["SHA-1"].bytes,
		trailerField: 1,
		sawHash: !1,
		sawMaskGen: !1,
		sawSaltLength: !1,
		sawTrailerField: !1
	};
	for (let i of childrenOf(t$2, n)) parseRsaPssParameterField(t$2, i, r);
	return r;
}
function parseRsaPssParameterField(e, t, n) {
	switch (t.tag) {
		case 160:
			if (n.sawHash) throw Error("RSA-PSS parameters contain duplicate hashAlgorithm");
			n.hashOid = parseHashAlgorithmIdentifier(e, requireSingleExplicitChild(e, t, "hashAlgorithm"), "hashAlgorithm"), n.sawHash = !0;
			return;
		case 161:
			if (n.sawMaskGen) throw Error("RSA-PSS parameters contain duplicate maskGenAlgorithm");
			n.maskGenAlgorithm = parseMaskGenAlgorithmIdentifier(e, requireSingleExplicitChild(e, t, "maskGenAlgorithm")), n.sawMaskGen = !0;
			return;
		case 162:
			n.saltLength = parseUniqueRsaPssIntegerField(e, t, n.sawSaltLength, "saltLength", "RSA-PSS saltLength"), n.sawSaltLength = !0;
			return;
		case 163:
			n.trailerField = parseUniqueRsaPssIntegerField(e, t, n.sawTrailerField, "trailerField", "RSA-PSS trailerField"), n.sawTrailerField = !0;
			return;
		default: throw Error(`RSA-PSS parameters contain unexpected field tag 0x${t.tag.toString(16)}`);
	}
}
function parseUniqueRsaPssIntegerField(e, t, n, r, i) {
	if (n) throw Error(`RSA-PSS parameters contain duplicate ${r}`);
	return parseExplicitInteger(e, t, r, i);
}
function validateRsaPssParameterProfile(e) {
	let t$3 = hashNameFromOid(e.hashOid);
	if (t$3 === void 0) return e.hashOid === i$1["SHA-1"].oid ? unsupportedResult("default_hash_sha1") : unsupportedResult("unsupported_hash");
	if (e.maskGenAlgorithm.oid !== t.mgf1) return unsupportedResult("unsupported_mgf_algorithm");
	let n = hashNameFromOid(e.maskGenAlgorithm.hashOid);
	if (n === void 0) return unsupportedResult("unsupported_mgf_hash");
	if (n !== t$3) return unsupportedResult("mgf_hash_mismatch");
	let r = rsaPssParametersForHash(t$3);
	return e.saltLength === r.saltLength ? e.trailerField === 1 ? {
		ok: !0,
		value: r
	} : unsupportedResult("unsupported_trailer_field") : unsupportedResult("unsupported_salt_length");
}
/** Unwrap an explicit context tag and assert it contains exactly one child element. */
function requireSingleExplicitChild(t, n, i) {
	let a = childrenOf(t, n);
	if (a.length !== 1) throw Error(`RSA-PSS ${i} must wrap exactly one value`);
	return requireElement(a[0], `RSA-PSS ${i}`);
}
/** Extract a non-negative integer from an explicit context-tagged wrapper. */
function parseExplicitInteger(e, n, r, i) {
	let a = requireSingleExplicitChild(e, n, r);
	if (a.tag !== 2) throw Error(`RSA-PSS ${r} must be an INTEGER`);
	return decodeNonNegativeIntegerNumber(a.value, i);
}
/** Parse an AlgorithmIdentifier SEQUENCE and return the algorithm OID. */
function parseHashAlgorithmIdentifier(t, i, a) {
	if (i.tag !== 48) throw Error(`RSA-PSS ${a} must be a SEQUENCE`);
	let o = childrenOf(t, i);
	if (o.length === 0 || o.length > 2) throw Error(`Malformed RSA-PSS ${a} AlgorithmIdentifier`);
	let s = requireElement(o[0], `${a} OID`);
	if (s.tag !== 6) throw Error(`Malformed RSA-PSS ${a} AlgorithmIdentifier`);
	if (o.length === 2 && requireElement(o[1], `${a} parameters`).tag !== 5) throw Error(`RSA-PSS ${a} AlgorithmIdentifier parameters must be NULL when present`);
	return decodeObjectIdentifier(s.value);
}
/** Parse an MGF AlgorithmIdentifier SEQUENCE into OID and optional inner hash OID. */
function parseMaskGenAlgorithmIdentifier(t$4, i) {
	if (i.tag !== 48) throw Error("RSA-PSS maskGenAlgorithm must be a SEQUENCE");
	let a = childrenOf(t$4, i);
	if (a.length === 0 || a.length > 2) throw Error("Malformed RSA-PSS maskGenAlgorithm AlgorithmIdentifier");
	let o = requireElement(a[0], "maskGenAlgorithm OID");
	if (o.tag !== 6) throw Error("Malformed RSA-PSS maskGenAlgorithm AlgorithmIdentifier");
	let s = decodeObjectIdentifier(o.value);
	return s === t.mgf1 ? {
		oid: s,
		hashOid: parseHashAlgorithmIdentifier(t$4, requireElement(a[1], "maskGenAlgorithm parameters"), "MGF1 hashAlgorithm")
	} : { oid: s };
}
/** DER-encode a hash AlgorithmIdentifier as `SEQUENCE { OID, NULL }`. */
function encodeHashAlgorithmIdentifier(e) {
	return sequence([objectIdentifier(e), nullValue()]);
}
function hashNameFromOid(e) {
	let t = digestByOid(e);
	return t?.name === "SHA-1" ? void 0 : t?.name;
}
/** Build an unsupported-parameters failure result. */
function unsupportedResult(e) {
	return {
		ok: !1,
		code: "unsupported_rsa_pss_parameters",
		reason: e
	};
}
export { parseRsaPssParameters as n, rsaPssParametersForHash as r, encodeRsaPssParameters as t };
