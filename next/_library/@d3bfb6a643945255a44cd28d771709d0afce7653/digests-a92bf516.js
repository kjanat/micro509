import { b as toHex } from "./asn1-af62fcb0.js";
import { t as t$1 } from "./oids-f369440c.js";
// ../../dist/internal/crypto/digest-names.js
const e$1 = {
	"SHA-1": 20,
	"SHA-256": 32,
	"SHA-384": 48,
	"SHA-512": 64
};
function isDigestName(t) {
	return typeof t == "string" && Object.hasOwn(e$1, t);
}
function isSha2DigestName(e) {
	return isDigestName(e) && e !== "SHA-1";
}
/** Normalize common spellings of SHA-256, SHA-384 and SHA-512. Other digests return undefined. */
function normalizeSha2Digest(e) {
	let t = e.trim().toUpperCase().replace(/^SHA[ _]?(?=\d)/, "SHA-");
	return isSha2DigestName(t) ? t : void 0;
}
// ../../dist/internal/crypto/curve-parameters.js
const e = "Ed25519";
const t = {
	"P-256": {
		name: "P-256",
		size: 32,
		hash: "SHA-256"
	},
	"P-384": {
		name: "P-384",
		size: 48,
		hash: "SHA-384"
	},
	"P-521": {
		name: "P-521",
		size: 66,
		hash: "SHA-512"
	}
};
const n$1 = Object.values(t);
function ecdsaCurveByName(e) {
	return n$1.find((t) => t.name === e);
}
/** The raw signature concatenates two fixed-width integers. */
function ecdsaSignatureBytes(e) {
	return 2 * e.size;
}
// ../../dist/internal/crypto/prime-ec.js
/** Prime-field curve parameters and membership checks for public affine coordinates. @module */
/** Shared parameters, including those used to decompress SSH public points. */
const i$1 = {
	"P-256": {
		...t["P-256"],
		oid: t$1.prime256v1,
		prime: 2n ** 256n - 2n ** 224n + 2n ** 192n + 2n ** 96n - 1n,
		b: 41058363725152142129326129780047268409114441015993725554835256314039467401291n
	},
	"P-384": {
		...t["P-384"],
		oid: t$1.secp384r1,
		prime: 2n ** 384n - 2n ** 128n - 2n ** 96n + 2n ** 32n - 1n,
		b: 27580193559959705877849011840389048093056905856361568521428707301988689241309860865136260764883745107765439761230575n
	},
	"P-521": {
		...t["P-521"],
		oid: t$1.secp521r1,
		prime: 2n ** 521n - 1n,
		b: 1093849038073734274511112390766805569936207598951683748994586394495953116150735016013708737573759623248592132296706313309438452531591012912142327488478985984n
	}
};
const a$1 = Object.values(i$1);
/** Resolve an exact WebCrypto named curve or JWK crv value. */
function primeEcByName(e) {
	let t = ecdsaCurveByName(e);
	return t === void 0 ? void 0 : i$1[t.name];
}
/** Resolve named-curve parameters from an EC AlgorithmIdentifier. */
function primeEcByOid(e) {
	return a$1.find((t) => t.oid === e);
}
/**
* Checks fixed-width public coordinates before synchronous key selection. These curves have
* cofactor one; finite field coordinates satisfying the equation represent a valid public point.
* Signature operations and key import still run through WebCrypto.
*/
function isPrimeEcPoint(t, n, r) {
	let { size: a, prime: o } = i$1[t];
	if (n.length !== a || r.length !== a) return !1;
	let s = BigInt(`0x${toHex(n)}`), c = BigInt(`0x${toHex(r)}`);
	return s >= o || c >= o ? !1 : c * c % o === primeEcYSquared(t, s);
}
/** Evaluate y² = x³ − 3x + b for an in-range public coordinate, reduced modulo p. */
function primeEcYSquared(e, t) {
	let { prime: n, b: r } = i$1[e];
	return (((t * t - 3n) * t + r) % n + n) % n;
}
// ../../dist/internal/crypto/safe-curves.js
/** RFC 8410 curve identifiers. Recognition does not imply WebCrypto support. @module */
/** Ed25519 uses the same identifier for keys and signatures. */
const n = {
	name: e,
	oid: t$1.ed25519,
	family: "edwards",
	keyBytes: 32
};
const r$1 = [
	n,
	{
		name: "Ed448",
		oid: t$1.ed448,
		family: "edwards"
	},
	{
		name: "X25519",
		oid: t$1.x25519,
		family: "montgomery"
	},
	{
		name: "X448",
		oid: t$1.x448,
		family: "montgomery"
	}
];
/** Resolve a canonical public or private key algorithm OID. */
function safeCurveByOid(e) {
	return r$1.find((t) => t.oid === e);
}
// ../../dist/internal/crypto/digests.js
/** SHA digest sizes and identifiers. Callers select the profiles their protocol admits. @module */
function digest(e, n, r, i) {
	return {
		name: e,
		oid: n,
		bytes: e$1[e],
		blockBytes: r,
		hmac: `HMAC-${e}`,
		hmacOid: i
	};
}
const r = {
	"SHA-256": {
		...digest("SHA-256", t$1.sha256, 64, t$1.hmacWithSHA256),
		rsaOid: t$1.sha256WithRSAEncryption,
		ecdsaOid: t$1.ecdsaWithSHA256
	},
	"SHA-384": {
		...digest("SHA-384", t$1.sha384, 128, t$1.hmacWithSHA384),
		rsaOid: t$1.sha384WithRSAEncryption,
		ecdsaOid: t$1.ecdsaWithSHA384
	},
	"SHA-512": {
		...digest("SHA-512", t$1.sha512, 128, t$1.hmacWithSHA512),
		rsaOid: t$1.sha512WithRSAEncryption,
		ecdsaOid: t$1.ecdsaWithSHA512
	}
};
const i = {
	"SHA-1": digest("SHA-1", t$1.sha1, 64, t$1.hmacWithSHA1),
	...r
};
const a = Object.values(i);
const o = Object.values(r);
/** Look up only the SHA-2 hashes with signature profiles. */
function sha2ByName(e) {
	return isSha2DigestName(e) ? r[e] : void 0;
}
/** Resolve an ASN.1 digest identifier, including SHA-1 for legacy formats. */
function digestByOid(e) {
	return a.find((t) => t.oid === e);
}
/** Resolve an HMAC identifier independently of digest and signature identifiers. */
function hmacByOid(e) {
	return a.find((t) => t.hmacOid === e);
}
/** Look up the digest underlying a named HMAC. */
function hmacByName(e) {
	return a.find((t) => t.hmac === e);
}
/** A fixed signature OID chooses its own hash, independently of the key's curve. */
function sha2SignatureByOid(e) {
	for (let t of o) {
		if (e === t.rsaOid) return {
			kind: "rsa",
			hash: t.name
		};
		if (e === t.ecdsaOid) return {
			kind: "ecdsa",
			hash: t.name
		};
	}
}
export { e$1 as _, sha2ByName as a, normalizeSha2Digest as b, safeCurveByOid as c, primeEcByName as d, primeEcByOid as f, t as g, ecdsaSignatureBytes as h, i, i$1 as l, ecdsaCurveByName as m, hmacByName as n, sha2SignatureByOid as o, primeEcYSquared as p, hmacByOid as r, n as s, digestByOid as t, isPrimeEcPoint as u, isDigestName as v, isSha2DigestName as y };
