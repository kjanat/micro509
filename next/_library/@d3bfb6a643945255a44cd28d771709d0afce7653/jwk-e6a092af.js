import { d as primeEcByName, s as n } from "./digests-a92bf516.js";
import { C as getCrypto, a as importStage, d as privateKeyUsages, f as publicKeyUsages, h as toImportAlgorithm, i as importResult, r as importBackendStage, s as assertRuntimeImportKind } from "./import-717fc2cb.js";
// ../../dist/jose/jwa.js
/** JWA bindings shared by RSA JWK import and JOSE. JWS and JWE own their allowlists. @module */
const e = {
	RS256: {
		scheme: "pkcs1-v1_5",
		hash: "SHA-256"
	},
	RS384: {
		scheme: "pkcs1-v1_5",
		hash: "SHA-384"
	},
	RS512: {
		scheme: "pkcs1-v1_5",
		hash: "SHA-512"
	},
	PS256: {
		scheme: "pss",
		hash: "SHA-256"
	},
	PS384: {
		scheme: "pss",
		hash: "SHA-384"
	},
	PS512: {
		scheme: "pss",
		hash: "SHA-512"
	},
	"RSA-OAEP-256": {
		scheme: "oaep",
		hash: "SHA-256"
	},
	"RSA-OAEP-384": {
		scheme: "oaep",
		hash: "SHA-384"
	},
	"RSA-OAEP-512": {
		scheme: "oaep",
		hash: "SHA-512"
	}
};
/** Legacy RSA-OAEP with SHA-1 requires explicit key import options. */
function isRsaJwkAlgorithm(t) {
	return typeof t == "string" && Object.hasOwn(e, t);
}
// ../../dist/keys/jwk.js
/** JSON Web Key import and export, including RSA algorithm bindings. @module */
/**
* Export a public key as a JSON Web Key.
*
* @example
* ```ts
* const keys = await generateKeyPair({ kind: 'ecdsa', curve: 'P-256' });
* const jwk = await exportPublicJwk(keys.publicKey);
* ```
*/
function exportPublicJwk(e) {
	return getCrypto().subtle.exportKey("jwk", e);
}
/**
* Export a private key as a JSON Web Key.
*
* @see {@linkcode importPrivateJwk} for the inverse operation
* @see {@linkcode exportPublicJwk} for public key export
*/
function exportPrivateJwk(e) {
	return getCrypto().subtle.exportKey("jwk", e);
}
/**
* Import a public verification key from a JSON Web Key.
*
* When `algorithm` is omitted, it is inferred from the JWK's own `kty`, `crv`,
* and `alg` members (e.g. `PS256` → RSA-PSS/SHA-256, `RSA-OAEP-256` →
* RSA-OAEP/SHA-256; an RSA JWK without `alg` defaults to PKCS#1 v1.5 with
* SHA-256). Pass `algorithm` to additionally assert an expected algorithm.
*
* @param jwk - JSON Web Key object with public key components
* @param algorithm - Optional expected algorithm; must match JWK's `kty` and `crv` when given
* @returns Extractable CryptoKey with `verify` usage
*
* @throws {Error} If JWK is malformed, encodes an unsupported algorithm, or doesn't match `algorithm`
*
* @see {@linkcode exportPublicJwk} for the inverse operation
*/
async function importPublicJwkOrThrow(e, t) {
	assertRuntimeImportKind(t, !1);
	let n = importStage("jwk", "algorithm", t === void 0 ? "unsupported_algorithm" : "algorithm_mismatch", () => {
		let n = t ?? inferJwkImportInput(e);
		return assertPublicJwkMatchesRequestedAlgorithm(e, n), n;
	}), r = toImportAlgorithm(n), i = publicKeyUsages(n);
	return await importBackendStage("jwk", (t) => t.importKey("jwk", e, r, !0, i));
}
/**
* Import a public verification key from a JSON Web Key.
*
* @see `importPublicJwkOrThrow` for the throwing variant
*/
function importPublicJwk(e, t) {
	return importResult(() => importPublicJwkOrThrow(e, t));
}
/**
* Import a private signing key from a JSON Web Key.
*
* When `algorithm` is omitted, it is inferred from the JWK's own `kty`, `crv`,
* and `alg` members (see {@linkcode importPublicJwkOrThrow}).
*
* @param jwk - JSON Web Key object with private key components
* @param algorithm - Optional expected algorithm; must match JWK's `kty` and `crv` when given
* @returns Extractable CryptoKey with `sign` usage
*
* @throws {Error} If JWK is malformed, lacks private key material, encodes an
* unsupported algorithm, or doesn't match `algorithm`
*
* @example
* ```ts
* const jwk = { kty: 'EC', crv: 'P-256', x: '...', y: '...', d: '...' };
* const key = await importPrivateJwkOrThrow(jwk, { kind: 'ecdsa', curve: 'P-256' });
* const inferred = await importPrivateJwkOrThrow(jwk);
* ```
*
* @see {@linkcode exportPrivateJwk} for the inverse operation
*/
async function importPrivateJwkOrThrow(e, t) {
	assertRuntimeImportKind(t, !0);
	let n = importStage("jwk", "algorithm", t === void 0 ? "unsupported_algorithm" : "algorithm_mismatch", () => {
		let n = t ?? inferJwkImportInput(e);
		return assertPrivateJwkMatchesRequestedAlgorithm(e, n), n;
	}), r = toImportAlgorithm(n), i = privateKeyUsages(n);
	return await importBackendStage("jwk", (t) => t.importKey("jwk", e, r, !0, i));
}
/**
* Import a private signing key from a JSON Web Key.
*
* @see `importPrivateJwkOrThrow` for the throwing variant
*/
function importPrivateJwk(e, t) {
	return importResult(() => importPrivateJwkOrThrow(e, t));
}
/**
* Derive the import algorithm from a JWK's own `kty`, `crv`, and `alg` members.
*
* `alg` disambiguates the RSA scheme and hash (`RS*`, `PS*`, `RSA-OAEP-*`) —
* WebCrypto rejects a JWK whose `alg` disagrees with the import algorithm, so
* it must be honored rather than defaulted over. An RSA JWK without `alg`
* defaults to `pkcs1-v1_5`/`SHA-256`, mirroring SPKI inference.
*/
function inferJwkImportInput(n$1) {
	if (n$1.kty === "RSA") return rsaImportInputFromJwkAlg(n$1.alg);
	if (n$1.kty === "EC") {
		let t = primeEcByName(n$1.crv);
		if (t !== void 0) return {
			kind: "ecdsa",
			curve: t.name
		};
		throw Error(`Unsupported EC JWK curve: ${String(n$1.crv)}`);
	}
	if (n$1.kty === "OKP" && n$1.crv === n.name) return { kind: "ed25519" };
	throw Error("Unsupported JWK key type");
}
/** Map a JWA `alg` identifier to the RSA scheme + hash it pins down. */
function rsaImportInputFromJwkAlg(e$1) {
	if (e$1 === void 0) return { kind: "rsa" };
	if (!isRsaJwkAlgorithm(e$1)) throw Error(`Unsupported RSA JWK alg: ${e$1}`);
	return {
		kind: "rsa",
		...e[e$1]
	};
}
function assertPublicJwkMatchesRequestedAlgorithm(e, n$2) {
	if (e.k !== void 0 || e.d !== void 0 || e.p !== void 0 || e.q !== void 0 || e.dp !== void 0 || e.dq !== void 0 || e.qi !== void 0 || e.oth !== void 0) throw Error("Public JWK must not contain private key material");
	switch (n$2.kind) {
		case "rsa":
			if (e.kty !== "RSA" || typeof e.n != "string" || typeof e.e != "string") throw Error("Public JWK algorithm does not match requested import algorithm");
			return;
		case "ecdsa":
			if (e.kty !== "EC" || e.crv !== n$2.curve || typeof e.x != "string" || typeof e.y != "string") throw Error("Public JWK algorithm does not match requested import algorithm");
			return;
		case "ed25519":
			if (e.kty !== "OKP" || e.crv !== n.name || typeof e.x != "string") throw Error("Public JWK algorithm does not match requested import algorithm");
			return;
		default: throw Error(`Unhandled PublicKeyImportInput kind: ${String(n$2)}`);
	}
}
function assertPrivateJwkMatchesRequestedAlgorithm(e, n$3) {
	if (e.k !== void 0 || e.oth !== void 0) throw Error("Private JWK must not contain symmetric or multi-prime key material");
	if (typeof e.d != "string") throw Error("Private JWK must contain private key material");
	switch (n$3.kind) {
		case "rsa":
			if (e.kty !== "RSA" || typeof e.n != "string" || typeof e.e != "string" || typeof e.p != "string" || typeof e.q != "string" || typeof e.dp != "string" || typeof e.dq != "string" || typeof e.qi != "string") throw Error("Private JWK algorithm does not match requested import algorithm");
			return;
		case "ecdsa":
			if (e.kty !== "EC" || e.crv !== n$3.curve || typeof e.x != "string" || typeof e.y != "string") throw Error("Private JWK algorithm does not match requested import algorithm");
			return;
		case "ed25519":
			if (e.kty !== "OKP" || e.crv !== n.name || typeof e.x != "string") throw Error("Private JWK algorithm does not match requested import algorithm");
			return;
		default: throw Error(`Unhandled PrivateKeyImportInput kind: ${String(n$3)}`);
	}
}
export { importPublicJwk as a, importPrivateJwkOrThrow as i, exportPublicJwk as n, importPublicJwkOrThrow as o, importPrivateJwk as r, e as s, exportPrivateJwk as t };
