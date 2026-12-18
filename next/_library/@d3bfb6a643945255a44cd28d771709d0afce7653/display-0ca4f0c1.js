import { a as isResultError, c as rethrowIfInvariant, d as unwrap, l as successResult, n as failureResult, s as n, u as throwMicro509Error } from "./result-7929c1dd.js";
import { E as concatBytes, I as integer, L as integerFromNumber, P as implicitConstructedContext, S as bitString, Y as setOf, Z as time, _ as requireElement, at as decodeRefusalOf, b as toHex, k as explicitContext, m as hexToBytes, q as sequence, r as childrenOf, st as rethrowDecodeRefusal, t as canonicalizeOid, u as decodeObjectIdentifier, y as toArrayBuffer, z as objectIdentifier } from "./asn1-af62fcb0.js";
import { c as safeCurveByOid } from "./digests-a92bf516.js";
import { C as getCrypto } from "./import-717fc2cb.js";
import { n as spkiAlgorithm } from "./spki-0efcb032.js";
import { t } from "./oids-f369440c.js";
import { n as importSpkiDer, r as importSpkiDerOrThrow, t as exportSpkiDer } from "./spki-200426a7.js";
import { m as deriveSpkiDer } from "./pkcs8-cfd5dbfb.js";
import { p as base64Encode, s as pemEncode } from "./pem-e3dff8ac.js";
import { t as bytesEqual } from "./bytes-ec139519.js";
import { n as generateKeyPair } from "./generate-a7c62751.js";
import { $t as encodeExtension, C as q, S as getExtensionDefinition, V as issuerKeyIdentifier, X as parseDistinguishedNameDer, _ as V, an as validateOid, at as o, b as Y, d as I, f as J, g as U, h as R, in as throwExtensionEncoderError, l as G, m as L, p as K, rn as assertExtensionCriticality, rt as isNameInputEmpty, tt as encodeName, u as H, v as W, vt as getAuthorityInfoAccessMethodOid, w as z, x as Z, y as X, z as buildSubjectKeyIdentifier } from "./read-853b1222.js";
import { n as getSignatureAlgorithm, r as signBytes, t as encodeAlgorithmIdentifier } from "./signing-1110379e.js";
import { n as parseCertificateFromSource } from "./source-2d555ec3.js";
// ../../dist/x509/fingerprint.js
/**
* Certificate fingerprints: a cryptographic hash over the DER encoding.
*
* This is the identifier that `openssl x509 -fingerprint` and every TLS UI show.
* The helper accepts the same PEM / DER / parsed-certificate source union as
* the verification APIs and returns the digest in the forms callers actually
* paste around: raw bytes, lowercase hex, and uppercase colon-separated hex.
*
* @module
*/
/**
* Compute a certificate fingerprint — a hash over the DER encoding.
*
* The certificate is parsed (validating the input and, for PEM, decoding it to
* DER) before hashing, so the digest is always taken over the canonical DER of
* a well-formed certificate. Malformed input throws, matching the other DER/PEM
* boundaries in the library.
*
* **Asynchronous:** hashing uses WebCrypto's `crypto.subtle.digest`. Await the
* returned promise before reading `bytes`, `hex`, or `colonHex`.
*
* @example
* ```ts
* const fingerprint = await certificateFingerprint(pemString);
* console.log(fingerprint.colonHex); // "AB:CD:…" — matches `openssl x509 -fingerprint -sha256`
* ```
*
* @example
* ```ts
* // Reuse an already-parsed certificate and request SHA-1.
* const parsed = parseCertificatePemOrThrow(pemString);
* const legacy = await certificateFingerprint(parsed, 'SHA-1');
* console.log(legacy.hex);
* ```
*
* @param certificate PEM string, DER bytes, or a {@linkcode ParsedCertificate}.
* @param algorithm Digest algorithm to use. Defaults to `'SHA-256'`.
*/
async function certificateFingerprint(i, a = "SHA-256") {
	let { der: o } = parseCertificateFromSource(i), s = await getCrypto().subtle.digest(a, toArrayBuffer(o)), c = new Uint8Array(s);
	return {
		bytes: c,
		hex: toHex(c),
		colonHex: toColonHex(c)
	};
}
/**
* Compute the SHA-256 fingerprint of a certificate's complete DER
* SubjectPublicKeyInfo. Unlike {@linkcode certificateFingerprint}, this
* identifies the public key rather than the certificate. Cross-signed
* certificates carrying the same SPKI therefore have the same fingerprint.
*
* The SPKI is read from the reparsed certificate DER. No cryptographic key
* import is performed, so this works for algorithms micro509 cannot use with
* WebCrypto.
*/
async function subjectPublicKeyInfoFingerprint(i) {
	let a = typeof i == "string" || i instanceof Uint8Array ? i : i.der, o = parseCertificateFromSource(a), s = await getCrypto().subtle.digest("SHA-256", toArrayBuffer(o.subjectPublicKeyInfoDer)), c = new Uint8Array(s);
	return {
		bytes: c,
		hex: toHex(c),
		colonHex: toColonHex(c)
	};
}
/** Renders bytes as uppercase, colon-separated hex (openssl fingerprint style). */
function toColonHex(e) {
	return Array.from(e, (e) => e.toString(16).padStart(2, "0").toUpperCase()).join(":");
}
// ../../dist/x509/key-match.js
/**
* Import subject keys and compare certificates against private keys.
*
* @module
*/
/**
* Import the subject public key of a parsed certificate or CSR as a WebCrypto `CryptoKey`.
*
* The key algorithm — and, for EC keys, the curve — is inferred from the
* SubjectPublicKeyInfo's own AlgorithmIdentifier (the same resolution
* {@linkcode importSpkiDerOrThrow} applies when no algorithm is given), so
* callers never map {@linkcode ParsedCertificate.publicKeyAlgorithmOid} /
* {@linkcode ParsedCertificate.publicKeyParametersOid} by hand.\
* RSA keys import with the default `pkcs1-v1_5`/`SHA-256` parameters (a plain
* `rsaEncryption` SPKI encodes neither padding scheme nor hash); pass
* `algorithm` to choose other RSA parameters or to assert an expected
* algorithm.
*
* @param parsed Parsed certificate or CSR whose subject public key to import.
* @param algorithm Optional expected algorithm; must match the key contents when given.
* @returns Extractable `CryptoKey` with `verify` usage or `encrypt` for RSA-OAEP.
*
* @throws {Error} If the SubjectPublicKeyInfo is malformed, encodes an
* unsupported algorithm, or doesn't match `algorithm`
*
* @example
* ```ts
* const parsed = parseCertificatePemOrThrow(pem);
* const publicKey = await getSubjectPublicKeyOrThrow(parsed);
* ```
*
* @see {@linkcode getSubjectPublicKey} for the non-throwing variant
*/
function getSubjectPublicKeyOrThrow(e, t) {
	return importSpkiDerOrThrow(e.subjectPublicKeyInfoDer, t);
}
/**
* Import the subject public key of a parsed certificate or CSR as a WebCrypto `CryptoKey`.
*
* For an operational check, pass the returned key and the private key to
* `verifyKeyPair`. Choose the private key's scheme and digest for RSA.
*
* @see `getSubjectPublicKeyOrThrow` for the throwing variant
*/
function getSubjectPublicKey(e, t) {
	return importSpkiDer(e.subjectPublicKeyInfoDer, t);
}
/** Extract the AlgorithmIdentifier TLV from a SubjectPublicKeyInfo DER buffer. */
function subjectPublicKeyInfoAlgorithmDer(t) {
	let r = requireElement(spkiAlgorithm(t), "SubjectPublicKeyInfo algorithm");
	return t.slice(r.start - r.headerLength, r.end);
}
/**
* Check whether a certificate's subject public key belongs to a private key.
*
* Compares the exact SubjectPublicKeyInfo DER against the public half derived
* from an extractable private key. This checks the encoding without exercising
* the key. To check a non-extractable key, import the certificate's public key
* with {@linkcode getSubjectPublicKey} and call `verifyKeyPair` from `micro509/keys`.
*
* A private key of a different type — e.g. an ECDSA key against an RSA
* certificate — simply produces different SPKI DER and returns `false`, so
* callers get a single boolean without branching on the kind of mismatch. Reach
* for {@linkcode matchCertificatePrivateKey} when you need the reason a match
* failed (or a typed failure instead of a thrown error) at a trust boundary.
*
* The comparison is over the exact DER encoding. A certificate whose
* SubjectPublicKeyInfo pins RSASSA-PSS parameters (rather than the plain
* `rsaEncryption` OID that WebCrypto emits) therefore will not match even for
* the same modulus; such certificates are rare in practice.
*
* @param certificate PEM string, DER bytes, or an already-parsed certificate.
* @param privateKey An extractable private `CryptoKey`.
* @returns `true` when the private key's public half matches the certificate's
* subject public key.
*
* @throws {ResultError} If the certificate cannot be parsed or the key cannot
* be compared. See {@linkcode matchCertificatePrivateKey} for the failure codes.
*
* @example
* ```ts
* const privateKey = await importPkcs8PemOrThrow(keyPem, { kind: 'ecdsa', curve: 'P-256' });
* if (!(await certificateMatchesPrivateKey(certificatePem, privateKey))) {
*   throw new Error('uploaded key does not match the certificate');
* }
* ```
*
* @see {@linkcode matchCertificatePrivateKey} for the typed-`Result` variant with a mismatch reason
* @see {@linkcode getSubjectPublicKeyOrThrow} to obtain the certificate's public key directly
* @see {@linkcode derivePublicKey} for the private-to-public bridge this builds on
*/
async function certificateMatchesPrivateKey(e, t) {
	let n = await matchCertificatePrivateKey(e, t);
	return !n.ok && (n.code === "key_mismatch" || n.code === "key_type_mismatch") ? !1 : (unwrap(n), !0);
}
/**
* Check whether a certificate's subject public key belongs to a private key,
* returning a typed {@linkcode MatchCertificatePrivateKeyResult}.
*
* The `Result`-returning companion to {@linkcode certificateMatchesPrivateKey}:
* where the boolean helper answers only "does it match?" (and throws on bad
* input), this surfaces the expected failures a key-intake or issuance endpoint
* meets on untrusted input as typed codes rather than exceptions — matching the
* house rule of returning `Result` for expected failures and throwing only for
* invariants. `ok: true` means the SPKI encodings match. A failure carries
* one of:
*
* - `malformed_certificate` — `certificate` could not be parsed.
* - `unsupported` or `limit_exceeded` — `certificate` holds a construct
*   micro509 does not decode or exceeds a decoding limit (see
*   {@linkcode ParseCertificateErrorCode}).
* - `key_unsuitable` — the supplied handle is not a private key.
* - `key_not_extractable` — exact SPKI comparison needs an exportable private key.
* - `unsupported_algorithm` — public key derivation does not support this algorithm.
* - `provider_failure` — WebCrypto could not derive or export the public key.
* - `key_type_mismatch` — the key is a different algorithm than the
*   certificate's subject public key.
* - `key_mismatch` — the key is the right algorithm but a different key.
*
* As with {@linkcode certificateMatchesPrivateKey}, the comparison is over exact
* SPKI DER, so a certificate pinning RSASSA-PSS parameters reports
* `key_type_mismatch` against the `rsaEncryption` SPKI WebCrypto emits.
*
* @param certificate PEM string, DER bytes, or an already-parsed certificate.
* @param privateKey An extractable private `CryptoKey`.
* @returns A success when the key matches, or a typed failure otherwise.
*
* @example
* ```ts
* const result = await matchCertificatePrivateKey(certificatePem, privateKey);
* if (!result.ok) {
*   // Check the code before deciding whether to reject the supplied key.
*   console.error(result.code, result.message);
* }
* ```
*
* @see {@linkcode certificateMatchesPrivateKey} for the plain-boolean variant
*/
async function matchCertificatePrivateKey(e, n$2) {
	try {
		let t = parseCertificateFromSource(e).subjectPublicKeyInfoDer, a = await deriveSpkiDer(n$2);
		return bytesEqual(a, t) ? successResult(void 0) : bytesEqual(subjectPublicKeyInfoAlgorithmDer(a), subjectPublicKeyInfoAlgorithmDer(t)) ? failureResult("key_mismatch", "Private key does not match the certificate's subject public key") : failureResult("key_type_mismatch", "Private key algorithm does not match the certificate's subject public key algorithm");
	} catch (e) {
		if (rethrowIfInvariant(e), isResultError(e)) switch (e.code) {
			case "key_unsuitable":
			case "key_not_extractable":
			case "unsupported_algorithm":
			case "provider_failure": return failureResult(e.code, e.error.message);
		}
		let n$1 = decodeRefusalOf(e, n);
		return n$1 === void 0 ? failureResult("malformed_certificate", e instanceof Error ? e.message : "Malformed certificate") : failureResult(n$1.code, n$1.message);
	}
}
// ../../dist/x509/extensions/profiles.js
/**
* Builder checks spanning multiple extensions and the subject public key.
*
* @module
*/
/** RFC 9295 §3: an end-entity id-Ed25519 or id-Ed448 certificate needs one of these. */
const _ = [
	"nonRepudiation",
	"digitalSignature",
	"cRLSign"
];
const v = [
	"keyEncipherment",
	"dataEncipherment",
	"keyAgreement",
	"encipherOnly",
	"decipherOnly"
];
const y = [
	"digitalSignature",
	"nonRepudiation",
	"keyEncipherment",
	"dataEncipherment",
	"keyCertSign",
	"cRLSign"
];
/**
* RFC 9295 §3, which replaces RFC 8410 §5, constrains a keyUsage extension on a
* certificate whose subject key names one of the four 1.3.101 curves.
*
* id-X25519 and id-X448 require `keyAgreement`, admit one of `encipherOnly` and
* `decipherOnly`, and forbid the rest.
*
* id-Ed25519 and id-Ed448 split on whether the certificate is a certification
* authority. A CA MUST assert `keyCertSign` and MAY add `nonRepudiation`,
* `digitalSignature`, or `cRLSign`. Any other certificate MUST assert at least
* one of those three and MUST NOT assert `keyCertSign`. Both forbid the key
* agreement and encipherment bits. A CRL issuer is the case where `cRLSign` is
* the bit chosen, and a CRL issuer that is also a CA is the CA case, so the two
* branches cover the section's four paragraphs.
*
* The rule binds only a keyUsage that reaches the wire, so an absent one, and an
* empty one the builder therefore omits, leave the key unconstrained.
*/
function assertSafeCurveKeyUsage(t, n) {
	let r = resolveEffectiveKeyUsage(n);
	if (r === void 0 || r.length === 0) return;
	let i = readSubjectKeyAlgorithmOid(t);
	if (i === void 0) return;
	let o = safeCurveByOid(canonicalizeOid(i));
	o?.family === "montgomery" ? assertMontgomeryKeyUsage(r) : o?.family === "edwards" && assertEdwardsKeyUsage(r, resolveEffectiveBasicConstraints(n)?.ca === !0);
}
/** The X25519 and X448 half of RFC 9295 §3. */
function assertMontgomeryKeyUsage(e) {
	e.includes("keyAgreement") || throwExtensionEncoderError("montgomery_key_usage_requires_key_agreement", "keyUsage on an X25519 or X448 certificate must set keyAgreement");
	let t = y.filter((t) => e.includes(t));
	t.length > 0 && throwExtensionEncoderError("montgomery_key_usage_forbids_signature_bit", `keyUsage on an X25519 or X448 certificate must not set ${t.join(", ")}`), e.includes("encipherOnly") && e.includes("decipherOnly") && throwExtensionEncoderError("montgomery_key_usage_forbids_both_cipher_bits", "keyUsage on an X25519 or X448 certificate must not set both encipherOnly and decipherOnly");
}
/** The Ed25519 and Ed448 half of RFC 9295 §3. */
function assertEdwardsKeyUsage(e, t) {
	t ? e.includes("keyCertSign") || throwExtensionEncoderError("edwards_key_usage_requires_key_cert_sign", "keyUsage on an Ed25519 or Ed448 certification authority certificate must set keyCertSign") : _.some((t) => e.includes(t)) || throwExtensionEncoderError("edwards_key_usage_requires_signing_bit", `keyUsage on an Ed25519 or Ed448 certificate must set one of ${_.join(", ")}`);
	let n = v.filter((t) => e.includes(t));
	n.length > 0 && throwExtensionEncoderError("edwards_key_usage_forbids_agreement_bit", `keyUsage on an Ed25519 or Ed448 certificate must not set ${n.join(", ")}`), !t && e.includes("keyCertSign") && throwExtensionEncoderError("edwards_key_usage_forbids_key_cert_sign", "keyUsage on an Ed25519 or Ed448 end-entity certificate must not set keyCertSign");
}
/** The algorithm OID of a SubjectPublicKeyInfo, or `undefined` when the field is not an OID. */
function readSubjectKeyAlgorithmOid(e) {
	let r = spkiAlgorithm(e);
	if (r === void 0 || r.tag !== 48) return;
	let a = childrenOf(e, r)[0];
	return a?.tag === 6 ? decodeObjectIdentifier(a.value) : void 0;
}
/**
* Check the final certificate's basic constraints and key usage together
* (RFC 5280 §4.2.1.3 and §4.2.1.9). A CSR can request either independently.
*/
function assertCertificateKeyUsage(e) {
	let t$2 = resolveEffectiveBasicConstraints(e), n = resolveEffectiveKeyUsage(e)?.includes("keyCertSign") === !0;
	if (n && !t$2?.ca && throwExtensionEncoderError("key_cert_sign_requires_ca", "keyUsage keyCertSign requires basicConstraints with cA set to true"), t$2?.pathLength !== void 0 && !n && throwExtensionEncoderError("path_length_requires_key_cert_sign", "basicConstraints pathLength requires the keyUsage keyCertSign bit"), !n) return;
	let i = e?.customExtensions?.find((e) => oidEquals(e.oid, t.basicConstraints)), a = i === void 0 ? e?.critical?.basicConstraints ?? I.defaultCritical : i.critical ?? !1;
	assertExtensionCriticality("basicConstraints", !0, a);
}
/**
* RFC 9608 §2 and §3: a certificate carrying noRevAvail is not a CA certificate
* and carries no cRLDistributionPoints, no freshestCRL, and no id-ad-ocsp
* authorityInfoAccess entry. Known extensions supplied through customExtensions
* participate in the effective view.
*/
function assertNoRevAvailProfile(e) {
	(e?.noRevAvail === !0 || findCustomExtensionValue(e, t.noRevAvail) !== void 0) && (resolveEffectiveBasicConstraints(e)?.ca === !0 && throwNoRevAvailConflict("basicConstraints with cA TRUE"), ((e?.crlDistributionPoints?.length ?? 0) > 0 || findCustomExtensionValue(e, t.cRLDistributionPoints) !== void 0) && throwNoRevAvailConflict("cRLDistributionPoints"), findCustomExtensionValue(e, t.freshestCRL) !== void 0 && throwNoRevAvailConflict("freshestCRL"), resolveEffectiveAuthorityInfoAccess(e).some((e) => getAuthorityInfoAccessMethodOid(e.method) === t.ocspAccessMethod) && throwNoRevAvailConflict("an id-ad-ocsp authorityInfoAccess entry"));
}
/** The authorityInfoAccess entries the builder will emit: the typed list when non-empty, otherwise a custom-known extension. */
function resolveEffectiveAuthorityInfoAccess(e) {
	if (e?.authorityInfoAccess !== void 0 && e.authorityInfoAccess.length > 0) return e.authorityInfoAccess;
	let t$3 = findCustomExtensionValue(e, t.authorityInfoAccess);
	return t$3 === void 0 ? [] : K.decode(t$3);
}
function throwNoRevAvailConflict(e) {
	throwExtensionEncoderError("no_rev_avail_conflict", `A certificate carrying noRevAvail must not also carry ${e}`);
}
/**
* Reject invalid JavaScript overrides and resolve contextual defaults once,
* before either builder encodes extensions. Raw values carry their own flag.
*/
function resolveCriticalityOverrides(e, t) {
	let n = {};
	for (let [t, r] of Object.entries(e.critical ?? {})) {
		if (r === void 0) continue;
		let e = Z.find((e) => e.field === t);
		(e?.criticality.kind !== "configurable" || e.criticality.customOnly || typeof r != "boolean") && throwExtensionEncoderError("invalid_extension_criticality_override", `Invalid criticality override for ${t}`), n[e.field] = r;
	}
	return t && (assertEmptySubjectHasCriticalSubjectAltName(e), n.subjectAltNames = !0), n;
}
/**
* RFC 5280 §4.2.1.6: an empty subject DN requires a subjectAltName extension
* present, marked critical, and carrying at least one non-empty GeneralName.
*/
function assertEmptySubjectHasCriticalSubjectAltName(e) {
	(e?.critical?.subjectAltNames === !1 || e?.subjectAltNames?.some(subjectAltNameHasIdentity) !== !0) && e?.customExtensions?.some((e) => oidEquals(e.oid, t.subjectAltName) && e.critical === !0 && customSubjectAltNameHasIdentity(e.value)) !== !0 && throwExtensionEncoderError("empty_subject_requires_subject_alt_name", "An empty subject requires a critical subjectAltName extension");
}
/**
* Canonical OID equality: matches even when arcs carry redundant leading zeros.
*
* Both sides must be encodable. Callers run after `assertCustomExtensionsValid`,
* which rejects an OID that cannot be canonicalized.
*/
function oidEquals(t, n) {
	return t === n || canonicalizeOid(t) === canonicalizeOid(n);
}
/** First customExtensions value whose OID canonically matches `oid`. */
function findCustomExtensionValue(e, t) {
	return e?.customExtensions?.find((e) => oidEquals(e.oid, t))?.value;
}
/**
* Rejects a custom extension carrying a known OID whose payload is not the DER
* that OID's schema defines, and a known extension offered in the wrong context.
*
* Runs before every cross-field guard so the effective-value resolvers below can
* decode a custom payload without having to tolerate failure.
*/
function assertCustomExtensionsValid(e, t) {
	for (let n of e?.customExtensions ?? []) {
		let e = validateOid(n.oid), r = getExtensionDefinition(e);
		r !== void 0 && (r.contexts.includes(t) || throwExtensionEncoderError("extension_not_supported_in_context", `Extension ${n.oid} is not supported in ${t} context`), assertKnownExtensionPayload(r, new Uint8Array(n.value), n.critical ?? !1, n.oid));
	}
}
/**
* Decode a custom payload once through its known OID's definition and apply that
* extension's profile rules to the decoded value and its criticality.
*
* A profile violation already carries its own code and propagates unchanged; a
* decode failure means the payload is not the DER the OID's schema defines.
*/
function assertKnownExtensionPayload(e, t, n, r) {
	try {
		e.assertDerProfile(t, n);
	} catch (t) {
		if (isResultError(t)) throw t;
		throwExtensionEncoderError("malformed_known_extension_value", `Custom extension ${r} does not decode as ${e.oid}`);
	}
}
/** Effective basicConstraints across the typed field and any custom-known extension. */
function resolveEffectiveBasicConstraints(e) {
	if (e?.basicConstraints !== void 0) return e.basicConstraints;
	let t$4 = findCustomExtensionValue(e, t.basicConstraints);
	return t$4 === void 0 ? void 0 : I.decode(t$4);
}
/** Effective keyUsage flags across the typed field and any custom-known extension. */
function resolveEffectiveKeyUsage(e) {
	if (e?.keyUsage !== void 0 && e.keyUsage.length > 0) return e.keyUsage;
	let t$5 = findCustomExtensionValue(e, t.keyUsage);
	return t$5 === void 0 ? void 0 : L.decode(t$5).flags;
}
/** Whether a typed GeneralName carries a non-empty identity value. */
function subjectAltNameHasIdentity(e) {
	switch (e.type) {
		case "directoryName": return e.derHex.length > 0;
		case "krb5PrincipalName": return e.realm.length > 0 || e.nameString.length > 0;
		default: return e.value.length > 0;
	}
}
/** Whether a custom subjectAltName value decodes to at least one non-empty GeneralName. */
function customSubjectAltNameHasIdentity(e) {
	return z.decode(e).some(subjectAltNameHasIdentity);
}
// ../../dist/x509/extensions/build.js
/**
* Assemble certificate extensions and CSR extension requests.
*
* @module
*/
/**
* Build the v3 extensions block for a certificate.
*
* Automatically adds SKI, AKI (when a key identifier is given), and
* a default `{ ca: false }` when neither typed nor raw basic constraints
* are supplied through {@linkcode CertificateExtensionsInput}.
*
* @param subjectPublicKeyInfo DER-encoded SPKI of the subject.
* @param authorityKeyIdentifier Key identifier for the AKI, or `undefined` to omit it.
* @param input Optional extension configuration.
* @param subjectIsEmpty Whether the certificate subject DN is empty. When `true`, a
*   subjectAltName extension is required and marked critical per RFC 5280 §4.2.1.6.
* @returns Array of DER-encoded Extension SEQUENCEs.
*/
function buildCertificateExtensions(e, t, n, r = !1) {
	return assertCustomExtensionsValid(n, "certificate"), assertSafeCurveKeyUsage(e, n), assertNoRevAvailProfile(n), assertCertificateKeyUsage(n), encodeExtensions(n, {
		subjectPublicKeyInfo: e,
		authorityKeyIdentifier: t,
		subjectIsEmpty: r
	});
}
/** Build a CSR extensionRequest without generating key identifiers or default basicConstraints. */
function buildRequestedExtensions(e) {
	return assertCustomExtensionsValid(e, "csr"), encodeExtensions(e);
}
/** Keep extension ordering and override resolution identical for both builders. */
function encodeExtensions(e = {}, t) {
	let n = resolveCriticalityOverrides(e, t?.subjectIsEmpty === !0), i = [], a = /* @__PURE__ */ new Set();
	function add(e, t) {
		if (t === void 0 || Array.isArray(t) && t.length === 0) return;
		let r = n[e.field] ?? e.defaultCritical;
		pushExtension(i, a, e.oid, e.encode(t), r);
	}
	let o = e.basicConstraints;
	t && o === void 0 && findCustomExtensionValue(e, I.oid) === void 0 && (o = { ca: !1 }), add(I, o), t && (add(Y, buildSubjectKeyIdentifier(t.subjectPublicKeyInfo)), add(X, t.authorityKeyIdentifier)), add(L, e.keyUsage), add(V, e.nameConstraints), add(z, e.subjectAltNames), add(R, e.extendedKeyUsage), add(H, e.certificatePolicies), add(U, e.policyMappings), add(W, e.policyConstraints), add(G, e.inhibitAnyPolicy), add(K, e.authorityInfoAccess), add(q, e.crlDistributionPoints), e.noRevAvail === !0 && add(J, !0);
	for (let t of e.customExtensions ?? []) pushExtension(i, a, t.oid, new Uint8Array(t.value), t.critical ?? !1);
	return i;
}
/**
* Encode and push an extension, rejecting duplicate OIDs.
*
* Duplicate identity is the canonical OID, because two spellings that differ only
* by leading zeros in an arc encode to the same wire bytes. The diagnostic quotes
* the OID as submitted, which is the string the caller can find in their input.
*/
function pushExtension(r, i, a, o, s = !1) {
	let c = validateOid(a);
	i.has(c) && throwExtensionEncoderError("duplicate_extension_oid", `Duplicate extension OID: ${a}`), i.add(c), r.push(encodeExtension(a, o, s));
}
// ../../dist/x509/certificate/issue.js
/**
* Create X.509 certificates from typed names, extensions, and WebCrypto keys.
*
* Use this module to issue a certificate from an existing issuer key pair or to
* generate a self-signed certificate in one step.
*
* @module
*/
/**
* Create a self-signed certificate.
*
* Reuses `input.keyPair` when provided; otherwise generates a new key pair from
* `input.algorithm`. The returned certificate uses `input.subject` as both
* issuer and subject.
*
* @example
* ```ts
* const { certificate, keyPair } = await createSelfSignedCertificate({
* 	subject: { commonName: 'example.com' },
* 	algorithm: { kind: 'ecdsa', curve: 'P-256' },
* });
* ```
*
* @param input Certificate subject, key, validity, and extension settings.
* @returns The certificate plus the key pair used to sign it.
*/
async function createSelfSignedCertificate(e) {
	let t = e.keyPair ?? await generateKeyPair(e.algorithm);
	return {
		certificate: await issueCertificate({
			issuer: e.subject,
			subject: e.subject,
			publicKey: t.publicKey,
			signerPrivateKey: t.privateKey,
			...e.validity === void 0 ? {} : { validity: e.validity },
			...e.serialNumber === void 0 ? {} : { serialNumber: e.serialNumber },
			...e.extensions === void 0 ? {} : { extensions: e.extensions },
			...e.signature === void 0 ? {} : { signature: e.signature }
		}, "subject"),
		keyPair: t
	};
}
/**
* Create an X.509 certificate signed by `input.signerPrivateKey`.
*
* Omit `issuer` to copy the exact subject DER of `issuerCertificate`, including
* repeated attributes and multi-valued RDNs. An explicit `issuer` takes precedence.
*
* The certificate encodes `input.subject`, `input.publicKey`, and any supplied
* extensions. When `serialNumber` is omitted, a random positive serial number is
* generated. When `validity` is omitted, the certificate is valid from now for
* 30 days.
*
* @example
* ```ts
* const certificate = await createCertificate({
* 	subject: { commonName: 'example.com' },
* 	publicKey: leafKeys.publicKey,
* 	signerPrivateKey: issuer.keyPair.privateKey,
* 	issuerCertificate: issuer.certificate.der,
* });
* ```
*
* @param input Issuer, subject, key, validity, and extension settings.
* @returns The encoded certificate material.
*/
function createCertificate(e) {
	return issueCertificate(e, "issuer");
}
/**
* Signs a certificate whose authority key identifier comes from
* `input.issuerCertificate`, or from its own subject key when `authority` is
* `'subject'` (RFC 5280 §4.2.1.1).
*/
async function issueCertificate(e, t) {
	let i = await exportSpkiDer(e.publicKey), d = e.issuerCertificate === void 0 ? void 0 : issuerCertificateOf(e.issuerCertificate), f = t === "subject" ? buildSubjectKeyIdentifier(i) : d === void 0 ? void 0 : issuerKeyIdentifier(d), p = getSignatureAlgorithm(e.signerPrivateKey, e.signature), h = resolveValidity(e.validity), g = issuerNameDer(e.issuer, d), _ = isNameInputEmpty(e.subject), C = buildCertificateExtensions(i, f, e.extensions, _), w = sequence([
		explicitContext(0, integerFromNumber(2)),
		encodeSerialNumber(e.serialNumber),
		encodeAlgorithmIdentifier(p),
		g,
		sequence([time(h.notBefore), time(h.notAfter)]),
		encodeName(e.subject),
		i,
		explicitContext(3, sequence(C))
	]), T = await signBytes(e.signerPrivateKey, p, w);
	return materializeCertificate(sequence([
		w,
		encodeAlgorithmIdentifier(p),
		bitString(T)
	]));
}
function issuerNameDer(t, n) {
	if (t !== void 0) {
		if (!isNameInputEmpty(t)) return encodeName(t);
	} else if (n !== void 0 && n.subject.attributes.length > 0) return hexToBytes(n.subject.derHex);
	return throwMicro509Error("issuer_distinguished_name_empty", "issuer must be a non-empty distinguished name");
}
/** The parsed issuer certificate of a certificate being built. */
function issuerCertificateOf(e) {
	try {
		return parseCertificateFromSource(e);
	} catch (e) {
		return rethrowDecodeRefusal(e, n), throwMicro509Error("issuer_certificate_invalid", "issuerCertificate must be a PEM, DER or parsed certificate");
	}
}
/**
* Convert DER bytes into all exported certificate encodings.
*
* @param der DER-encoded certificate bytes.
* @returns DER, PEM, and base64 views of the same certificate.
*/
function materializeCertificate(e) {
	return {
		der: e,
		pem: pemEncode("CERTIFICATE", e),
		base64: base64Encode(e)
	};
}
/**
* Resolve defaults for a certificate validity window.
*
* @param input Optional validity settings.
* @returns A concrete `notBefore` and `notAfter` pair.
*/
function resolveValidity(e) {
	let t = e?.notBefore ?? /* @__PURE__ */ new Date(), n = e?.notAfter ?? addDays(t, e?.days ?? 30);
	return (Number.isNaN(t.getTime()) || Number.isNaN(n.getTime())) && throwMicro509Error("validity_date_invalid", "notBefore and notAfter must be valid dates"), n.getTime() <= t.getTime() && throwMicro509Error("validity_not_after_before_not_before", "notAfter must be after notBefore"), {
		notBefore: t,
		notAfter: n
	};
}
/**
* Return a new date offset by a whole number of UTC days.
*
* @param date Base date.
* @param days Number of days to add.
* @returns The shifted date.
*/
function addDays(e, t) {
	let n = new Date(e.getTime());
	return n.setUTCDate(n.getUTCDate() + t), n;
}
/**
* Encode a certificate serial number as a DER INTEGER.
*
* @param serialNumber Serial number bytes, big-endian; a random one is generated when omitted.
* @returns The DER INTEGER element.
* @throws a `ResultError` with code `serial_number_not_positive` or
* `serial_number_too_long` when RFC 5280 §4.1.2.2 forbids the value.
*/
function encodeSerialNumber(e) {
	if (e === void 0) return integer(randomSerialNumber());
	let t = 0;
	for (; t < e.length && e[t] === 0;) t += 1;
	let n = e.subarray(t), r = n[0];
	return r === void 0 && throwMicro509Error("serial_number_not_positive", "serialNumber must be a positive integer"), n.length + +(r >= 128) > 20 && throwMicro509Error("serial_number_too_long", "serialNumber must not exceed 20 octets"), integer(n);
}
/**
* Generate a random positive serial number suitable for certificate issuance.
*
* @returns A 16-byte positive serial number.
*/
function randomSerialNumber() {
	let e = getCrypto().getRandomValues(/* @__PURE__ */ new Uint8Array(16));
	return e[0] = (e[0] ?? 0) & 127, (e[0] ?? 0) === 0 && (e[0] = 1), e;
}
// ../../dist/x509/csr/issue.js
/**
* PKCS#10 Certificate Signing Request (CSR) creation.
*
* Builds a CSR from a subject name, WebCrypto key pair, and optional extensions,
* producing DER, PEM, and base64 outputs.
*
* @module
*/
/**
* Creates a PKCS#10 Certificate Signing Request signed with the given private key.
*
* The CSR embeds the public key's SPKI, the subject name, and any requested extensions
* as attributes. The signature proves possession of the private key.
*
* @example
* ```ts
* import { createCertificateSigningRequest } from 'micro509';
*
* const keyPair = await crypto.subtle.generateKey(
*   { name: 'ECDSA', namedCurve: 'P-256' },
*   true,
*   ['sign', 'verify'],
* );
* const csr = await createCertificateSigningRequest({
*   subject: { commonName: 'example.com' },
*   publicKey: keyPair.publicKey,
*   signerPrivateKey: keyPair.privateKey,
*   extensions: { subjectAltNames: [{ type: 'dns', value: 'example.com' }] },
* });
* console.log(csr.pem);
* ```
*/
async function createCertificateSigningRequest(i) {
	let o = getSignatureAlgorithm(i.signerPrivateKey, i.signature), s = await exportSpkiDer(i.publicKey), m = buildAttributes(i.extensions), g = sequence([
		integerFromNumber(0),
		encodeName(i.subject),
		s,
		implicitConstructedContext(0, concatBytes(m))
	]), _ = await signBytes(i.signerPrivateKey, o, g), v = sequence([
		g,
		encodeAlgorithmIdentifier(o),
		bitString(_)
	]);
	return {
		der: v,
		pem: pemEncode("CERTIFICATE REQUEST", v),
		base64: base64Encode(v)
	};
}
/** Encodes extensions into a CSR extensionRequest attribute, or returns empty. */
function buildAttributes(e) {
	let t$1 = buildRequestedExtensions(e);
	return t$1.length === 0 ? [] : [sequence([objectIdentifier(t.extensionRequest), setOf([sequence(t$1)])])];
}
// ../../dist/x509/names/display.js
/**
* Human-readable text for parsed names.
*
* Renders a {@linkcode ParsedName} or {@linkcode SubjectAltName} as a display string,
* covering every variant of the union without the caller narrowing it by hand.
*
* @module micro509/x509/name-text
*/
/**
* Renders one {@linkcode SubjectAltName} as text.
*
* | variant | rendering |
* | --- | --- |
* | `dns`, `ip`, `email`, `uri`, `srv` | the value itself |
* | `directoryName` | {@linkcode distinguishedNameToString} of the embedded name, or the DER hex if it does not decode |
* | `unknown` | lowercase hex of the raw content bytes |
*
* @example Render every SAN of a parsed certificate
* ```ts
* const names = (parsed.subjectAltNames ?? []).map((name) => subjectAltNameToString(name));
* // ['example.com', '192.0.2.1', 'CN=Example CA,C=US']
*
* subjectAltNameToString({ type: 'dns', value: 'example.com' }, { prefix: true }); // 'DNS:example.com'
* ```
*/
function subjectAltNameToString(e, t) {
	let n = subjectAltNameText(e);
	return t?.prefix === !0 ? `${subjectAltNameLabel(e)}:${n}` : n;
}
/**
* The `openssl x509 -text` label for a {@linkcode SubjectAltName} variant —
* `DNS`, `IP Address`, `email`, `URI`, `SRV`, `SmtpUTF8Mailbox`, `UPN`, `KRB5PrincipalName`, `DirName`, `othername`, `X400Name`,
* `EdiPartyName`, `Registered ID`, or `[tag <n>]` for raw `unknown` input.
*/
function subjectAltNameLabel(e) {
	switch (e.type) {
		case "dns": return "DNS";
		case "ip": return "IP Address";
		case "email": return "email";
		case "uri": return "URI";
		case "srv": return "SRV";
		case "smtpUtf8Mailbox": return "SmtpUTF8Mailbox";
		case "upn": return "UPN";
		case "krb5PrincipalName": return "KRB5PrincipalName";
		case "directoryName": return "DirName";
		case "otherName": return "othername";
		case "x400Address": return "X400Name";
		case "ediPartyName": return "EdiPartyName";
		case "registeredID": return "Registered ID";
		case "unknown": return `[tag ${String(e.tag)}]`;
		default: throw Error(`Unhandled SubjectAltName type: ${String(e)}`);
	}
}
/**
* Renders a {@linkcode ParsedName} as an RFC 4514 distinguished name string, e.g. `CN=Example CA,O=Acme,C=US`.
*
* RDNs are emitted in reverse encoding order and multi-valued RDNs are joined with `+`,
* both per RFC 4514 [§2](https://datatracker.ietf.org/doc/html/rfc4514#section-2).
* Attribute types outside the RFC 4514 [§3](https://datatracker.ietf.org/doc/html/rfc4514#section-3)
* keyword table use the short names `openssl` prints, falling back to the dotted OID.
*
* @example
* ```ts
* distinguishedNameToString(parsed.subject); // 'CN=example.com,O=Acme\\, Inc.,C=US'
* ```
*/
function distinguishedNameToString(e) {
	return [...e.rdns].reverse().map((e) => relativeDistinguishedNameToString(e)).join(",");
}
/** Renders one {@linkcode ParsedRelativeDistinguishedName}, joining a multi-valued RDN's attributes with `+`. */
function relativeDistinguishedNameToString(e) {
	return e.attributes.map((e) => attributeToString(e)).join("+");
}
/** Characters RFC 4514 [§2.4](https://datatracker.ietf.org/doc/html/rfc4514#section-2.4) escapes wherever they appear. */
const i = /* @__PURE__ */ new Set([
	"\"",
	"+",
	",",
	";",
	"<",
	">",
	"\\"
]);
function attributeToString(e) {
	return `${o[e.oid] ?? e.oid}=${escapeAttributeValue(e.value)}`;
}
function escapeAttributeValue(e) {
	let t = [...e];
	return t.map((e, n) => {
		if (i.has(e)) return `\\${e}`;
		let r = e.codePointAt(0) ?? 0;
		return r < 32 || r === 127 ? `\\${r.toString(16).padStart(2, "0")}` : e === " " && (n === 0 || n === t.length - 1) ? "\\ " : e === "#" && n === 0 ? "\\#" : e;
	}).join("");
}
function subjectAltNameText(e) {
	switch (e.type) {
		case "dns":
		case "ip":
		case "email":
		case "uri":
		case "srv":
		case "smtpUtf8Mailbox":
		case "upn":
		case "registeredID": return e.value;
		case "krb5PrincipalName": return `${e.nameString.join("/")}@${e.realm}`;
		case "directoryName": return directoryNameText(e.derHex);
		case "otherName": return `${e.typeId}:${toHex(e.value)}`;
		case "x400Address":
		case "ediPartyName":
		case "unknown": return toHex(e.value);
		default: throw Error(`Unhandled SubjectAltName type: ${String(e)}`);
	}
}
function directoryNameText(t) {
	try {
		return distinguishedNameToString(parseDistinguishedNameDer(hexToBytes(t)));
	} catch {
		return t;
	}
}
export { createCertificateSigningRequest as a, buildCertificateExtensions as c, getSubjectPublicKey as d, getSubjectPublicKeyOrThrow as f, subjectPublicKeyInfoFingerprint as h, subjectAltNameToString as i, buildRequestedExtensions as l, certificateFingerprint as m, relativeDistinguishedNameToString as n, createCertificate as o, matchCertificatePrivateKey as p, subjectAltNameLabel as r, createSelfSignedCertificate as s, distinguishedNameToString as t, certificateMatchesPrivateKey as u };
