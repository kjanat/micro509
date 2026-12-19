# Library module map

Each top-level TypeScript file selects the public API for a published import.
Keep private models, readers and workflows inside their domain directories.
`internal/` holds primitives and codecs shared across domains.

## WHERE TO LOOK

| Area               | File/dir                                | Notes                                                 |
| ------------------ | --------------------------------------- | ----------------------------------------------------- |
| Package root       | `index.ts`                              | selected root exports                                 |
| Domain entrypoints | `x509.ts`, `verify.ts`, `revocation.ts` | public re-exports                                     |
| Key APIs           | `keys/`                                 | key I/O, pair checks, RSA rebinding and OAEP          |
| Crypto primitives  | `crypto/`                               | sign/verify, SHA-2 names, ECDSA signature encoding    |
| PEM boundary       | `pem/`                                  | encode/decode, block classification, RFC 1421 headers |
| PKCS workflows     | `pkcs/`                                 | PFX and PKCS#7 data lifecycles                        |
| SSH keys           | `ssh/`                                  | OpenSSH lines, private files, `SSH_ERROR_CODES`       |
| JOSE               | `jose/`                                 | compact JWE, JWS/JWT, local and opt-in remote JWKS    |
| Result model       | `result/`                               | shared typed `Result` and error constructors          |
| Internal spine     | `internal/`                             | ASN.1, crypto, password processing and shared helpers |

Compact JWS and JWT support RS256/384/512, ES256/384 and native ML-DSA-44/65/87.

## LOCAL CONVENTIONS

- Keep APIs by domain barrel; add files inside existing domain unless the domain
  model clearly needs a new public ownership file.
- A new `src/*.ts` file becomes a published subpath. Add one only for a new
  domain, and rebuild so `jsr.json` and `package.json` publish it.
- New OIDs go in `src/internal/asn1/oid-tree.ts` under their registration arc and
  are consumed as `OIDS.<name>`; never inline a dotted-decimal literal in
  source.
- Public API additions need both module export and barrel review.
- Internal helpers are not re-exported from public barrels unless they define API
  state.
- `src/internal/**` is implementation-only; tests and source should use
  `#micro509/internal/*` imports when they exist.
- Public leaf modules import from `internal` but must not import sibling public
  domain barrels.
- Validation semantics belong to `verify`; parse semantics belong to `x509`.
- PEM parsing/formatting lives only in `pem/pem.ts`; do not duplicate splitting
  logic in other modules.
- Key import/export must not silently fall back between schemes; fail with
  concrete error values. Keep WebCrypto assumptions and legacy compatibility
  options explicit and typed in `keys/algorithms.ts` and `keys/private/`.
- Do not return raw string errors in new result code; do not widen `Result`
  without callers handling the new branch.
- Split dense lifecycle functions into local normalization, parsing, and
  validation helpers before introducing another cross-domain utility module.

## Key operations and errors

- `keys/pair.ts` checks a fresh challenge without exporting keys. To check a
  non-extractable private key against a certificate, call `getSubjectPublicKey`
  with matching parameters, then `verifyKeyPair`. `wrapKeyPair` adds export
  helpers after verification. It performs no check itself.
- `x509/key-match.ts` owns exact SPKI comparison. `matchCertificatePrivateKey`
  uses `keys/derive.ts` and needs an extractable private key. The boolean
  helper returns false for a mismatch and throws on operational failures.
- `keys/rsa-hash.ts` rebinds extractable RSA keys across SHA-2 digests while
  preserving the scheme and usages. Use `normalizeSha2Digest` from `micro509/crypto`.
  `keys/oaep.ts` shares decryption failure handling with pair verification.
- Use `KeyOperationErrorCode` in `keys/operation.ts` for shared failures.
  `keys/import.ts` owns `KEY_IMPORT_REASONS` and native import classification.
  Preserve `provider_failure` and ambiguous `backend_rejected` through nested
  formats. `jose/jwk-import.ts` maps inconclusive imports to `key_resolution_failed`.
- `ssh/wire.ts` defines `SSH_ERROR_CODES`. Keep file decoding errors separate
  from provider failures. SSH import returns typed results and checks pairs
  via `verifyKeyPair`. Export and fingerprint errors throw `ResultError`.

## Verification and evidence

- `verify/workflow.ts` composes path validation, service identity and revocation.
  Delegated CRL and OCSP signers call `verify/path.ts` directly so validation
  stays independent of the workflow that requested it.
- `verify/path/search.ts` defers a link whose issuer key inherits DSA
  parameters (RFC 5280 §6.1.4 (e)) until a root or bare anchor ends the path.
  A root that leaves a deferred link unverified falls through to the bare
  anchors. An anchor that does gives way to the next matching anchor, and
  the search stays open when none completes the path.
- Once deferred links verify, `acceptsPath` applies the caller's `pathPolicy`.
  A rejection keeps the search open for other anchors and issuers. If no
  route succeeds, return `path_policy_rejected` unless the search exhausted
  its budget. Skip dead-end memoisation whenever a policy is present: the
  same issuer may be acceptable with different certificates below it.

## X.509 codecs

- `x509/extensions.ts` reads the Extension envelope. Parsing stays tolerant
  and never runs issuance profiles.
- Add a built-in extension to `x509/extensions/registry.ts` and its field
  to `EXTENSION_CRITICALITY` in `x509/extensions/criticality.ts`. Choose
  required, forbidden or configurable. Only configurable typed fields
  allow `extensions.critical` overrides. Mark a raw-only field `customOnly`.
- `defineExtensionDefinition` derives `defaultCritical` and wraps the required
  payload profile with `assertExtensionCriticality`. The builder applies the
  same policy to known OIDs supplied through `customExtensions`.
- `x509/extensions/build.ts` shares ordering and encoding between certificates
  and CSR requests. Keep context checks in `x509/extensions/profiles.ts`,
  including critical SAN for an empty certificate subject and critical basic
  constraints for certificate-signing CAs. Only issuance adds key identifiers
  and default basic constraints.
- `x509/certificate/issue.ts` copies the issuer certificate's subject DER
  unless a name is explicit. Preserve the existing required-issuer interface.
- Compare OIDs canonically. `validateOid` returns the canonical spelling, and
  `getExtendedKeyUsageOid` / `getAuthorityInfoAccessMethodOid` resolve to it, so a
  redundant-leading-zero alias cannot dodge a rule keyed on OID equality.
- `x509/names/tags.ts` owns `GENERAL_NAME_TAGS`. Use `tagNumber` for the
  context number and `wireTag` for the full DER identifier octet.
- `x509/names/general.ts` is the only GeneralName decoder; certificate and CRL
  parsing both consume it so the two layers cannot drift on an alternative.
- `x509/names/profile.ts` owns GeneralName content profiles: the
  SRVName grammar, the URI name constraint, DirectoryString, EDIPartyName,
  and ORAddress (schema in `x509/names/or-address.ts`). The builder, initial
  constraints, and the name-constraint engine all call it, so issuance and
  evaluation accept the same language.

## ANTI-PATTERNS

Avoid the following:

- Adding public-facing APIs under `src/internal/**`
- Splitting existing domain owners unless scope requires a new RFC-facing module
- Adding parse-tolerant behavior in validation layers
- Bypassing result ADTs with `throw` for expected domain failures
- Silently normalizing malformed PEM payloads
- Treating revocation transport failures as hard certificate failures
- Moving revocation semantics into parser-only modules
- Placing path-constraint or trust logic in X.509 domain files
- Adding ad-hoc extension decoding outside the owning codec
