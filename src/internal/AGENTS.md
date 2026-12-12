# `src/internal/` - Implementation Spine

Non-public internals for codecs, cryptography, and verification engines.

## OVERVIEW

`src/internal/` hosts reusable low-level spines consumed by all domains.
Public barrels should stay in domain folders.

## STRUCTURE

```tree
internal/
├── asn1/    # DER/ASN.1 primitives, OID catalog
├── crypto/  # signature, hashing, encryption helpers
├── jose/    # JWA bindings, canonical base64url and duplicate-rejecting JSON
├── shared/  # base64 + DN + IP + IDNA + URI host helpers with cross-domain use
├── verify/  # policy/path/constraint engines
└── x509/    # extension/name metadata helpers
```

## WHERE TO LOOK

| Need                     | Location  | Notes                                                    |
| ------------------------ | --------- | -------------------------------------------------------- |
| ASN.1 and OID core       | `asn1/`   | DER encoding/parsing + OID resolution                    |
| Crypto dispatch          | `crypto/` | algorithm/profile/sign/verify plumbing                   |
| JOSE codecs              | `jose/`   | strict base64url and JSON; `jose/` owns the policy       |
| Cross-domain utilities   | `shared/` | base64 + DN + IP + IDNA + URI host (pure, deterministic) |
| Name / extension helpers | `x509/`   | registry + field metadata + bit and name decoding        |
| Verification engines     | `verify/` | high-complexity policy/name-constraint/path logic        |

## CONVENTIONS

- Internal modules may be imported broadly, but should not be exported through
  root API barrels unless requested by API changes.
- Keep import direction inward: public leaf → internal.
- Avoid public barrel dependence inside internal modules.
- `shared/` helpers must stay pure and deterministic; do not add domain-specific
  policy logic there.
- `shared/idna-tables.ts` is generated; regenerate it with
  `bun scripts/idna-tables.bun.ts` and never edit it by hand.
- Keep parser limits explicit when traversing nested structures.
- A decoder that refuses input without calling it malformed throws through
  `asn1/decode-refusal.ts`: `unsupported` for a construct micro509 does not
  decode, `limit_exceeded` for an implementation limit such as
  `MAX_OID_SUBIDENTIFIER_OCTETS` or `DEFAULT_MAX_DER_DEPTH`. Every Result
  boundary maps those codes with `decodeFailureResult` or `decodeRefusalOf`; a
  bare `throw new Error` stays `malformed`. A catch that replaces a decode
  error with its own message calls `rethrowDecodeRefusal` first.
- Use integer and length helpers from `asn1/` instead of local reimplementation.
- Register new OIDs in `asn1/oids.json` under their registration arc; consume
  them as `OIDS.<name>`. Never inline a dotted-decimal literal in source.
- New certificate extensions get an `ExtensionDefinition` in
  `x509/extension-registry.ts` (decode/encode/assertProfile/applyParsed +
  accumulator field), not ad-hoc decoding at call sites.
- `assertProfile` is required. It receives the decoded value and the extension's
  criticality, and delegates payload rules to the encoder that owns them. It runs
  only in builders, over a `customExtensions` entry carrying a known OID, so a raw
  value meets the same bar as the typed input. Parsing stays tolerant and never
  calls it.
- An extension whose criticality RFC 5280 fixes calls `assertExtensionCriticality`
  from its `assertProfile`, and its `defaultCritical` must agree; a test in
  `test/internals.test.ts` runs every definition's hook at its own default.
- Compare OIDs canonically. `validateOid` returns the canonical spelling, and
  `getExtendedKeyUsageOid` / `getAuthorityInfoAccessMethodOid` resolve to it, so a
  redundant-leading-zero alias cannot dodge a rule keyed on OID equality.
- `x509/general-name.ts` is the only GeneralName decoder; certificate and CRL
  parsing both consume it so the two layers cannot drift on an alternative.
- `x509/general-name-profile.ts` owns GeneralName content profiles: the
  SRVName grammar, the URI name constraint, DirectoryString, EDIPartyName,
  and ORAddress (schema in `x509/or-address.ts`). The builder, initial
  constraints, and the name-constraint engine all call it, so issuance and
  evaluation accept the same language.
- URI name constraints and URI-ID matching read a URI's host through
  `shared/uri-host.ts`, so the two decisions see the same host.
- `asn1/asn1.ts` `checkStrictDer` walks one DER element and holds every
  universal-class element to the X.690 rules its tag fixes, DER's clauses 10
  and 11 included. It answers `unsupported` where those rules rest on ISO/IEC
  2022, ISO 8601 or implicitly tagged contents, and for UNIVERSAL 31 to 36,
  and throws `limit_exceeded` past its depth or tag-number limit. Use it where
  caller bytes must be DER throughout. The ordinary reader and
  `assertDerMaxDepth` keep their behaviour.
- `asn1/der.ts` `readIdentifier` reads X.690 §8.1.2 identifier octets for both
  the DER and the BER reader. A high-tag-number element keeps its leading
  octet in `tag` and its number in `tagNumber`, so compare `tagNumber` when the
  class allows numbers from 31 up.
- Keep primitive facts in `crypto/`. Use `digests.ts` for digest, HMAC and
  fixed-hash signature identifiers and sizes, `prime-ec.ts` for NIST curves,
  `safe-curves.ts` for RFC 8410 curves, `rsa.ts` for RSA key properties,
  `ml-dsa.ts` for parameter sets and `aes-cbc.ts` for cipher profiles.
  Protocol owners select their allowed combinations and enforce wire rules.
  Share RSA JWK algorithm bindings in `internal/jose/rsa.ts` while keeping
  JWS and JWE admission in `src/jose/`.
- Keep sign/verify dispatch symmetric in `signing.ts` and `sig-verify.ts`.
  Caller `signatureVerifiers` are verify-only: `sig-verify.ts` reaches one
  only after native dispatch refuses the algorithm, and hands it copies made
  with `new Uint8Array(bytes)`. `Buffer#slice` returns a view of the caller's
  memory.
- `verify/verify-path.ts` defers a link whose issuer key inherits DSA
  parameters (RFC 5280 §6.1.4 (e)) until a root or bare anchor ends the path.
  A root that leaves a deferred link unverified falls through to the bare
  anchors. An anchor that does gives way to the next matching anchor, and
  the search stays open when none completes the path.
- Preserve wire-level behavior in `shared/` helpers; tiny changes can fan out.
- If a helper starts encoding protocol policy, move it to the owning domain or engine.
- Keep complexity-reduction helpers in the codec or engine that owns their
  invariants; a lint-driven extraction is not by itself a reason for a new bucket.

## ANTI-PATTERNS

- Do not add public-level compatibility comments in internal modules.
- Do not copy utility logic that already exists in another internal bucket.
- Do not introduce new ad-hoc DER decoding inside domain modules.
