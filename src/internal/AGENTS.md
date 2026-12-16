# Shared library internals

Domain-specific readers and workflows live with the domain that owns them.
The modules here serve multiple domains.

| Directory   | Responsibility                                                                       |
| ----------- | ------------------------------------------------------------------------------------ |
| `asn1/`     | DER and BER, OID resolution, AlgorithmIdentifier and SPKI structure, decode refusals |
| `crypto/`   | Primitive metadata, WebCrypto, arithmetic and operations with supplied keys          |
| `password/` | PBES2, PBKDF2 limits and shared AES-CBC decryption for encrypted keys and PFX        |
| `shared/`   | Byte comparison, base64, IP, IDNA, mailbox and URI host utilities                    |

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
- Register new OIDs in `asn1/oid-tree.ts` under their registration arc; consume
  them as `OIDS.<name>`. Never inline a dotted-decimal literal in source.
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
- `password/decrypt.ts` shares AES-CBC decryption for PBES2 and traditional
  PEM. Only an opaque CBC rejection can indicate a bad password or corrupt
  data. Preserve distinguishable provider faults through key and PFX import.
- `crypto/digest-names.ts` owns WebCrypto digest names, sizes and SHA-2
  normalization. `crypto/digests.ts` adds digest, HMAC and signature identifiers.
- `crypto/curve-parameters.ts` owns ECDSA widths and hash defaults.
  `prime-ec.ts` adds NIST curve parameters and `safe-curves.ts` covers RFC 8410.
- `crypto/signature-operation.ts` selects WebCrypto parameters without ASN.1
  identifiers or certificate policy. `rsa.ts` owns modulus and padding limits,
  `ml-dsa.ts` the ML-DSA parameter sets and `aes-cbc.ts` the cipher profiles.
  Protocol owners select their allowed combinations and enforce wire rules.
  Share RSA JWK algorithm bindings in `src/jose/jwa.ts` while keeping
  JWS and JWE admission in `src/jose/`.
- Keep sign/verify dispatch symmetric in `signing.ts` and `sig-verify.ts`.
  The SPKI adapter in `src/crypto/verify.ts` calls a supplied verifier
  only after native dispatch refuses the algorithm, and hands it copies made
  with `new Uint8Array(bytes)`. `Buffer#slice` returns a view of the caller's
  memory.
- Preserve wire-level behavior in `shared/` helpers; tiny changes can fan out.
- If a helper starts encoding protocol policy, move it to the owning domain or engine.
- Keep complexity-reduction helpers in the codec or engine that owns their
  invariants; a lint-driven extraction is not by itself a reason for a new bucket.

## ANTI-PATTERNS

- Do not add public-level compatibility comments in internal modules.
- Do not copy utility logic that already exists in another internal bucket.
- Do not introduce new ad-hoc DER decoding inside domain modules.
