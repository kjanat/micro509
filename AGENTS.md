# PROJECT KNOWLEDGE BASE

**Last updated:** 2026-10-02

## OVERVIEW

`micro509` is a zero-dependency TypeScript X.509/PKI library.
It is ESM-only, functional, strict-typed, and Bun-first in tooling.

PRERELEASE. NO DOWNSTREAM USERS.

## Correct the foundation before extending it

- If an existing contract, abstraction or assumption looks wrong, raise it as
  soon as you notice it. Show the failing behavior, trace the cause through its
  callers and propose a concrete correction with the compatibility impact.
- Before 1.0, challenge compatibility decisions that would preserve incorrect
  behavior. If a change needs a decision, surface it before building on that
  behavior. Continue independent work while the decision is pending.
- Fix an approved issue at its source, migrate affected callers and examples,
  and test the public entry points. Avoid workarounds that hide the defect.
- Before resolving a reviewer's comment, reply in the same thread with the
  change and how you verified it. If you cannot reply, leave the thread open.

## Write documentation for the reader

- Give each example one question to answer. Use descriptive names, separate
  steps with blank lines and show the result that answers the question.
  Explain why a step matters or what a field means. Skip narration of obvious
  syntax, console formatting, build mechanics and editorial decisions.
- Examples may include complete, working credentials. Show example private
  keys, passwords and tokens in full when readers need them to inspect a
  format, run the code or compare results.
- Tie warnings to a specific risk, its consequence and the action a reader
  can take.
- Make every LiveCode rerun visibly different. Print a meaningful value
  produced by that run, such as a generated key, signature, nonce, serial
  number or ciphertext, alongside the result. A constant success flag, length
  or error code alone hides the work the example did.
- Reserve `data-output="deterministic"` for examples that must reproduce
  fixed external fixtures or published vectors. If an example generates data,
  show it. Run the example twice and compare the actual console output.
- Keep tables scannable. Link to configuration or use a Markdown footnote for
  details that would widen a row. Check the rendered result on narrow screens.
- Avoid middle dots in documentation and UI labels. Use parentheses for
  secondary details and `×` for multiplication.
- Run the examples and read their output. Check that the normal case works
  and that each expected failure produces the documented error.

## POSITIONING (WHY THIS LIBRARY)

The practical middle for X.509/PKI in JavaScript: modern workflows, pure
WebCrypto, zero dependencies, and typed results so callers act on failures.
Verification is the headline surface. `verifyCertificateChain` returns a
discriminated `Result` with a typed error code, the failing certificate index,
and structured `details`.

`Result` versus throw follows where the input originates:

- Untrusted runtime input returns `Result<T, Micro509Error>` with a stable error
  code. This covers parse (`src/x509/certificate/read.ts`), verify, key import
  (`src/keys/`), SSH key files (`src/ssh/`), PEM/PKCS boundaries, and revocation.
- Builder construction input is developer-supplied. `createCertificate`,
  `createSelfSignedCertificate`, and the `encode*` extension helpers return their
  material directly and throw on invalid config (empty `keyUsage`, duplicate
  policy OID). Routing these through `Result` would force the whole builder API
  to become `Result`-returning. Keep them as throws.
- A builder throw is a `ResultError` carrying a stable `code`, thrown via
  `throwMicro509Error` (`src/result/result.ts`). Detect it with `isResultError`
  and branch on `error.code`. Codes are per-operation unions co-located with the
  builder (`ExtensionEncoderErrorCode`, `CrlEncoderErrorCode`,
  `NameEncoderErrorCode`, `CreateCertificateErrorCode`, `SignJoseErrorCode`). Builder *config*
  validation carries a code, and so do the two decode refusals of
  `src/internal/asn1/decode-refusal.ts`: `unsupported` for a construct micro509
  does not decode and `limit_exceeded` for an implementation limit, which every
  parse boundary maps onto its result codes. Other DER decode guards and
  `_exhaustive` invariants stay bare `throw new Error`, and a boundary reports
  them as `malformed`.

How strict a check is belongs to the caller:

- Where a standard leaves a choice to the relying party or to local policy,
  expose every alternative the standard allows as a typed option. Never
  hardcode one of them as micro509 policy.
- Every such option has a safe default: the alternative that fails closed and
  complies with the standard. Document the default and cite the section that
  leaves the choice open.
- Parsing keeps every value the input carries, unrecognized ones included, as a
  typed variant. A value dropped at parse time leaves the caller nothing to
  decide on.
- Where the standard requires a behaviour (MUST, MUST NOT, a fixed rule),
  implement it unconditionally. An option exists only where the standard
  leaves room.
- Existing examples: `ocspProfile`, `responderRevocationPolicy`,
  `crlMaxAgeMs`, `unrecognizedReasonCode`, `crlSignerSelfEvidence`.

## STRUCTURE

```tree
micro509/
├── src/               # entrypoint barrels (src/*.ts) + domain modules
│   ├── x509/          # cert + CSR + extension + parse APIs
│   ├── verify/        # chain validation + policy + identity checks
│   ├── revocation/    # CRL/OCSP lifecycles
│   ├── kdf/           # Argon2 inputs, dispatch and portable implementation
│   ├── keys/          # key import/export, generation, pair checks and RSA digest rebinding
│   ├── crypto/        # detached sign/verify, SHA-2 names and ECDSA signature encoding
│   ├── der/           # public DER encode/decode surface (micro509/der)
│   ├── pem/           # PEM encode/decode boundary
│   ├── pkcs/          # PKCS-7 and PKCS#12 workflows
│   ├── ssh/           # optional OpenSSH key lines, openssh-key-v1 files, SHA256 fingerprints
│   ├── jose/          # optional compact JWE, JWS/JWT and JWKS (micro509/jose)
│   │                  # RS256/384/512, ES256/384 and native ML-DSA-44/65/87
│   ├── result/        # shared result/error algebra
│   └── internal/      # implementation-only modules
│       ├── asn1/
│       ├── crypto/
│       ├── password/
│       └── shared/
├── test/              # feature suites, helpers, oracle adapters, PKITS fixtures
├── docs/              # scope statements, harness docs, vendored RFC text
├── site/              # VitePress docs site + generated API pages
├── packages/          # workspace tooling (doc-render, VitePress plugins)
├── examples/          # runnable consumers (browser, vite, tsc-compat)
├── scripts/           # build, smoke, and doc-render helper scripts
├── .github/actions/   # reusable CI setup/release validation actions
├── .github/openssl/   # OpenSSL image Dockerfile + usage README for ghcr.io/kjanat/openssl{,-prebuilt}
├── comparisons/       # competitor notes
├── dist/              # generated build output
└── .opencode/         # local agent workflow state
```

## WHERE TO LOOK

| Task                              | Location                                                                            | Notes                                                         |
| --------------------------------- | ----------------------------------------------------------------------------------- | ------------------------------------------------------------- |
| Public API surface                | `src/index.ts`                                                                      | root barrel for `micro509`                                    |
| Domain entrypoints                | `src/x509.ts`, `src/verify.ts`, `src/revocation.ts`, `src/keys.ts`, `src/crypto.ts` | domain-specific high-level entry surfaces                     |
| Package entry routing             | `package.json`                                                                      | `exports`, `imports`, scripts                                 |
| Chain validation                  | `src/verify/workflow.ts`, `src/verify/path.ts`                                      | candidate path building, policy composition                   |
| Certificate/CSR parsing           | `src/x509/certificate/read.ts`, `src/x509/csr/read.ts`                              | DER/PEM parse boundary + extension decoding                   |
| Revocation                        | `src/revocation/crl/`, `src/revocation/ocsp/`, `src/revocation/chain.ts`            | CRL + OCSP creation, parse, validate, verify                  |
| JOSE (JWE/JWS/JWT/JWKS)           | `src/jose.ts`, `src/jose/`, `src/jose/jwe.ts`                                       | `jws.ts` tokens, `jwt.ts` claims, `jwks.ts`, `remote-jwks.ts` |
| Key import/export                 | `src/keys/`                                                                         | PKCS#1/8, SEC1, SPKI, JWK flows                               |
| DER codec surface                 | `src/der/der.ts`                                                                    | public DER encode/decode (`micro509/der`)                     |
| Extension model/builders          | `src/x509/extensions/`                                                              | typed extension schema and encoder helpers                    |
| Test helpers and internals probes | `test/helpers/`, `test/internals.test.ts`                                           | shared DER helpers, internal probing through imports          |
| Standards scope                   | `docs/PKIX-SCOPE.md`                                                                | claim boundaries                                              |
| Docs site                         | `site/.vitepress/config.ts`, `site/guide/`, `site/api/`                             | VitePress config, authored guides, generated API              |
| Reusable CI actions               | `.github/actions/`                                                                  | shared setup + release version validation                     |
| SSH keys                          | `src/ssh/public-line.ts`, `src/ssh/private-key.ts`, `src/ssh/wire.ts`               | optional `micro509/ssh`; builds on JWK key APIs               |

## CONVENTIONS

- Domain entrypoints own feature ownership; concrete lifecycle modules do implementation.
- `src/*.ts` barrels are re-export-only unless local file owners expand naturally.
- Every `src/*.ts` file is a published entrypoint. tsdown builds each one, and the
  build writes the `package.json` and `jsr.json` exports from them. Put
  implementation in a domain directory. `test/conventions.test.ts` checks that
  `jsr.json` publishes every one and that each one only re-exports.
- Relative imports use `.ts` extensions; `#micro509/*` subpath imports are extensionless (the `imports` map supplies `.ts`).
- Import boundaries: public leaf modules may use `#micro509/internal/*`, not sibling barrels.
- Return typed result unions for expected failures; throw only for invariants.
- `readonly` and exhaustive ADTs with `never` checks.
- Keep complexity-reduction helpers beside their owning codec, engine, or
  lifecycle module so behavior and failure mapping remain locally traceable.
- Biome must never process YAML. Keep `.yml` and `.yaml` force-ignored in
  `biome.jsonc` and excluded from the Biome plugin associations in `.dprint.json`.
  YAML formatting belongs to the dedicated YAML plugin.

## ANTI-PATTERNS (THIS PROJECT)

Avoid the following in this project:

- `any`
- Non-null assertions `!`
- `as Type`; use `as const` and `as const satisfies` only
- Classes or default exports
- Mocks in tests
- `eslint-disable` or `@ts-ignore`
- `await expect()` in tests
- Over-claiming RFC support outside `docs/PKIX-SCOPE.md`
- Editing `docs/rfc` — it is vendored text, not project prose
- Committing or un-ignoring `docs/itu/**` or `docs/ms/**`; ITU-T and Microsoft Open Specifications source is redistribution-restricted and stays gitignored (`.gitignore`)

## CODE MAP

| Symbol                 | Type          | Location            | Refs                                      |
| ---------------------- | ------------- | ------------------- | ----------------------------------------- |
| `src/index.ts`         | barrel export | root surface        | Re-exports all stable API slices          |
| `src/x509.ts`          | domain barrel | X.509 feature slice | Certificate, CSR, parse, extension APIs   |
| `src/verify.ts`        | domain barrel | verification slice  | Path, policy, identity, name constraints  |
| `src/revocation.ts`    | domain barrel | revocation slice    | CRL/OCSP orchestration                    |
| `src/der.ts`           | domain barrel | DER slice           | public DER encode/decode surface          |
| `src/result/result.ts` | result ADT    | shared model        | central `Result`/`Micro509Error` contract |

## COMMANDS

```bash
bun bd                # tsdown build to dist/
bun build             # tsdown build (same command as bd)
bun typecheck         # tsc across src, other, regular, and site configs
bun test              # bun test --concurrent (test:coverage for coverage)
bun test:pkits        # NIST PKITS conformance suite
bun test:differential # OpenSSL differential (set DIFFERENTIAL_OPENSSL=1)
bun spec list         # section-level reader for the vendored standards corpus
bun docs:lint         # deno doc lint on public exports (CI gate)
bun lint              # biome lint
bun fmt               # kfmt (kprint fmt)
```

### Dependency bootstrap

- Do not stop at a missing executable or an empty `node_modules/` directory.
  Install the dependencies before running project checks.
- Use the latest stable Bun release; an older system-provided Bun may not
  understand the workspace catalog or the test APIs used by this repository.
- Install the lockfile-resolved dependency versions with
  `bun install --frozen-lockfile`. Do not substitute globally installed
  formatter, linter, or task-runner binaries for the project dependencies.

```bash
curl -fsSL https://bun.sh/install | bash # install or upgrade to latest stable Bun
export PATH="$HOME/.bun/bin:$PATH"
bun install --frozen-lockfile
```

## NOTES

- Repo and package name are both `micro509` (local checkout dir may still be `ts-x509`).
- `dist/` and `node_modules/` are generated output, not source of truth.
- `docs/deno/`, `site/api/`, and `site/.vitepress/cache/` are generated; document or edit their inputs instead.
- `docs/` text sources: `docs/rfc/` is vendored IETF RFC text (read-only reference), and `bun rfc` writes each RFC's HTML beside it into the gitignored `docs/rfc-html/`; `docs/itu/` is gitignored ITU-T source and `docs/ms/` gitignored Microsoft Open Specifications source (e.g. `docs/ms/MS-WCCE/`), and neither may be tracked. `docs/PKIX-SCOPE.md` is the authored scope statement.
- `packages/` holds workspace tooling (doc-render, VitePress plugins). It, `scripts/` and `.claude/` are excluded from the coverage gate (`bunfig.toml` `coveragePathIgnorePatterns`), which measures `src/` only.
- `package.json` `exports` are generated by tooling; edit source + build inputs, not output.
