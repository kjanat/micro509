# Contributing

Thanks for working on `micro509`.

This repo is small on purpose. Keep changes tight, typed, and honest about
scope.

## Read this first

Before changing behavior, read:

- `README.md`
- `docs/PKIX-SCOPE.md`
- `src/index.ts` if you are changing the public API surface

## Finding the right module

The top-level `src/*.ts` files select the public API. Changes to behavior go in
the owning domain. Import the specific operation or model when crossing domains.

| Area                     | Start here                                                                                                                                                                               |
| ------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Certificates and CSRs    | `src/x509/certificate/` and `src/x509/csr/` each contain a model, reader and issuer. `src/x509/source.ts` normalizes inputs.                                                             |
| Extensions and names     | `src/x509/extensions.ts` reads the envelope. `src/x509/extensions/` owns payloads, registration and builder profiles. `src/x509/names/` owns name codecs and comparison.                 |
| Verification             | `src/verify/workflow.ts` composes path, identity and optional revocation checks. `src/verify/path.ts` validates paths independently.                                                     |
| Revocation               | `src/revocation/chain.ts` and `certificate.ts` coordinate `evidence/`, `crl/` and `ocsp/`. Delegated signer checks use the path operation directly.                                      |
| Keys and signatures      | `src/keys/` handles formats and WebCrypto imports. `src/crypto/verify.ts` combines SPKI import with verification. `src/internal/crypto/` owns primitive facts and key-backed operations. |
| Containers and passwords | `src/pkcs/cms/` and `src/pkcs/pkcs12/` own container rules. `src/internal/password/` shares PBES2, PBKDF2 and work budgeting with key import.                                            |
| JOSE and SSH             | `src/jose/jwa.ts` binds RSA identifiers. `src/jose/jws-profile.ts` selects JWS algorithms. `src/ssh/` separates wire formats from JWK conversion.                                        |
| Tests                    | `test/helpers.ts` provides paths and file utilities. `test/helpers/` contains domain fixtures and `test/oracles/` owns external processes.                                               |

For documentation builds and deployment, see
[docs/DOCS-DEPLOYMENT.md](docs/DOCS-DEPLOYMENT.md).

## Setup

With mise:

```sh
mise trust
mise install
mise deps
mise run check
```

Mise reads Node.js from `.node-version` (the same file CI uses) and Bun from
`package.json`, and provides Deno, jq, and runner for direct use. The workspace keeps
its own Deno dependency for environments that do not use mise. Without mise,
install Node.js, Bun, and jq yourself and run
`bun install --frozen-lockfile`.

`mise run check` builds the library first so the workspace type checks can
resolve its declarations. The Bun commands below assume mise is activated in your shell. Otherwise prefix
them with `mise exec --`.

## Normal workflow

1. Read the relevant scope and source files first.
2. Make the smallest change that actually solves the problem.
3. Add or update tests with the code change.
4. Run the relevant checks locally.
5. Update docs only if shipped behavior or supported scope changed.

Do not bundle unrelated cleanup into behavior changes.

## Local checks

Run these before opening a PR:

```bash
bun typecheck
bun test
bun lint
bun fmt
```

Useful focused commands:

```bash
bun bd
bun build
bun test test/pkits.test.ts
bun test test/differential.test.ts
```

## Code rules

- ESM-only
- WebCrypto-first
- zero runtime dependencies
- keep private domain modules with their callers and reserve `src/internal/` for shared primitives
- tabs, LF, single quotes
- use `.ts` extensions on relative imports; `#micro509/*` subpath imports are extensionless
- no `any`
- no non-null assertions
- no `as Type`; only `as const` and `as const satisfies`
- no classes
- no default exports

Model expected failures as typed result unions. Throw for malformed input and
internal invariants.

## Scope and standards discipline

This repo deliberately ships partial standards support.

- do not claim full [RFC 5280][rfc5280], [RFC 6960][rfc6960], or revocation coverage unless code and tests actually prove it
- keep `docs/PKIX-SCOPE.md` aligned with shipped behavior
- do not widen README claims without matching tests
- treat harness docs as contract docs, not marketing copy

If you change support boundaries, update both docs and tests in the same change.

## API and module discipline

- keep parse tolerance separate from validation policy
- add OIDs under their registration arc in `src/internal/asn1/oid-tree.ts`. The package build
  writes the hierarchy and its schema to `dist/oids.json` and `dist/oids.schema.json`.
- if you add or change an algorithm, review both `src/internal/crypto/signing.ts` and `src/internal/crypto/sig-verify.ts`
- if you add or change a public API, review `src/index.ts`
- if you change extension parsing, review `src/x509/extensions.ts`, `src/x509/extensions/read.ts`, and `src/x509/extensions/registry.ts`
- keep user-facing docs about using the package, not about internal build machinery

## Test expectations

- no mocks
- prefer real certs, CSRs, CRLs, OCSP payloads, and fixtures
- assert typed result codes and structured details, not human-readable message text
- add semantic tests, not just shape tests
- use focused fixtures for edge cases
- failing tests are acceptable when they expose a real bug
- internal imports through `#micro509/internal/*` are fine when testing low-level behavior intentionally

Public claims are backed by test coverage. If your change alters a claim, update
the tests that justify it.

## Commits

- use conventional commits; prefer `type(scope): subject`
- wrap commit body lines at about 72 columns
- write the body around why the change exists, not just what moved

## Before opening a PR

Make sure:

- the change is bounded
- tests and docs match the new behavior
- scope claims are still accurate
- the PR description explains the user-visible impact and any standards-boundary change

[rfc5280]: https://www.rfc-editor.org/rfc/rfc5280.html
[rfc6960]: https://www.rfc-editor.org/rfc/rfc6960.html
