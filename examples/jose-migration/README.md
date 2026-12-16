# Independent JWT migration fixtures

Run the same 21 cases through micro509 and `jose` 6, then use `jose` to
verify a token signed by micro509. The [fixtures](../../site/assets/fixtures/jose-migration.json)
include the public keys, expected results and a fixed clock of
`1900000000` seconds since the Unix epoch.

## Run the comparison in your application

1. Install `jose` 6 as a development dependency with `bun add -d jose@6`.
2. Copy the fixtures and [consumer test](../../test/jose-migration-fixtures.test.ts)
   into the same test directory. Change `#micro509/*` imports to `micro509/*`
   and the JSON import to `./jose-migration.json`.
3. Run `bun test path/to/jose-migration-fixtures.test.ts`.
4. To check middleware, replace the micro509 verification call with your
   application's verification function. Keep the independent verifier,
   fixture tokens and clock unchanged.

## What the cases cover

Cases cover Unicode, tampered payload/signature, a genuinely different signing
key, unknown issuer, audience mismatch, missing/expired claims, exact expiry and
not-before boundaries, future iat, schema-only failures, unsupported PS256,
unsecured tokens, malformed segments/base64url/UTF-8, duplicate JSON and padding.
The valid Unicode claims must reach the application as `café 🦊`; never decode a
payload with `JSON.parse(atob(...))`.

The test deliberately records differences: micro509 requires exp and rejects
future iat by default, and refuses duplicates and padded base64url. jose's default
policy accepts the corresponding independently signed fixtures. The policy
alignment test demonstrates the explicit opt-outs in micro509 and the matching
`requiredClaims`/`maxTokenAge` checks in jose. Keep the recorded verdicts for
both libraries so a change in either default is visible on the next run.

## Regenerate the fixtures in the micro509 repository

The original signer is `jose` 5.10.0. Keeping those tokens lets the same
test check compatibility with earlier issuers. You only need `jose` 6
to run the comparison against the committed fixtures.

The generator uses WebCrypto to sign duplicate and padded headers over
their exact bytes. A separate key signs the wrong-key case. The test
checks the PS256 signature separately with PS256 enabled to explain
its rejection under the RS256-only policy. The `none` case is deliberately unsigned.
Both implementations can use the same WebCrypto provider.

```sh
bun install --frozen-lockfile
bun scripts/generate-jose-migration-fixtures.ts
bunx kfmt site/assets/fixtures/jose-migration.json
bun test test/jose-migration-fixtures.test.ts
```

Regeneration creates new ephemeral keys and signatures while keeping the clock,
scenario semantics and expected claims fixed. Review fixture deltas and run the
independent verifier after regeneration. The production package publishes
`dist/`; neither fixtures nor oracle dependencies become runtime dependencies.
