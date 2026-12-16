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

The fixtures cover Unicode, wrong keys, altered payloads and signatures,
issuer and audience checks, time boundaries, missing claims and application
schema failures. They also cover PS256, unsigned tokens and invalid encodings.
The Unicode name must reach your application as `café 🦊`. Use the verified
claims directly to preserve UTF-8.

By default, micro509 requires `exp`, rejects future `iat` values and refuses
duplicate members and padded base64url. The `jose` verifier accepts those
fixtures by default. The policy comparison exercises the explicit opt-outs in
micro509 and the corresponding `requiredClaims` and `maxTokenAge` checks
in `jose`.

## Regenerate the fixtures in the micro509 repository

The generator uses the same `jose` dependency as the verifier and records
the installed version in `provenance.producer`. It signs the regular tokens
with `jose` and the reverse token with micro509.

WebCrypto signs the exact bytes of duplicate and padded headers. A second
key signs the wrong-key case. To distinguish an algorithm policy rejection
from a bad signature, the test also verifies the PS256 token with PS256
enabled. The `none` case is deliberately unsigned.

```sh
bun install --frozen-lockfile
bun scripts/generate-jose-migration-fixtures.ts
bunx kfmt site/assets/fixtures/jose-migration.json
bun test test/jose-migration-fixtures.test.ts
```

Regeneration creates new keys and signatures. Keep the clock, cases and
expected claims fixed when comparing results. The browser loads the fixtures
and runs micro509. The test suite also runs the independent verifier.
