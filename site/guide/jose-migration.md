---
sidebarTitle: Migrate from jose
outline: [2, 3]
---

# Migrate from jose

To migrate from `jose` 6, first compare the [algorithms](../reference/algorithms.md)
and claim checks your application uses. Run the same tokens through both
verifiers before switching. Keep `jose` in your development dependencies
to check tokens that micro509 signs.

## Check the cryptographic profile first

| Format   | Algorithms                              |
| -------- | --------------------------------------- |
| JWS, JWT | RS256, RS384, RS512                     |
| JWS, JWT | ES256, ES384                            |
| JWS, JWT | [ML-DSA-44/65/87](./jose.md#use-ml-dsa) |
| JWE      | RSA-OAEP-512 with A256GCM               |

Use compact serialization. For JWS and JWT, both local and remote JWKS work.
RSA signing keys need at least 2048 bits and the [matching hash](./jose.md#choose-an-algorithm-and-matching-key).
ES256 uses P-256 and ES384 uses P-384. Both use fixed-width raw signatures.
ML-DSA requires native WebCrypto support.

JWE supports one recipient with all headers protected. Use an RSA-OAEP key
bound to SHA-512 and specify both `alg` and `enc` allowlists.

Check your existing acceptance tests before migrating. These JOSE APIs
exclude PS256, ES512, EdDSA, unsecured JWTs, JSON serialization, compression
and critical extensions. The general-purpose key and signature APIs cover
additional algorithms.

## Map operations, then choose policy

| Task               | Migration notes                                         |
| ------------------ | ------------------------------------------------------- |
| Sign or verify     | [JWTs](#sign-and-verify)                                |
| Read a header      | [Parsing](#read-a-token)                                |
| Import or export   | [Key formats](./jose-integration.md#map-key-operations) |
| Select a key       | [JWKS](#resolve-keys)                                   |
| Encrypt or decrypt | [JWE](#encrypt-and-decrypt)                             |
| Convert bytes      | [Base64url](#convert-bytes)                             |

### Sign and verify

Replace `new SignJWT(...).sign(key)` with
`signJwt({ privateKey, algorithm, header, claims })`. Set NumericDates
explicitly. The default `typ` is `JWT`.

If your application already handles verification exceptions, replace
`jwtVerify(token, key, options)` with `verifyJwtOrThrow(token, options)`:

```ts
import { verifyJwtOrThrow } from 'micro509/jose';

const { claims } = await verifyJwtOrThrow(token, {
  key,
  algorithms: ['RS256'],
  tokenType: { unchecked: true },
  issuer,
  audience: expectedAudience,
  now: currentDate,
  clockToleranceSeconds: 10,
  maxAgeSeconds: 600,
  requiredClaims: ['exp', 'iat', 'nbf', 'sub'],
});
```

This policy deliberately leaves `typ` unchecked, as when omitting `typ`
in jose. To handle verification failures as values instead, use `verifyJwt`
with the claims options nested under `claims` and branch on
[`result.ok`](./jose.md#handle-rejected-tokens).

### Read a token

Use `parseCompactJws` for `decodeProtectedHeader` and `decodeJwtUnverified`
for `decodeJwt`. Each parses the complete token within configured size limits.
Treat the fields as unauthenticated until verification succeeds.

### Resolve keys

For `generateKeyPair`, `exportJWK`, `importPKCS8` and `importSPKI`, see
[key operations](./jose-integration.md#map-key-operations). The descriptor
selects the RSA scheme and hash. `importPrivateKeyPem` accepts one
unencrypted PKCS#1, PKCS#8 or SEC1 block. Bundles and encrypted inputs
fail with [import diagnostics](./keys.md#handle-import-diagnostics).

- For `createLocalJWKSet`, pass the original bytes or text to `parseJwks`.
  Reuse `createJwksKeyResolver` for that trusted snapshot.
- For an already parsed object, `validateJwks` takes a bounded snapshot.
  Parsing has already lost any duplicate members or invalid UTF-8.
- For `createRemoteJWKSet`, use `createRemoteJwksKeyResolver`. If your
  application already manages HTTP refreshes, [reuse its cache](./jose-cache.md).

### Encrypt and decrypt

Replace `CompactEncrypt` and `compactDecrypt` with `encryptCompactJwe` and
`decryptCompactJwe`. Both return Results. See the [JWE example](./jose-jwe.md)
for key and policy options.

### Convert bytes

Replace `base64url.encode` and `base64url.decode` with `base64UrlEncode`
and `base64UrlDecode`. The decoder returns `undefined` for padding, whitespace,
invalid characters, impossible lengths or nonzero trailing bits. Empty input
yields empty bytes. Use `TextEncoder` and `TextDecoder` for text. Decoding
does not verify a token. [Run the codec example](./jose.md#encode-and-decode-base64url).

### Compare verification policies

| Claim | jose      | micro509        |
| ----- | --------- | --------------- |
| `exp` | Optional  | Required        |
| `iat` | Age check | No future dates |
| `iss` | Optional  | Explicit        |
| `aud` | Optional  | Explicit        |
| `typ` | Optional  | Explicit        |

`jwtVerify` checks future `iat` values when you set `maxTokenAge`.
`verifyJwt` rejects future issue times by default. In micro509 an
explicit `requiredClaims` list replaces `['exp']`. Use `futureIssuedAt: 'allow'`
if the token profile accepts future issue times. Set `tokenType` for the
`typ` header. Where another layer checks issuer, audience or type, each
policy accepts `{ unchecked: true }`.

- Replace `maxTokenAge` with `maxAgeSeconds`. Convert duration strings to
  positive seconds. A maximum age requires `iat`.
- Replace `currentDate: date` with `now: date` (`claims.now` in `verifyJwt`).
  To preserve jose's integer-second clock, supply a `Date` truncated to seconds.
- Convert clock tolerance to seconds. `clockToleranceSeconds` accepts 0 to
  600 and defaults to 0 for `exp`, `nbf` and `iat`.

## Run the migration check here

The browser runs micro509 at a fixed time and shows the expected `jose` 6
verdict beside each result. The [consumer test](https://github.com/kjanat/micro509/blob/master/test/jose-migration-fixtures.test.ts)
runs both verifiers on the same 21 cases. It also checks that `jose` 6
accepts a token signed by micro509.

<LiveCode data-output="deterministic">

```ts
import { importPublicJwk } from 'micro509/keys';
import { verifyJwt } from 'micro509/jose';
import { unwrap } from 'micro509/result';

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
const data: unknown = await (
  await fetch(new URL('../fixtures/jose-migration.json', import.meta.url))
).json();
if (
  !record(data) ||
  !record(data.keys) ||
  !record(data.keys.primary) ||
  !Array.isArray(data.cases)
)
  throw new Error('invalid corpus');
const jwk = data.keys.primary;
if (jwk.kty !== 'RSA' || typeof jwk.n !== 'string' || typeof jwk.e !== 'string')
  throw new Error('invalid fixture key');
const key = unwrap(
  await importPublicJwk(
    { kty: 'RSA', n: jwk.n, e: jwk.e },
    { kind: 'rsa', hash: 'SHA-256' },
  ),
);
const fixtures: readonly unknown[] = data.cases;
const options = {
  key,
  algorithms: ['RS256'],
  tokenType: 'JWT',
  claims: {
    issuer: 'https://issuer.example',
    audience: 'api://orders',
    now: () => new Date(1_900_000_000_000),
  },
} as const;
for (const id of [
  'valid-unicode',
  'missing-exp',
  'future-iat',
  'wrong-key',
  'signed-unsupported-PS256',
]) {
  const fixture = fixtures.find((value) => record(value) && value.id === id);
  if (
    !record(fixture) ||
    typeof fixture.token !== 'string' ||
    typeof fixture.micro !== 'string' ||
    typeof fixture.joseAccepts !== 'boolean'
  )
    throw new Error('missing case');
  const result = await verifyJwt(fixture.token, options);
  const verdict = result.ok ? 'ok' : result.code;
  if (verdict !== fixture.micro) throw new Error(`unexpected ${id}`);
  if (result.ok && result.value.claims.name !== 'café 🦊')
    throw new Error('Unicode mismatch');
  console.log(
    id,
    'micro509:',
    verdict,
    'independent jose expectation:',
    fixture.joseAccepts,
  );
  if (id === 'missing-exp' || id === 'future-iat') {
    const explicit = await verifyJwt(fixture.token, {
      ...options,
      claims: {
        ...options.claims,
        ...(id === 'missing-exp'
          ? { requiredClaims: [] }
          : { futureIssuedAt: 'allow' as const }),
      },
    });
    if (!explicit.ok) throw new Error(explicit.code);
    console.log('Explicit policy:', id, 'accepted');
  }
}
```

</LiveCode>

Copy the [independent corpus and consumer recipe](https://github.com/kjanat/micro509/tree/master/examples/jose-migration)
into the migrating application's suite. It includes tampered payload/signature,
wrong-key, issuer/audience and exp/iat/nbf boundaries, malformed encodings,
duplicate JSON, a PS256 signature rejected by an RS256-only policy and an
unsecured token. A separate key signs the wrong-key case. Independent
signers and verifiers can catch disagreements about JOSE encoding even when
both use the same WebCrypto provider.

## Preserve the authentication and application boundaries

Use `decodeJwtUnverified` only to look up an exact entry in configured trust.
Do not derive trusted URLs or accepted algorithms from token fields. Verify the
original token and pass **verified** `result.value.claims` into a runtime schema;
never return a payload separately decoded with `atob`. Run the complete
[Unicode/schema integration recipe](./jose-integration.md#route-to-configured-trust-then-validate-verified-claims).

Decoding checks serialization/JSON without validating registered-claim types:
`exp: 'not-a-number'` or `iss: 123` can decode but will fail `verifyJwt` as
`invalid_claim`. Unknown critical headers, duplicate members, noncanonical
base64url, invalid UTF-8, unencoded/detached JWS and nested JWTs have deliberate
refusals. JWE returns plaintext bytes and authenticated headers; it does not
establish sender identity or validate a nested JWT.

Verification/import/JWE failures are Results. Handle stable codes such as
`missing_claim`, `issuer_mismatch`, `audience_mismatch`, `expired`,
`issued_in_future`, `key_not_found` and JWE `decryption_failed`, rather than
message text. `signJwt`/`signCompactJws` take developer construction input and
throw coded `ResultError` exceptions for invalid signing configuration. Ordinary
key-import stage/reason details survive both Results and OrThrow/unwrap.

Default JOSE bounds are 32,768 token characters, 4,096 header bytes, 16,384
payload bytes, JSON depth 16 and 2,048 nodes. The signature limit defaults to
5,120 bytes for ML-DSA and 1,024 bytes for other algorithms. Encrypted JWE keys
also default to 1,024 bytes. An explicit `maxSignatureBytes` overrides both
signature defaults and the encrypted key limit.

JWKS has separate bounds. Preserve raw JWKS text in durable storage, keep local
resolvers per trusted source/snapshot, and replace them when keys rotate or are
removed; [the cache recipe](./jose-cache.md) makes those lifetimes executable.
