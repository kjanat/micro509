---
sidebarTitle: JWTs and JWKS
outline: [2, 3]
---

# Sign and verify JWTs

Replacing jose? Start with [Migrate from jose](./jose-migration.md) for the
implemented profiles, policy differences and executable migration checks.

Use `micro509/jose` to sign JWTs with RSA, ECDSA or [ML-DSA](#use-ml-dsa)
and verify their signatures, issuer, audience and expiry.
Verification accepts a public `CryptoKey`, a local JWK Set
(JWKS), or a resolver that fetches an issuer's JWKS.

For encrypted payloads, see [compact JWE](./jose-jwe.md).

A JWT carries JSON claims. Its JWS signature covers the encoded header and claims.
A JWKS is a JSON document of public keys, usually identified by a `kid`.
Successful verification returns the authenticated claims for your application to
use in its authorization decisions.

For key import/signing and routing authenticated claims into an application schema,
see [JWT application recipes](./jose-integration.md). For an existing shared KV or
database cache, see [application-owned JWKS caches](./jose-cache.md).

## Choose your verification inputs

Supply these values from your application's configuration:

| Input              | Example                                        | Purpose                                                     |
| ------------------ | ---------------------------------------------- | ----------------------------------------------------------- |
| Allowed algorithms | `['RS256']`                                    | Restricts the accepted signature algorithm.                 |
| Issuer             | `https://issuer.example`                       | Identifies the issuer you expect.                           |
| Audience           | `api://orders`                                 | Identifies the application the token is intended for.       |
| Token type         | `'JWT'` or `'at+jwt'`                          | Selects the token profile accepted by this application.     |
| Key source         | Public key, local JWKS, or configured JWKS URL | Supplies the key trusted to verify that issuer's signature. |

The token's `alg`, `iss` and key-location headers do not choose these settings.
Use the token profile specified by your issuer. Distinct token uses may need
separate types, audiences and claim policies even when they share signing keys.

## Verify the same JWT three ways

Verify one token with a public key, a local JWKS and a remote JWKS.
The header's `kid: 'demo-1'` selects the same key in both sets. The issuer,
audience, token type and expiry checks stay the same.

The remote resolver reads an in-memory HTTP response with a five-minute
cache lifetime. The request counter shows when it reuses that response.
See [Connect to your issuer](#connect-to-your-issuer) for the HTTPS setup.

<LiveCode>

```ts
import { generateKeyPair } from 'micro509/keys';
import {
  createJwksKeyResolver,
  createRemoteJwksKeyResolver,
  parseJwks,
  signJwt,
  verifyJwt,
} from 'micro509/jose';

const keys = await generateKeyPair({ kind: 'rsa' });
const issuer = 'https://issuer.example';
const audience = 'api://orders';
const now = Math.floor(Date.now() / 1000);
const token = await signJwt({
  privateKey: keys.privateKey,
  algorithm: 'RS256',
  header: { kid: 'demo-1' },
  claims: { iss: issuer, aud: audience, sub: 'demo-user', exp: now + 300 },
});
const publicJwks = {
  keys: [
    {
      ...(await keys.exportPublicJwk()),
      kid: 'demo-1',
      use: 'sig',
      alg: 'RS256',
    },
  ],
};
console.log('JWT:', token);
console.log('Public JWKS:\n' + JSON.stringify(publicJwks, null, 2));

const parsed = parseJwks(JSON.stringify(publicJwks));
if (!parsed.ok) throw new Error(parsed.code);
const local = createJwksKeyResolver(parsed.value);
let requests = 0;
const remote = createRemoteJwksKeyResolver({
  url: `${issuer}/.well-known/jwks.json`,
  // Each transport call counts as one JWKS fetch.
  transport: async (url) => {
    requests++;
    console.log('JWKS request:', url);
    return new Response(JSON.stringify(publicJwks), {
      headers: {
        'content-type': 'application/json',
        'cache-control': 'max-age=300',
      },
    });
  },
});

const policy = {
  algorithms: ['RS256'],
  tokenType: 'JWT',
  claims: { issuer, audience },
} as const;
for (const [label, key] of [
  ['Direct key', keys.publicKey],
  ['Local JWKS', local],
  ['Remote JWKS', remote],
] as const) {
  const result = await verifyJwt(token, { ...policy, key });
  if (!result.ok) throw new Error(`${label}: ${result.code}`);
  console.log(`${label} claims:`, result.value.claims);
}

// Reuse the resolver for subsequent requests to use its cached JWKS.
const cached = await verifyJwt(token, { ...policy, key: remote });
if (!cached.ok) throw new Error(cached.code);
console.log('JWKS requests after two verifications', requests);

// A valid signature does not make this token valid for a different audience.
const rejected = await verifyJwt(token, {
  ...policy,
  key: remote,
  claims: { issuer, audience: 'api://another-service' },
});
if (rejected.ok || rejected.code !== 'audience_mismatch') {
  throw new Error('Expected audience_mismatch');
}
console.log('Wrong audience', rejected.code);
```

</LiveCode>

The three successful results should contain the same `sub`, `iss`, `aud` and
`exp` claims. Two verifications through the remote resolver should make one JWKS
request. The final result should be `audience_mismatch`, despite using the same
token and signing key.

`result.value.claims` contains all claims. `result.value.registered` contains
the validated registered claims, and `result.value.header` contains the protected
header. `decodeJwtUnverified` only reads a token's contents. Use `verifyJwt` before
acting on those claims.

## Connect to your issuer

Configure one `createRemoteJwksKeyResolver` per issuer at application startup.
Use the issuer's documented JWKS URL and omit `transport`.
The resolver uses `fetch`. Pass the received compact JWT string to `verifyJwt`
with that resolver as `key`, as in the example above.

For an HTTP API, obtain the token from the request's `Authorization: Bearer …`
header. Your issuer and audience come from configuration. Reuse the resolver
across requests so its key cache and refresh cooldown can work.

| Situation                                 | Resolver behavior                                                                 |
| ----------------------------------------- | --------------------------------------------------------------------------------- |
| First verification                        | Fetches the JWKS when verification reaches key resolution.                        |
| Another request within freshness lifetime | Uses the cached set.                                                              |
| Unknown `kid`                             | Attempts a refresh if the cooldown permits it. Otherwise returns `key_not_found`. |
| Expired cached set                        | Requires a refresh. If it cannot fetch a fresh set, returns `jwks_unavailable`.   |
| Key rotation                              | A refresh replaces the set. Publish a new key with a new `kid`.                   |

The default fetch deadline is 5 seconds, response limit is 64 KiB, key limit is
32, and refresh cooldown is 30 seconds. The cooldown suppresses new fetches,
so a request can fail during that interval. It does not wait for a scheduled retry.
Pass `signal: AbortSignal.timeout(10_000)` to `verifyJwt` to bound how long a
particular caller waits.

<details>
<summary>HTTP caching, redirects and custom transports</summary>

Freshness follows `Cache-Control: max-age`, then `Expires`, then `defaultTtlMs`
(10 minutes). Response age is subtracted and the result is capped at `maxTtlMs`
(24 hours). A `no-store` or `no-cache` response serves the verification that fetched
it and supplies no fresh cached set for later calls. An expired set is never used
after a failed refresh.

Fetches use `cache: 'no-store'` so the resolver's refresh reaches the issuer even
when a browser HTTP cache would consider its response fresh. Custom transports
must honor that mode. Concurrent callers share one fetch. Cancelling the last
waiter aborts it.

URLs must use HTTPS, or HTTP on loopback. Redirects are refused by default.
Explicitly allowed redirects must satisfy the scheme and destination policy.
Browsers hide manual redirect targets, so they cannot follow this redirect path.
Configured headers are sent only to the original origin. Use `transport` for
proxies or network egress rules, including DNS/address restrictions.

See [`RemoteJwksConfig`](../api/jose.md) for the full configuration surface.

</details>

### Size a JWKS for rotation

Measure the largest document your issuer publishes while old and new keys overlap.
The default 65,536-byte limit can apply well before the 32-key limit. For example,
a compact JWKS of 19 ML-DSA-87 public keys takes **67,260 bytes** with just
`kty`, `alg`, `pub`, decimal string `kid` values from `"0"` to `"18"`,
`key_ops: ["verify"]` and `ext: true`. Longer identifiers, more metadata and
pretty-printing increase the response size.

At publication time, measure the exact response with
`new TextEncoder().encode(text).byteLength`. Choose a fixed budget with room
for rotation. For the compact example, 70,000 bytes would cover the overlap.
Apply that budget to the API you use.

| Input                  | Setting                                                           |
| ---------------------- | ----------------------------------------------------------------- |
| Original text or bytes | `parseJwks(text, { maxBytes: 70_000 })`                           |
| Already parsed object  | `validateJwks(value, { maxBytes: 70_000 })` measures compact JSON |
| Issuer endpoint        | `createRemoteJwksKeyResolver({ url, maxResponseBytes: 70_000 })`  |

The local APIs return `limit_exceeded` above the byte limit. A remote resolver
returns `jwks_malformed` with the configured cap in `details.maxResponseBytes`
when the declared or streamed response exceeds it. This can happen even for
valid JSON. The separate `maxKeys` limit still applies.

### Reuse imports during rotation

Both resolvers select a key against the current metadata on every call. Requests
for the same public key material and algorithm share a pending import. A local
resolver reuses successful imports for its lifetime. Replace it when the set changes.

A remote refresh that starts while the previous set is fresh can carry pending
and successful imports into the new set for unchanged keys. New selections after a
refresh cannot use removed keys. A call that already selected a key keeps that
selection even if the set rotates or expires during import. Expired snapshots
supply no imports for a new refresh.

The remote `timeoutMs` covers the fetch and response body. Pass an `AbortSignal`
to stop waiting during import. Cancelling one caller leaves the shared import
available to other callers. Even if every caller aborts, later lookups can
join the same pending import, including after a refresh of a still-fresh set.

If the provider stalls, use a per-call deadline such as `AbortSignal.timeout(5000)`.
To retry independently, replace the shared resolver once for that source. This
starts with an empty cache and, for a remote resolver, a new fetch on first use.
Limit replacements and back off: WebCrypto cannot cancel the original import,
so rebuilding on every timeout can accumulate stuck operations.

Neither resolver reuses a failed import, including `unsupported_algorithm` or
`key_unsuitable`. The next matching request can retry the import. Retrying an
import against a fresh set needs no fetch and leaves the refresh cooldown in place.

## Handle rejected tokens

When `verifyJwt` returns `ok: false`, branch on `result.code`. A token
rejection and a key source failure need different responses.

| Codes                                                           | Application response                                                                                      |
| --------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| `expired`, `not_yet_valid`, `issued_in_future`, `token_too_old` | Reject the token under the configured time policy.                                                        |
| `issuer_mismatch`, `audience_mismatch`, `token_type_mismatch`   | Reject a token for a different issuer, application or token profile.                                      |
| `invalid_signature`, malformed-token codes                      | Reject the token.                                                                                         |
| `key_not_found`, `key_unsuitable`, `ambiguous_key`              | Check the issuer's key publication and your key-selection configuration.                                  |
| `key_resolution_failed`                                         | The resolver failed or WebCrypto could not complete the selected key import. Check provider availability. |
| `unsupported_algorithm`                                         | Check the runtime's native support for the requested operation.                                           |
| `jwks_unavailable`, `jwks_malformed`, `aborted`                 | Handle the key-source failure or cancellation. Verification has not succeeded.                            |
| `invalid_options`                                               | Fix your application's verification settings.                                                             |

Parsing limits, algorithm admission and the `typ` policy apply first. A wrong
ML-DSA or ECDSA signature length then yields `invalid_signature` before key
resolution, even for a missing or unsuitable key. This avoids a remote fetch
and preserves the refresh cooldown. RSA signature length depends on the
modulus, so RSA key resolution and suitability checks still come first.

Use [JOSE error codes](../reference/errors.md#joseerrorcode) for the complete list.
Signing and resolver construction throw a `ResultError` for invalid configuration.

## Adjust claims policy

`exp` is required by default. Present `exp`, `nbf` and `iat` values must be JSON
numbers. Expiry is reached when the verification time is at or after `exp`.

| Option in `claims`      | Default and use                                                                              |
| ----------------------- | -------------------------------------------------------------------------------------------- |
| `issuer`, `audience`    | Required. Accept a configured string or list of strings.                                     |
| `requiredClaims`        | `['exp']`. Add claims your token profile requires. Supplying a list replaces this default.   |
| `clockToleranceSeconds` | `0`. Accepts 0–600 seconds for time checks.                                                  |
| `maxAgeSeconds`         | Omitted. When supplied, also requires `iat`.                                                 |
| `futureIssuedAt`        | `'reject'`. Use `'allow'` only when your token profile permits it.                           |
| `now`                   | Current time. Supply a function returning a valid `Date` for a controlled verification time. |

The API also exposes `{ unchecked: true }` for issuer, audience and token-type
policies when an application deliberately delegates those checks. The examples
use explicit expected values. `tokenType: { absent: true }` requires the `typ`
header to be absent.

### Check an optional token type

If an issuer permits omission but requires the literal `JWT` when present,
pass `tokenType: { ifPresent: 'JWT', match: 'exact' }` to `verifyJwt` or
`verifyCompactJws`. This rejects `jwt` and `application/JWT`. Use
`match: 'media'` to accept both with the usual
[RFC 7515 §4.1.9](https://www.rfc-editor.org/rfc/rfc7515.html#section-4.1.9)
media-type comparison. Choose the comparison explicitly. A mismatch returns
`token_type_mismatch` before key resolution. A non-string `typ` returns
`invalid_header`, even when omission is allowed.

Keep a required type such as `tokenType: 'at+jwt'` when the protocol uses
explicit typing to distinguish token profiles
([RFC 8725 §3.11](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.11)).

## Sign and verify raw JWS data

Use compact JWS for a signed byte payload. This separate API verifies the signature
and header policy. It does not apply JWT claim checks to the payload.

<LiveCode>

```ts
import { generateKeyPair } from 'micro509/keys';
import { signCompactJws, verifyCompactJws } from 'micro509/jose';

const keys = await generateKeyPair({ kind: 'rsa' });
const token = await signCompactJws({
  privateKey: keys.privateKey,
  algorithm: 'RS256',
  payload: new TextEncoder().encode('Order 42: ready to ship'),
});
const result = await verifyCompactJws(token, {
  algorithms: ['RS256'],
  key: keys.publicKey,
  tokenType: { absent: true },
});
if (!result.ok) throw new Error(result.code);

console.log('Compact JWS', token);
console.log('Verified algorithm', result.value.header.alg);
const message = new TextDecoder().decode(result.value.payload);
console.log('Verified payload', message);
```

</LiveCode>

## Validate an already parsed JWKS

Use `parseJwks(rawTextOrBytes)` for keys received over a transport: it rejects duplicate
JSON members and invalid UTF-8 before information is lost. Use `validateJwks(value)`
when a trusted integration already supplies a JavaScript object. Both produce the
same `Jwks` representation for `createJwksKeyResolver`.

Object validation copies plain JSON data, without invoking getters or `toJSON`.
It rejects cycles, custom prototypes, accessors, sparse arrays and non-JSON values.
The copy is detached from subsequent input mutations. Depth, node and key-count
bounds still apply; `maxBytes` measures the compact JSON data's UTF-8 spelling,
not the lost original response size. An object cannot reveal duplicate members
that `JSON.parse` already discarded. Keep raw bytes when that check matters.

<LiveCode>

```ts
import { generateKeyPair } from 'micro509/keys';
import { parseJwks, validateJwks } from 'micro509/jose';

const pair = await generateKeyPair({ kind: 'ecdsa', curve: 'P-256' });
const publicJwk = await pair.exportPublicJwk();
const original = { keys: [publicJwk] };
const checked = validateJwks(original);
if (!checked.ok) throw new Error(checked.code);

// Mutating the input cannot remove a key from the validated snapshot.
original.keys.length = 0;
if (checked.value.keys.length !== 1) throw new Error('snapshot changed');
console.log('Original key count', original.keys.length);
console.log('Key retained by the snapshot', checked.value.keys[0]);

const duplicate = '{"keys":[],"keys":[]}';
if (parseJwks(duplicate).ok) throw new Error('duplicate accepted');
console.log(
  'Duplicate lost by JSON.parse:',
  validateJwks(JSON.parse(duplicate)).ok,
);
```

</LiveCode>

## Encode and decode base64url

`base64UrlEncode(bytes)` produces canonical unpadded base64url.
`base64UrlDecode(text)` returns bytes, or `undefined` for padding, whitespace,
invalid characters, impossible lengths or nonzero trailing bits. Empty input
round-trips as an empty string/array. These are byte codecs, not UTF-8 decoders
or token verification; use `TextEncoder`/`TextDecoder` explicitly for text.

<LiveCode>

```ts
import { randomBytes } from 'micro509/crypto';
import { base64UrlEncode, base64UrlDecode } from 'micro509/jose';

// These bytes encode as +/8= in standard Base64 and -_8 in base64url.
const example = Uint8Array.of(0xfb, 0xff);
console.log('URL-safe alphabet', base64UrlEncode(example));

// Encode a fresh 128-bit nonce for use in a URL.
const bytes = randomBytes(16);
const encoded = base64UrlEncode(bytes);
const decoded = base64UrlDecode(encoded);
console.log('URL-safe:', encoded);
if (!decoded) throw new Error('Expected valid base64url');
console.log('Decoded bytes', Array.from(decoded));
console.log('Padding rejected:', base64UrlDecode(encoded + '=') === undefined);
```

</LiveCode>

## Choose an algorithm and matching key

The algorithm is explicit when signing, and the verifier accepts only its caller's
non-empty `algorithms` list. Adding library support does not expand an existing
`['RS256']` policy. RSA keys are bound to their hash at generation/import; an
RS256 key cannot be reused for RS384 by changing only the token option.

| Algorithm | Key                     | Hash    | Signature encoding   |
| --------- | ----------------------- | ------- | -------------------- |
| RS256     | RSA, at least 2048 bits | SHA-256 | RSA signature octets |
| RS384     | RSA, at least 2048 bits | SHA-384 | RSA signature octets |
| RS512     | RSA, at least 2048 bits | SHA-512 | RSA signature octets |
| ES256     | ECDSA P-256             | SHA-256 | 64-byte raw R \|\| S |
| ES384     | ECDSA P-384             | SHA-384 | 96-byte raw R \|\| S |

These profiles follow [RFC 7518 §§3.3–3.4](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.3).
ECDSA JWS signatures never use ASN.1 DER or the generic verifier's encoding retry.

<LiveCode>

```ts
import { generateKeyPair } from 'micro509/keys';
import { signJwt, verifyJwt } from 'micro509/jose';

const keys = await generateKeyPair({ kind: 'ecdsa', curve: 'P-256' });
const token = await signJwt({
  algorithm: 'ES256',
  privateKey: keys.privateKey,
  claims: {
    iss: 'https://issuer.example',
    aud: 'orders',
    exp: Math.floor(Date.now() / 1000) + 300,
  },
});
const result = await verifyJwt(token, {
  algorithms: ['ES256'],
  key: keys.publicKey,
  tokenType: 'JWT',
  claims: { issuer: 'https://issuer.example', audience: 'orders' },
});
console.log('ES256 token:', token);
console.log('Verified:', result.ok);
```

</LiveCode>

Local and remote JWKS resolvers select RSA, EC or AKP keys by the admitted algorithm,
`kid`, `alg`, `use` and `key_ops`. EC JWKs need `crv` and full-width `x` and `y`;
compressed points are unsupported. Off-curve points are excluded before ambiguity
checks. [Import reuse](#reuse-imports-during-rotation) is scoped to each algorithm,
even when RSA key material is shared.
When importing a selected entry yourself, pass its admitted algorithm to
`importJwkEntry(entry, 'ES256')`; the omitted-argument default remains RS256.
An incompatible key yields `key_unsuitable`, a refused algorithm yields
`algorithm_not_allowed`, and a failed signature yields `invalid_signature`.
Signing input errors throw coded `ResultError`s as documented above.

## Use ML-DSA

Use a runtime with [native ML-DSA support](../reference/runtimes.md#ml-dsa-in-jose).
On Cloudflare Workers, enable `webcrypto_modern_algorithms`.
Generate or import the signing key with WebCrypto and pass its private
`CryptoKey` to `signCompactJws` or `signJwt`. Each algorithm uses pure ML-DSA
with an empty context over the original JWS signing input
([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)).

| Algorithm | Public key bytes | Signature bytes |
| --------- | ---------------: | --------------: |
| ML-DSA-44 |             1312 |            2420 |
| ML-DSA-65 |             1952 |            3309 |
| ML-DSA-87 |             2592 |            4627 |

Check the [JWKS byte budget](#size-a-jwks-for-rotation) before rotation.
Publish only the public JWK. It needs `kty: 'AKP'`, the exact `alg` and a
canonical unpadded base64url `pub`. A key carrying `priv` is never selected.
The resolver imports a non-extractable key with only the `verify` usage.

<LiveCode>

```ts
import {
  createJwksKeyResolver,
  parseJwks,
  signCompactJws,
  verifyCompactJws,
} from 'micro509/jose';

const algorithm = 'ML-DSA-65';
const keys = await crypto.subtle.generateKey(algorithm, false, [
  'sign',
  'verify',
]);
if (!('privateKey' in keys)) throw new Error('Expected a key pair');

// JSON serialization drops the undefined fields that workerd 2026-12-08
// adds to public AKP keys. parseJwks reads the resulting wire format.
const publicJwk = await crypto.subtle.exportKey('jwk', keys.publicKey);
const publishedKeys = JSON.stringify({ keys: [publicJwk] });
console.log('Published ML-DSA key', publicJwk);

// The sender signs the order with the private key.
const token = await signCompactJws({
  algorithm,
  privateKey: keys.privateKey,
  payload: new TextEncoder().encode('Order 42'),
});

// The recipient reads the published JWKS and verifies the signature.
const set = parseJwks(publishedKeys);
if (!set.ok) throw new Error(set.code);

const result = await verifyCompactJws(token, {
  algorithms: [algorithm],
  key: createJwksKeyResolver(set.value),
  tokenType: { absent: true },
});
if (!result.ok) throw new Error(result.code);
console.log(new TextDecoder().decode(result.value.payload));
```

</LiveCode>

The parser allows up to 5,120 signature bytes by default for the three ML-DSA
algorithms. Other algorithms and encrypted JWE keys keep the 1,024-byte bound.
An explicit `limits.maxSignatureBytes` applies to every algorithm. The token
limit remains 32,768 characters. Check the size limits of your HTTP headers
and cookies before deploying these larger signatures.

## Supported formats

The module implements compact JWS, signed JWT and [compact JWE](./jose-jwe.md).
JSON JWS serialization, nested JWTs, detached or unencoded
payloads, critical-header extensions and other signature algorithms are unsupported.
Parsing checks canonical base64url, UTF-8, duplicate JSON members and size/depth
limits. Configure these bounds through [`JoseLimits`](../api/jose.md).

Continue with the [JOSE API reference](../api/jose.md),
[public-key import](./keys.md#import-and-export), or
[certificate-chain verification](./verification.md) for X.509 trust validation.
