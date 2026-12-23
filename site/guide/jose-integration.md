---
sidebarTitle: JWT application recipes
outline: [2, 3]
---

# JWT keys, signing and application claims

Use `micro509/keys` to import signing and verification keys and `micro509/jose`
to sign a JWT and check its claims. See the [migration guide](./jose-migration.md)
for differences from `jose` and [compact JWE](./jose-jwe.md) for encrypted state.

## Map key operations

| jose              | micro509                         |
| ----------------- | -------------------------------- |
| `generateKeyPair` | [Generate][generate]             |
| `exportJWK`       | [Public][pub] or [private][priv] |
| `importPKCS8`     | [PKCS#8][pkcs8]                  |
| `importSPKI`      | [SPKI][spki]                     |

[generate]: ../api/fn/generateKeyPair
[pub]: ../api/fn/exportPublicJwk
[priv]: ../api/fn/exportPrivateJwk
[pkcs8]: ../api/fn/importPkcs8Pem
[spki]: ../api/fn/importSpkiPem

To replace `generateKeyPair('RS256')`, pass the RSA descriptor from the
[signing example](#generate-export-import-and-sign-functionally) to
`generateKeyPair`. Use the same descriptor with `importPkcs8Pem` and
`importSpkiPem`. For PKCS#1, PKCS#8 or SEC1 input, [`importPrivateKeyPem`](../api/fn/importPrivateKeyPem)
chooses the decoder from the PEM label.

Export JWKs with `exportPublicJwk` and `exportPrivateJwk` or the pair's
methods. For PEM, use [`exportPkcs8Pem`](../api/fn/exportPkcs8Pem),
[`exportPkcs1Pem`](../api/fn/exportPkcs1Pem) or [`exportSpkiPem`](../api/fn/exportSpkiPem).

RS256 means RSA, PKCS#1 v1.5 **signature** padding and SHA-256. JOSE requires at
least 2048-bit RSA here. `rsaEncryption` PEM does not bind the scheme/hash;
use an explicit descriptor for other profiles. General key generation/import
also supports primitives beyond the [implemented JOSE profiles](../reference/algorithms.md#jose-signatures).

## Generate, export, import and sign functionally

JWT timestamps count **seconds** since the [Unix epoch]. This token is valid
for five minutes. Signing and verification use the same fixed time so the
example works on any date. `signJwt` defaults `typ` to `JWT` and adds no
`iat`, `nbf` or `exp` claims of its own.

[Unix epoch]: https://en.wikipedia.org/wiki/Unix_time

<LiveCode>

```ts
import {
  generateKeyPair,
  exportPkcs1Pem,
  exportPkcs8Pem,
  exportPublicJwk,
  importPrivateKeyPem,
  importSpkiPem,
} from 'micro509/keys';
import { signJwt, verifyJwt } from 'micro509/jose';
import { unwrap } from 'micro509/result';

const descriptor = {
  kind: 'rsa',
  scheme: 'pkcs1-v1_5',
  hash: 'SHA-256',
} as const;

// The same RSA private key can arrive in either PEM container.
const primary = await generateKeyPair(descriptor);
const pkcs8 = await exportPkcs8Pem(primary.privateKey);
const pkcs1 = await exportPkcs1Pem(primary.privateKey);
const importedPkcs8 = await importPrivateKeyPem(pkcs8, descriptor);
const importedPkcs1 = await importPrivateKeyPem(pkcs1, descriptor);
const privateKey = unwrap(importedPkcs8);
const pkcs1Key = unwrap(importedPkcs1);
console.log('PKCS#8 algorithm', privateKey.algorithm.name);
console.log('PKCS#1 algorithm', pkcs1Key.algorithm.name);

// The JWT header and public JWK use the same key identifier.
const publicJwk = {
  ...(await exportPublicJwk(primary.publicKey)),
  kid: 'key-1',
  use: 'sig',
  alg: 'RS256',
};
console.log('Published JWK', publicJwk);

const iat = 1_900_000_000;
const token = await signJwt({
  privateKey,
  algorithm: 'RS256',
  header: { kid: publicJwk.kid },
  claims: {
    iss: 'https://issuer.example',
    aud: 'api://orders',
    iat,
    nbf: iat,
    exp: iat + 300,
  },
});

console.log('Signed JWT', token);

// SPKI contains the public key. Use the same RS256 parameters for verification.
const spki = await primary.exportSpkiPem();
const imported = await importSpkiPem(spki, descriptor);
const publicKey = unwrap(imported);
const options = {
  key: publicKey,
  algorithms: ['RS256'],
  tokenType: 'JWT',
  claims: {
    issuer: 'https://issuer.example',
    audience: 'api://orders',
    now: () => new Date(iat * 1000),
  },
} as const;

const result = await verifyJwt(token, options);
const verified = unwrap(result);
if (verified.header.typ !== 'JWT') throw new Error('Expected a JWT');
console.log('Verified key ID', verified.header.kid);
console.log('Token type', verified.header.typ);

// Keep the algorithm and claims fixed and change only the key.
const secondary = await generateKeyPair(descriptor);
const wrong = await verifyJwt(token, { ...options, key: secondary.publicKey });
if (wrong.ok || wrong.code !== 'invalid_signature') {
  throw new Error('Expected invalid_signature');
}
console.log('Different RSA key', wrong.code);
```

</LiveCode>

To check interoperability, verify tokens signed by another implementation.
The [migration fixtures](https://github.com/kjanat/micro509/tree/master/examples/jose-migration)
include tokens signed by `jose`.

## Verify tokens from multiple issuers

Configure each trusted issuer with its key source and audience. Reuse the
verifier across requests so a remote key resolver can reuse its cached keys.
The token selects a configured issuer. The verifier then checks the signature
and the signed claims using that issuer’s policy.

This example gives two issuers separate keys and audiences. After verification,
it checks that the application’s `project` claim is a string.

<LiveCode>

```ts
import { createJwtIssuerVerifier, signJwt } from 'micro509/jose';
import { generateKeyPair } from 'micro509/keys';
import { unwrap } from 'micro509/result';

const [orders, billing] = await Promise.all([
  generateKeyPair({ kind: 'rsa', hash: 'SHA-256' }),
  generateKeyPair({ kind: 'rsa', hash: 'SHA-256' }),
]);

const verify = createJwtIssuerVerifier([
  {
    key: orders.publicKey,
    algorithms: ['RS256'],
    tokenType: 'JWT',
    claims: { issuer: 'https://orders.example', audience: 'api://orders' },
  },
  {
    key: billing.publicKey,
    algorithms: ['RS256'],
    tokenType: 'JWT',
    claims: { issuer: 'https://billing.example', audience: 'api://billing' },
  },
]);

const token = await signJwt({
  privateKey: orders.privateKey,
  algorithm: 'RS256',
  claims: {
    iss: 'https://orders.example',
    aud: 'api://orders',
    exp: Math.floor(Date.now() / 1000) + 60,
    jti: crypto.randomUUID(),
    project: 'warehouse',
  },
});

const { claims } = unwrap(await verify(token));
if (typeof claims.project !== 'string')
  throw new Error('Expected a project name');
console.log('Verified project', claims.project, 'token ID', claims.jti);
```

</LiveCode>

For an issuer with a public JWKS endpoint, supply a
[`createRemoteJwksKeyResolver`](./jose.md#connect-to-your-issuer) configured
with that endpoint. Apply your application’s access rules to the verified claims.
