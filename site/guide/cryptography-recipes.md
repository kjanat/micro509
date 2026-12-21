# Cryptography recipes

Use these examples when your input is a byte string, webhook body, or detached
signature. For a certificate chain or peer identity, see [Verification](./verification.md).

## Hash bytes and generate OAuth values

`sha256` hashes just the supplied byte view and returns 32 bytes. For PKCE
S256, hash the ASCII **verifier string**, not the original random bytes.
Generate state and verifier independently. Each `randomBytes` call accepts an
integer from 1 through 65,536 and fails if secure randomness is unavailable.

<LiveCode>

```ts
import { randomBytes, sha256 } from 'micro509/crypto';
import { base64UrlEncode } from 'micro509/jose';

const state = base64UrlEncode(randomBytes(32));
const verifier = base64UrlEncode(randomBytes(32));

async function challenge(verifier: string) {
  const ascii = new TextEncoder().encode(verifier);
  const digest = await sha256(ascii);
  return base64UrlEncode(digest);
}

const codeChallenge = await challenge(verifier);
console.log('OAuth state', state);
console.log('PKCE verifier', verifier);
console.log('S256 challenge', codeChallenge);

// The verifier from RFC 7636 Appendix B always produces the published challenge.
const example = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
const reference = await challenge(example);
const expected = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';
if (reference !== expected) throw new Error('RFC 7636 challenge mismatch');
console.log('RFC 7636 challenge', reference);
```

</LiveCode>

Keep the verifier for the token exchange. See
[RFC 7636 §4.1](https://www.rfc-editor.org/rfc/rfc7636.html#section-4.1)
and the [Appendix B example](https://www.rfc-editor.org/rfc/rfc7636.html#appendix-B).

## Authenticate webhook bytes

Import the shared secret once and reuse the non-extractable key. Verify
the original body bytes **before** parsing JSON. The application handles
the header format. This example uses
[GitHub's webhook fixture](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries#testing-the-webhook-payload-validation),
then signs and verifies a fresh delivery with the same secret.

<LiveCode>

```ts
import {
  importHmacSha256Key,
  signHmacSha256,
  verifyHmacSha256,
} from 'micro509/crypto';
import { hexToBytes, toHex } from 'micro509/der';
import { unwrap } from 'micro509/result';

const utf8 = new TextEncoder();
const key = unwrap(
  await importHmacSha256Key(utf8.encode("It's a Secret to Everybody")),
);
const body = utf8.encode('Hello, World!');
const header =
  'sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17';
if (!/^sha256=[0-9a-f]{64}$/.test(header)) throw new Error('Invalid header');
const result = await verifyHmacSha256(key, body, hexToBytes(header.slice(7)));
if (!result.ok) throw new Error(result.code);
console.log('GitHub example authenticated');

// Sign a new delivery and authenticate its exact bytes with the same key.
const delivery = JSON.stringify({ deliveryId: crypto.randomUUID() });
const bytes = utf8.encode(delivery);
const signature = await signHmacSha256(key, bytes);
const tag = unwrap(signature);
console.log('Delivery body', delivery);
console.log('X-Hub-Signature-256', 'sha256=' + toHex(tag));

const verified = await verifyHmacSha256(key, bytes, tag);
if (!verified.ok) throw new Error(verified.code);
console.log('New delivery authenticated');
```

</LiveCode>

Only success authenticates the message. An incorrect or truncated tag gives
`tag_mismatch`; `key_unsuitable` and `provider_failure` indicate configuration
or runtime problems. To generate a tag, use `unwrap(await signHmacSha256(key, body))`
from `micro509/crypto` with the same key. The result is 32 raw bytes.

## Detached signatures

`micro509/crypto` signs and verifies raw bytes when there is no X.509 or
CMS structure around the signature: a timestamp token, a code-signing
blob, a hand-built TBS. `signData` infers the algorithm from the key and
returns the signature beside its `AlgorithmIdentifier` material;
`verifySignature` checks it against the signer's SubjectPublicKeyInfo,
retrying the alternate DER/raw ECDSA encoding when needed.

<LiveCode>

```ts
import {
  ecdsaSignatureDerToRaw,
  ecdsaSignatureRawToDer,
  signData,
  verifySignature,
} from 'micro509/crypto';
import { toHex } from 'micro509/der';
import {
  createSelfSignedCertificate,
  parseCertificatePem,
  unwrap,
} from 'micro509';

const { certificate, keyPair } = await createSelfSignedCertificate({
  subject: { commonName: 'signer.example' },
  algorithm: { kind: 'ecdsa', curve: 'P-256' },
});
const parsed = unwrap(parseCertificatePem(certificate.pem));

const data = new TextEncoder().encode('release-v1.tar.gz');
const signed = await signData(keyPair.privateKey, data);

// The EC key's parameters identify its named curve.
const curveOid = parsed.publicKeyParametersOid;
if (!curveOid) throw new Error('Expected a named curve in the SPKI');

// Keep the signature and public key fixed, then change only the data.
const verification = {
  signerSpkiDer: parsed.subjectPublicKeyInfoDer,
  signatureAlgorithm: { oid: signed.algorithmOid },
  publicKeyAlgorithm: {
    oid: parsed.publicKeyAlgorithmOid,
    parametersOid: curveOid,
  },
  signature: signed.signature,
};

const original = await verifySignature({ ...verification, data });
const changed = await verifySignature({
  ...verification,
  data: new TextEncoder().encode('release-v2.tar.gz'),
});

// A provider failure gives ok: false. A completed check reports valid.
if (!original.ok) throw new Error(original.reason);
if (!changed.ok) throw new Error(changed.reason);
console.log('Original data verified', original.valid);
console.log('Changed data verified', changed.valid);

// WebCrypto uses two fixed-width integers for P-256. X.509 encodes
// those integers in a DER sequence.
const raw = ecdsaSignatureDerToRaw(signed.signature, 'P-256');
const der = ecdsaSignatureRawToDer(raw, 'P-256');
console.log('Raw r and s', toHex(raw));
console.log('DER signature', toHex(der));
console.log('DER encoding restored', toHex(der) === toHex(signed.signature));
```

</LiveCode>

### Verify with an imported key

Use `verifySignatureWithKey` when you already have a WebCrypto public key,
including a non-extractable key. It verifies directly with that key. Pass
the signature's algorithm OID and parameters, and select its encoding:
`'der'` for ECDSA from `signData`, `'raw'` for ECDSA from WebCrypto or JOSE,
and `'raw'` for RSA or Ed25519.

This example imports a public JWK once, then checks a signature and an altered
message with the same non-extractable key.

<LiveCode>

```ts
import { generateKeyPair } from 'micro509/keys';
import { toHex } from 'micro509/der';
import { signData, verifySignatureWithKey } from 'micro509/crypto';

const keys = await generateKeyPair({ kind: 'rsa', modulusLength: 2048 });
const jwk = await keys.exportPublicJwk();

// Import once with verify usage and disable subsequent export.
const publicKey = await crypto.subtle.importKey(
  'jwk',
  jwk,
  { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
  false,
  ['verify'],
);

const data = new TextEncoder().encode('release-v1.tar.gz');
const signed = await signData(keys.privateKey, data);

// The PKCS#1 v1.5 signature OID identifies both the scheme and the hash.
const input = {
  publicKey,
  signatureAlgorithm: { oid: signed.algorithmOid },
  signatureEncoding: 'raw',
  signature: signed.signature,
} as const;

const original = await verifySignatureWithKey({ ...input, data });
const changed = await verifySignatureWithKey({
  ...input,
  data: new TextEncoder().encode('release-v2.tar.gz'),
});
if (!original.ok) throw new Error(original.reason);
if (!changed.ok) throw new Error(changed.reason);

console.log('Signature', toHex(signed.signature));
console.log('Key extractable', publicKey.extractable);
console.log('Original data verified', original.valid);
console.log('Changed data verified', changed.valid);
```

</LiveCode>

RSA scheme and hash must match the imported key. For RSA-PSS, pass
`parametersDer` from the signature's algorithm identifier. Supported profiles
use SHA-256, SHA-384 or SHA-512, the same MGF1 hash, and a salt as long as
the digest. A signature mismatch returns `{ ok: true, valid: false }`.
An incompatible algorithm or a key without public `verify` usage returns
an error branch with `code` and `reason`.
