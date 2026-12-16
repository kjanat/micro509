---
outline: [2, 3]
---

# Keys

For JOSE key-operation mappings and functional JWT signing, see
[JWT application recipes](./jose-integration.md).

## Generate a key pair

<LiveCode>

```ts
import { generateKeyPair } from 'micro509';
import { exportBinaryBase64 } from 'micro509/keys';

// Sign with the private key and verify with the public key.
const ed25519 = await generateKeyPair({ kind: 'ed25519' });

// By default, generateKeyPair() uses ECDSA with P-256.
const ecdsa = await generateKeyPair({
  kind: 'ecdsa',
  curve: 'P-256',
});

// RSA signing defaults to PKCS#1 v1.5 with SHA-256.
const rsa = await generateKeyPair({
  kind: 'rsa',
  modulusLength: 2048,
});

for (const { publicKey, privateKey } of [ed25519, ecdsa, rsa]) {
  const algorithm = publicKey.algorithm;
  console.log(algorithm.name);
  if ('namedCurve' in algorithm) {
    console.log('  Curve', algorithm.namedCurve);
  }

  console.log('  Private key can', privateKey.usages.join(', '));
  console.log('  Public key can', publicKey.usages.join(', '));

  // SPKI contains the algorithm identifier and the public key bytes.
  const spki = await exportBinaryBase64(publicKey);
  const suffix = spki.slice(-16);
  console.log('  SPKI suffix', suffix);
  console.log();
}
```

</LiveCode>

## Check a key pair

`verifyKeyPair(publicKey, privateKey)` from `micro509/keys` checks that the
keys can perform complementary WebCrypto operations. Neither key needs to
be extractable. A successful result has `ok: true` and `value: undefined`.

- ECDSA, Ed25519, RSA-PSS and PKCS#1 v1.5 sign and verify a fresh 32-byte
  challenge. PSS uses a digest-sized salt or the largest salt that fits,
  whichever is smaller. For 1024-bit RSA with SHA-512, that is 62 bytes.
  [RFC 8017 §9.1](https://www.rfc-editor.org/rfc/rfc8017#section-9.1) permits
  varying the salt length, including a zero-length salt.
  Certificate signing still requires its explicit, digest-sized PSS profile.
  If the modulus cannot fit even the encoded digest and minimum padding,
  PSS and PKCS#1 v1.5 checks return `key_unsuitable`.
- RSA-OAEP encrypts and decrypts up to 32 random bytes. A 1024-bit key with
  SHA-384 fits 30 bytes. SHA-512 leaves no room with that modulus.
- The schemes, curves and bound hashes must agree. OAEP needs encrypt and
  decrypt usages. Signing keys need sign and verify usages.

A false signature check or unequal plaintext gives `key_mismatch`. OAEP
decryption can raise `OperationError` both for a wrong key and for a provider
problem. Treat `decryption_failed` as inconclusive. Distinguishable provider
errors such as `UnknownError` give `provider_failure`.

`derivePublicKey` obtains a public key from an extractable private key.
`wrapKeyPair` just attaches export methods to two existing handles. With keys
from separate sources, check the pair before wrapping. See
[checking a certificate with a non-extractable key](./certificates.md#check-a-non-extractable-private-key).

## Change an RSA digest

`normalizeSha2Digest` from `micro509/crypto` accepts common spellings such as
`sha384` and returns the canonical WebCrypto name `SHA-384` (type `Sha2DigestName`). It returns
`undefined` for names outside SHA-256, SHA-384 and SHA-512.

Use `rebindRsaHash` from `micro509/keys` for PKCS#1 v1.5, PSS and OAEP.
A matching digest returns the same handle. Changing it needs an extractable
key and preserves the material, scheme, role and usages. A non-extractable
key returns `key_not_extractable` if a change is needed.

Use rebinding to correct an import that picked the wrong digest for a protocol.
[RFC 8017 §7.1](https://www.rfc-editor.org/rfc/rfc8017#section-7.1) and
[§9.1](https://www.rfc-editor.org/rfc/rfc8017#section-9.1) recommend keeping
the hash and mask generation function fixed for each OAEP or PSS key.
When migrating to a different digest, use a new key pair.

WebCrypto providers can encode the original hash in a PSS or OAEP export.
The helper uses a temporary generic RSA container to import the same key
under the selected digest. A successful rebind does not change the
algorithms allowed by an existing certificate or protocol.

<LiveCode>

```ts
import { generateKeyPair, unwrap } from 'micro509';
import { toHex } from 'micro509/der';
import {
  decryptRsaOaep,
  encryptRsaOaep,
  rebindRsaHash,
  verifyKeyPair,
} from 'micro509/keys';

// The protocol requires SHA-384, but these handles are bound to SHA-256.
const original = await generateKeyPair({
  kind: 'rsa',
  scheme: 'oaep',
  hash: 'SHA-256',
});

const requiredHash = 'SHA-384';

// WebCrypto binds the hash to each key. Both halves must agree.
const publicResult = await rebindRsaHash(original.publicKey, requiredHash);
const publicKey = unwrap(publicResult);

const privateResult = await rebindRsaHash(original.privateKey, requiredHash);
const privateKey = unwrap(privateResult);

// A successful round trip confirms that the rebound keys work together.
const pairCheck = await verifyKeyPair(publicKey, privateKey);
unwrap(pairCheck);

// The sender encrypts the message with the recipient's public key.
const message = new TextEncoder().encode('OAEP with SHA-384');
const encryption = await encryptRsaOaep(publicKey, message);
const ciphertext = unwrap(encryption);

// OAEP randomizes encryption, even when the message stays the same.
console.log('Ciphertext', toHex(ciphertext));

// The recipient recovers the original message with the private key.
const decryption = await decryptRsaOaep(privateKey, ciphertext);
const plaintext = unwrap(decryption);

console.log(new TextDecoder().decode(plaintext));
```

</LiveCode>

Both peers must use the same digest. Keep the original binding to verify old
signatures or decrypt earlier ciphertext. A larger OAEP digest reduces the
maximum plaintext length, even with the same RSA modulus.

## Import and export

### Choose a private-key container by PEM label

`importPrivateKeyPem` recognizes unencrypted PKCS#8 (`PRIVATE KEY`), PKCS#1
(`RSA PRIVATE KEY`) and SEC1 (`EC PRIVATE KEY`) and delegates to the same importers
used below. It accepts **exactly one PEM block**: two keys, or a certificate plus
key, return `malformed` with `details.reason: 'multiple_blocks'`. Surrounding
non-PEM text follows the ordinary PEM scanner; key selection never uses that text.

To bound the work before scanning, use
`importPrivateKeyPem(pem, undefined, { maxInputChars: 8192 })`. The limit
counts UTF-16 code units (`pem.length`), including surrounding text and line
breaks. Exactly 8192 units fit. Omit the option for no input length cap.
Both import forms report `limit_exceeded` with reason `input_too_large` even
for malformed oversized input. A limit that is not a positive safe integer
instead gives `malformed` with reason `invalid_input_limit` at the PEM stage.

An explicit algorithm asserts the family/curve and chooses RSA padding and hash.
With no descriptor, RSA defaults to PKCS#1v1.5/SHA-256; SEC1 needs an embedded curve.
Encrypted PKCS#8 or traditional `Proc-Type` PEM returns `encrypted_key`; use the
existing password-taking `importEncryptedPkcs8Pem`, `importEncryptedPkcs1Pem` or
`importEncryptedSec1Pem` instead. The dispatcher never guesses or decrypts.

<LiveCode>

```ts
import {
  exportPkcs1Pem,
  exportPkcs8Pem,
  generateKeyPair,
  importPrivateKeyPem,
} from 'micro509/keys';

// Encode one RSA private key in two different containers.
const { privateKey } = await generateKeyPair({ kind: 'rsa' });
const pkcs1 = await exportPkcs1Pem(privateKey);
const pkcs8 = await exportPkcs8Pem(privateKey);

// The label selects the decoder. Both imports yield an RSA signing key.
for (const pem of [pkcs1, pkcs8]) {
  console.log(pem);

  const imported = await importPrivateKeyPem(pem);
  if (!imported.ok) throw new Error(imported.code);
  console.log('Algorithm', imported.value.algorithm.name);
}

// Even when both blocks encode the same key, the importer requires one block.
const bundle = await importPrivateKeyPem(pkcs1 + pkcs8);
if (bundle.ok || bundle.details?.reason !== 'multiple_blocks') {
  throw new Error('Expected a multiple_blocks error');
}
console.log('Two blocks', bundle.details.reason);
```

</LiveCode>

### Handle import diagnostics

Use [`result.code`](../reference/errors.md#importkeyerrorcode) to decide how
to handle a failed import. `malformed` indicates invalid input, while
`limit_exceeded` means the input exceeded a size or decoding limit.
`provider_failure` and `backend_rejected` leave the key's validity unresolved.

Read `details.stage` to locate the failure and `details.reason` for the
specific cause. When the importer knows the format, it also sets
`details.container`. The table links each stage to its reasons.

| Stage       | What to check                         |
| ----------- | ------------------------------------- |
| `container` | PEM label and block count[^container] |
| `pem`       | Boundaries and size[^pem]             |
| `base64`    | Encoded body[^base64]                 |
| `asn1`      | DER structure[^asn1]                  |
| `algorithm` | Key type and curve[^algorithm]        |
| `backend`   | WebCrypto result[^backend]            |

[`KEY_IMPORT_REASONS`](../api/var/KEY_IMPORT_REASONS) in `micro509/keys`
lists the reasons for each stage. The failed result and `result.error` share
the same details. If you use `unwrap` or an `OrThrow` function, narrow the
caught error with `isResultError(error)` and read `error.error.details`.

Encrypted imports preserve `provider_failure` during derivation, decryption
and key import. A CBC padding failure or unusable decrypted structure gives
`invalid_password` for both a wrong password and corrupted ciphertext.

A certificate file has valid PEM boundaries but the wrong label for a
private key. The importer can identify the problem before decoding the body.

<LiveCode>

```ts
import { createSelfSignedCertificate } from 'micro509';
import { importPrivateKeyPem } from 'micro509/keys';

const { certificate } = await createSelfSignedCertificate({
  subject: { commonName: 'example.com' },
});

console.log('Input certificate', certificate.pem);
const result = await importPrivateKeyPem(certificate.pem);
if (result.ok || result.details?.reason !== 'unsupported_container') {
  throw new Error('Expected unsupported_container');
}

console.log('Code', result.code);
console.log('Stage', result.details.stage);
console.log('Reason', result.details.reason);
```

</LiveCode>

### PKCS#8 (private keys)

When a `OneAsymmetricKey` includes its public key, the importer checks
that it matches the private key. For ECDSA, a compressed point and the
corresponding uncompressed point match. This check is separate from the
exact SPKI comparison used by `matchCertificatePrivateKey`.

For a dedicated key file, pass `{ wholeInput: true }` as the third argument to
`importPkcs8Pem`. The file must contain one unencrypted `PRIVATE KEY` block
with exact boundary lines and nonempty base64 lines. Each line break may be LF
or CRLF, and the final line break is optional. A BOM, surrounding whitespace,
extra text, or additional blocks cause the import to fail.

<LiveCode>

```ts
import { generateKeyPair, importPkcs8Pem } from 'micro509/keys';

const pair = await generateKeyPair({ kind: 'ed25519' });
const keyFile = await pair.exportPkcs8Pem();
console.log('PKCS#8 file', keyFile);

const result = await importPkcs8Pem(
  keyFile,
  { kind: 'ed25519' },
  { wholeInput: true },
);
if (!result.ok) throw new Error(result.code);
console.log('Imported algorithm:', result.value.algorithm.name);
```

</LiveCode>

For another known PEM label, `pemDecode(label, text, { wholeInput: true })`
from `micro509/pem` applies the same policy and returns the decoded bytes.

<LiveCode>

```ts
import { generateKeyPair, unwrap } from 'micro509';
import { exportPkcs8Pem, importPkcs8Pem } from 'micro509/keys';

const keys = await generateKeyPair({
  kind: 'ecdsa',
  curve: 'P-256',
});

const pem = await exportPkcs8Pem(keys.privateKey);

// Reject a key for a different algorithm or curve.
const imported = await importPkcs8Pem(pem, {
  kind: 'ecdsa',
  curve: 'P-256',
});
const privateKey = unwrap(imported);

const exported = await exportPkcs8Pem(privateKey);
console.log('Algorithm', privateKey.algorithm.name);
console.log('Key usage', privateKey.usages.join(', '));
console.log('Original PEM', pem);
console.log('Re-exported PEM', exported);
console.log('PEM matches', exported === pem);
```

</LiveCode>

The algorithm argument is optional. A PKCS#8 PrivateKeyInfo encodes its own
`privateKeyAlgorithm` (and, for EC keys, the curve), so `importPkcs8Pem`,
`importPkcs8Der`, and `importPkcs8Base64` — and their encrypted siblings —
infer it when no hint is given, which is what you want for user-provided key
material whose type isn't known ahead of time:

```ts
// Inferred from the DER — no { kind, curve } needed.
const imported = await importPkcs8Pem(pem);
const privateKey = unwrap(imported);
```

Passing an explicit algorithm still works and additionally asserts that the key
matches it, failing with a `'malformed'` result on a mismatch. An RSA key
inferred without a hint defaults to `pkcs1-v1_5` with SHA-256 (a plain
`rsaEncryption` envelope encodes neither padding scheme nor hash) — pass
`{ kind: 'rsa', scheme: 'pss' }` or an explicit `hash` when you need
something else.

### SPKI (public keys)

<LiveCode>

```ts
import { generateKeyPair, unwrap } from 'micro509';
import { exportSpkiPem, importSpkiPem } from 'micro509/keys';

const keys = await generateKeyPair({
  kind: 'ecdsa',
  curve: 'P-256',
});

const pem = await exportSpkiPem(keys.publicKey);

// Check that the public key uses P-256 before accepting it.
const imported = await importSpkiPem(pem, {
  kind: 'ecdsa',
  curve: 'P-256',
});
const publicKey = unwrap(imported);

const exported = await exportSpkiPem(publicKey);
console.log('Algorithm', publicKey.algorithm.name);
console.log('Key usage', publicKey.usages.join(', '));
console.log('Original PEM', pem);
console.log('Re-exported PEM', exported);
console.log('PEM matches', exported === pem);
```

</LiveCode>

The algorithm argument is optional for SPKI imports. A SubjectPublicKeyInfo
already encodes its algorithm OID (and, for EC keys, the curve), so
`importSpkiPem`, `importSpkiDer`, and `importSpkiBase64` infer it when no hint
is given — handy when the key type isn't known ahead of time:

```ts
// Inferred from the DER — no { kind, curve } needed.
const imported = await importSpkiPem(pem);
const publicKey = unwrap(imported);
```

Passing an explicit algorithm still works and additionally asserts that the key
matches it, failing with a `'malformed'` result on a mismatch.

### Derive a public key from a private key

A private-key import returns one `CryptoKey`. For an extractable RSA,
ECDSA or Ed25519 key, `derivePublicKey` creates the corresponding public
handle. It has `verify` usage for signing keys and `encrypt` for RSA-OAEP.

Derivation throws a typed `ResultError` if the handle has the wrong role
(`key_unsuitable`), disallows export (`key_not_extractable`), uses an
unsupported algorithm (`unsupported_algorithm`) or WebCrypto fails
(`provider_failure`). To check a non-extractable private key, supply the
public key separately and [verify the pair](#check-a-key-pair).

<LiveCode>

```ts
import { generateKeyPair, unwrap } from 'micro509';
import { derivePublicKey, exportSpkiPem, importPkcs8Pem } from 'micro509/keys';

const keys = await generateKeyPair({
  kind: 'ecdsa',
  curve: 'P-256',
});

// Importing a PKCS#8 file gives you the private key handle.
const pem = await keys.exportPkcs8Pem();
const imported = await importPkcs8Pem(pem);
const privateKey = unwrap(imported);

// Derive the public key and compare its encoding with the original.
const publicKey = await derivePublicKey(privateKey);
const derivedSpki = await exportSpkiPem(publicKey);
const originalSpki = await keys.exportSpkiPem();

console.log('Original public key', originalSpki);
console.log('Derived public key', derivedSpki);
console.log('SPKI matches', derivedSpki === originalSpki);
```

</LiveCode>

### JWK

<LiveCode>

```ts
import { generateKeyPair, unwrap } from 'micro509';
import {
  exportPrivateJwk,
  exportPublicJwk,
  importPrivateJwk,
  importPublicJwk,
} from 'micro509/keys';

const keys = await generateKeyPair({
  kind: 'ecdsa',
  curve: 'P-256',
});

// Both JWKs contain the public point (x, y). Only the private JWK has
// the scalar d that WebCrypto needs to sign.
const publicJwk = await exportPublicJwk(keys.publicKey);
const privateJwk = await exportPrivateJwk(keys.privateKey);

console.log('Public JWK', publicJwk);
console.log('Private JWK', privateJwk);
const samePoint = publicJwk.x === privateJwk.x && publicJwk.y === privateJwk.y;
console.log('Same public point', samePoint);
console.log('Public JWK has d', 'd' in publicJwk);
console.log('Private JWK has d', 'd' in privateJwk);

// The importer reads the algorithm and curve from each JWK.
const publicResult = await importPublicJwk(publicJwk);
const publicKey = unwrap(publicResult);

const privateResult = await importPrivateJwk(privateJwk);
const privateKey = unwrap(privateResult);

console.log('Public key usage', publicKey.usages.join(', '));
console.log('Private key usage', privateKey.usages.join(', '));
```

</LiveCode>

The algorithm argument is optional for JWK imports too: `kty`, `crv`, and
`alg` already describe the key, so `importPublicJwk(jwk)` and
`importPrivateJwk(jwk)` infer it. The JWA `alg` member selects the RSA scheme
and hash (`RS384` → PKCS#1 v1.5/SHA-384, `PS256` → PSS/SHA-256,
`RSA-OAEP-256` → OAEP/SHA-256); an RSA JWK without `alg` defaults to
PKCS#1 v1.5 with SHA-256.

### PKCS#1 (RSA-specific)

<LiveCode>

```ts
import { generateKeyPair, unwrap } from 'micro509';
import { exportPkcs1Pem, importPkcs1Pem } from 'micro509/keys';

const keys = await generateKeyPair({
  kind: 'rsa',
  modulusLength: 2048,
});

const pem = await exportPkcs1Pem(keys.privateKey);

// PKCS#1 stores the RSA key material. Choose the signing scheme on import.
const imported = await importPkcs1Pem(pem, {
  kind: 'rsa',
  scheme: 'pkcs1-v1_5',
});
const privateKey = unwrap(imported);

const exported = await exportPkcs1Pem(privateKey);
console.log('Algorithm', privateKey.algorithm.name);
console.log('Key usage', privateKey.usages.join(', '));
console.log('Original PEM', pem);
console.log('Re-exported PEM', exported);
console.log('PEM matches', exported === pem);
```

</LiveCode>

### SEC1 (EC-specific)

<LiveCode>

```ts
import { generateKeyPair, unwrap } from 'micro509';
import { exportSec1Pem, importSec1Pem } from 'micro509/keys';

const keys = await generateKeyPair({
  kind: 'ecdsa',
  curve: 'P-256',
});

const pem = await exportSec1Pem(keys.privateKey);

// Specify P-256 to check the curve embedded in the SEC1 file.
const imported = await importSec1Pem(pem, {
  kind: 'ecdsa',
  curve: 'P-256',
});
const privateKey = unwrap(imported);

const exported = await exportSec1Pem(privateKey);
console.log('Algorithm', privateKey.algorithm.name);
console.log('Key usage', privateKey.usages.join(', '));
console.log('Original PEM', pem);
console.log('Re-exported PEM', exported);
console.log('PEM matches', exported === pem);
```

</LiveCode>

Exported SEC1 keys always embed the [RFC 5915][rfc5915] `parameters [0]` named curve
(matching OpenSSL), so `importSec1Pem(pem)` infers the curve when the
algorithm argument is omitted. A minimal SEC1 encoding without the embedded
curve still needs the explicit `{ kind: 'ecdsa', curve }`.

## Encrypted keys

### Encrypted PKCS#8

<LiveCode>

```ts
import { generateKeyPair } from 'micro509';
import {
  exportEncryptedPkcs8Pem,
  importEncryptedPkcs8Pem,
} from 'micro509/keys';

const keys = await generateKeyPair({
  kind: 'ecdsa',
  curve: 'P-256',
});

// Export with PBES2 encryption
const pem = await exportEncryptedPkcs8Pem(keys.privateKey, {
  password: 'password',
});

console.log('Encrypted PKCS#8', pem);

// Import with the same password.
const result = await importEncryptedPkcs8Pem(pem, 'password', {
  kind: 'ecdsa',
  curve: 'P-256',
});

if (!result.ok) {
  // result.error.code is 'invalid_password' on a wrong password,
  // or 'malformed' on structurally invalid input
  throw new Error(result.error.code);
}

console.log('Imported algorithm', result.value.algorithm.name);

// A wrong password cannot unlock this PKCS#8 file.
const wrongPassword = await importEncryptedPkcs8Pem(pem, 'nope');
if (wrongPassword.ok || wrongPassword.code !== 'invalid_password') {
  throw new Error('Expected invalid_password');
}
console.log('Wrong password', wrongPassword.code);
```

</LiveCode>

The PBKDF2 iteration count comes from the file, so a hostile envelope can ask
for billions of rounds before the password is even checked. Import refuses
counts above 2,000,000 with `kdf_iterations_exceeded`; pass
`{ maxKdfIterations }` as the fourth argument to raise or lower that bound.
Counts above 4294967295, the most WebCrypto's PBKDF2 accepts, fail as
`malformed` whatever the bound.

### Inspect encryption parameters

`inspectEncryptedPkcs8Der()` reads the PBES2 parameters of an encrypted key
without the password, so you can audit how strongly a key is protected
before deciding to import it.

<LiveCode>

```ts
import { generateKeyPair } from 'micro509';
import { toHex } from 'micro509/der';
import {
  exportEncryptedPkcs8Der,
  inspectEncryptedPkcs8Der,
} from 'micro509/keys';

const keys = await generateKeyPair({
  kind: 'ecdsa',
  curve: 'P-256',
});

const der = await exportEncryptedPkcs8Der(keys.privateKey, {
  password: 'password',
  iterations: 600_000,
});

// The encryption settings are public. Reading them needs no password.
const params = inspectEncryptedPkcs8Der(der);
console.log('Cipher', params.cipher);
console.log('PBKDF2 pseudorandom function', params.prf);
console.log('Iterations', params.iterations);

// Each export generates a fresh salt and initialization vector.
console.log('Salt', toHex(params.salt));
console.log('Initialization vector', toHex(params.iv));
```

</LiveCode>

`exportEncryptedPkcs8Der` and `exportEncryptedPkcs8Pem` throw a `RangeError`
when `iterations` is not an integer from 1 to 4294967295.

### Legacy encrypted PEM (OpenSSL format)

<LiveCode>

```ts
import { generateKeyPair, unwrap } from 'micro509';
import {
  exportEncryptedPkcs1Pem,
  importEncryptedPkcs1Pem,
} from 'micro509/keys';

const keys = await generateKeyPair({
  kind: 'rsa',
  modulusLength: 2048,
});

// Export RSA key with AES-256-CBC
const pem = await exportEncryptedPkcs1Pem(keys.privateKey, {
  password: 'password',
  cipher: 'AES-256-CBC',
});

// The DEK-Info header records the cipher and initialization vector.
const lines = pem.split('\n');
const header = lines.find((line) => line.startsWith('DEK-Info:'));
if (!header) throw new Error('Missing DEK-Info header');
console.log(header);

// Use the same password to recover the signing key.
const imported = await importEncryptedPkcs1Pem(pem, 'password', {
  kind: 'rsa',
  scheme: 'pkcs1-v1_5',
});
const privateKey = unwrap(imported);
console.log('Algorithm', privateKey.algorithm.name);
console.log('Private key usage', privateKey.usages.join(', '));
```

</LiveCode>

## RSA-OAEP encryption

Generate or import RSA keys with `scheme: 'oaep'` to get an encryption pair
(`encrypt`/`decrypt` usages instead of `sign`/`verify`), then use
`encryptRsaOaep` / `decryptRsaOaep`. RSA-OAEP fits at most
modulus bytes − 2 × hash bytes − 2 per call (190 bytes for RSA-2048 with
SHA-256) — encrypt a symmetric key, not bulk data.

For legacy OAEP envelopes, pass `{ kind: 'rsa', scheme: 'oaep', hash: 'SHA-1' }`
to the key import function, then call `decryptRsaOaep` or `decryptRsaOaepOrThrow`.
This supports Bitwarden type 4 organization-key envelopes. Type 3 uses SHA-256.
Imports default to SHA-256. SHA-1 requires explicit import options, including for
JWKs with `alg: 'RSA-OAEP'`. Key generation and RSA signature imports accept SHA-2
hashes only.

If the sender uses a `label`, the recipient must supply the same bytes.
A wrong key, a different label and corrupted ciphertext all give
`decryption_failed`. WebCrypto can also report an internal failure as
the same `OperationError`, so this result cannot tell you the cause.

Both operations report `provider_failure` for a distinguishable WebCrypto
fault. Encryption checks the plaintext length before calling WebCrypto.
Only a message that exceeds the key's capacity gives `message_too_long`.
The `OrThrow` variants carry these codes on a `ResultError`.

<LiveCode>

```ts
import { generateKeyPair, unwrap } from 'micro509';
import { toHex } from 'micro509/der';
import { decryptRsaOaep, encryptRsaOaep } from 'micro509/keys';

const keys = await generateKeyPair({
  kind: 'rsa',
  scheme: 'oaep',
  modulusLength: 2048,
});

// The sender binds the ciphertext to a particular protocol context.
const encoder = new TextEncoder();
const label = encoder.encode('context-v1');
const message = encoder.encode('session key');

const encryption = await encryptRsaOaep(keys.publicKey, message, { label });
const ciphertext = unwrap(encryption);
console.log('Ciphertext bound to context-v1', toHex(ciphertext));

// The recipient supplies the same label to recover the message.
const decryption = await decryptRsaOaep(keys.privateKey, ciphertext, { label });
const plaintext = unwrap(decryption);
console.log('Recovered message', new TextDecoder().decode(plaintext));

// OAEP checks the label during decryption, even with the correct key.
const missingLabel = await decryptRsaOaep(keys.privateKey, ciphertext);
if (missingLabel.ok || missingLabel.code !== 'decryption_failed') {
  throw new Error('Expected decryption_failed');
}
console.log('Missing label', missingLabel.code);
```

</LiveCode>

[rfc5915]: https://www.rfc-editor.org/rfc/rfc5915.html

[^container]: For `unsupported_container`, check the [PEM label](#choose-a-private-key-container-by-pem-label).
    Pass a single key for `multiple_blocks` and use a [password-based importer](#encrypted-keys) for `encrypted_key`.

[^pem]: `invalid_armor` points to the PEM boundaries or line layout.
    `invalid_input_limit` means the configured limit is invalid.
    `input_too_large` means the file exceeds that limit.

[^base64]: `invalid_base64` means the body is malformed or uses a noncanonical encoding.

[^asn1]: `invalid_asn1` indicates malformed DER. `decode_limit` means a
    decoding limit was exceeded. `public_key_mismatch` means the embedded
    public key disagrees with the private key.

[^algorithm]: For `algorithm_mismatch`, compare the requested key family and curve
    with the encoded key. `unsupported_algorithm` means the importer does not
    support the algorithm. `decode_limit` can also occur while reading its parameters.

[^backend]: For the reason `backend_rejected`, check the top-level code.
    `malformed` indicates invalid key data. `backend_rejected` means WebCrypto
    returned an ambiguous `OperationError`. The reasons `unsupported_algorithm`
    and `provider_failure` both carry the code `provider_failure`.
