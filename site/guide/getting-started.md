---
outline: [2, 3]
---

# Getting Started

::: warning Prerelease
micro509 is `0.x` — API may change before 1.0.
:::

## Usage

### Install

::: code-group

```bash [npm]
npm install micro509
```

```bash [pnpm]
pnpm add micro509
```

```bash [yarn]
yarn add micro509
```

```bash [bun]
bun add micro509
```

```bash [deno]
deno add jsr:@kjanat/micro509
```

:::

### Browser

No build step: micro509 is WebCrypto and nothing else, so a module script can
import it straight from a CDN.

```html
<script type="module">
  import { createSelfSignedCertificate } from 'https://esm.run/micro509';

  const { certificate } = await createSelfSignedCertificate({
    subject: { commonName: 'example.com' },
    validity: { days: 30 },
  });
  console.log(certificate.pem);
</script>
```

Use `https://esm.run/micro509/x509` for a subpath. To keep the same release
across page loads, pin the version in the URL, for example
`https://esm.run/micro509@{{ $frontmatter.packageVersion }}`.

- [`examples/browser`][browser-example] is that, in full: one HTML file that issues a certificate and parses it back, with nothing installed and nothing built. [open in stackblitz][browser-example:stackblitz]
- [`examples/vite`][vite-example]: the same demo with types and a dev server. [open in stackblitz][vite-example:stackblitz]

[browser-example]: https://github.com/kjanat/micro509/tree/master/examples/browser/README.md "GitHub"
[browser-example:stackblitz]: https://stackblitz.com/github/kjanat/micro509/tree/master/examples/browser?title=micro509%20in%20the%20browser "Stackblitz"
[vite-example]: https://github.com/kjanat/micro509/tree/master/examples/vite/README.md "GitHub"
[vite-example:stackblitz]: https://stackblitz.com/github/kjanat/micro509/tree/master/examples/vite?title=micro509%20with%20Vite "Stackblitz"

### Deno

```ts
import * as micro509 from '@kjanat/micro509';

// or import directly in code:
import * as micro509 from 'jsr:@kjanat/micro509';
```

## Choose a task

| Task                                | Guide                             |
| ----------------------------------- | --------------------------------- |
| Create certificates and CSRs        | [Certificates](./certificates.md) |
| Verify a chain and service identity | [Verification](./verification.md) |
| Import, export, or encrypt keys     | [Keys](./keys.md)                 |
| Import and export OpenSSH keys      | [SSH keys](./ssh.md)              |
| Derive keys with Argon2             | [Argon2](./key-derivation.md)     |
| Check CRL or OCSP evidence          | [Revocation](./revocation.md)     |
| Work with PFX or PKCS#7             | [PKCS](./pkcs.md)                 |
| Sign and verify JWTs, resolve JWKS  | [JWTs and JWKS](./jose.md)        |
| Configure certificate extensions    | [Extensions](./extensions.md)     |

## Quick Start

### Create a self-signed certificate

<LiveCode>

```ts
import { createSelfSignedCertificate } from 'micro509';

const { certificate, keyPair } = await createSelfSignedCertificate({
  subject: {
    commonName: 'example.com',
    organization: 'Acme',
    country: 'US',
  },
  validity: { days: 30 },
  extensions: {
    keyUsage: ['digitalSignature', 'keyEncipherment'],
    subjectAltNames: [
      { type: 'dns', value: 'example.com' },
      { type: 'dns', value: 'www.example.com' },
    ],
  },
});

console.log(certificate.pem);
console.log(await keyPair.exportPkcs8Pem());
```

</LiveCode>

### Create a CSR

<LiveCode>

```ts
import { createCertificateSigningRequest, generateKeyPair } from 'micro509';

const keyPair = await generateKeyPair({ kind: 'ed25519' });
const csr = await createCertificateSigningRequest({
  subject: { commonName: 'csr.example' },
  publicKey: keyPair.publicKey,
  signerPrivateKey: keyPair.privateKey,
  extensions: {
    subjectAltNames: [{ type: 'dns', value: 'csr.example' }],
  },
});

console.log(csr.pem);
```

</LiveCode>

### Parse a certificate

<LiveCode>

```ts
import {
  parseCertificatePem,
  createSelfSignedCertificate,
  subjectAltNameToString,
} from 'micro509';

const { certificate } = await createSelfSignedCertificate({
  subject: {
    commonName: 'example.com',
    organization: 'Acme',
  },
  validity: { days: 365 },
  extensions: {
    keyUsage: ['digitalSignature', 'keyEncipherment'],
    subjectAltNames: [
      { type: 'dns', value: 'example.com' },
      { type: 'dns', value: '*.example.com' },
    ],
  },
});

const result = parseCertificatePem(certificate.pem);
if (!result.ok) {
  console.log(`parse failed: ${result.error.code}`);
} else {
  const parsed = result.value;
  const sans = (parsed.subjectAltNames ?? [])
    .map((name) => subjectAltNameToString(name))
    .join(', ');
  console.log('Subject', parsed.subject.values.commonName);
  console.log('Organization', parsed.subject.values.organization);
  console.log('Serial number', parsed.serialNumberHex);
  console.log('Signature algorithm', parsed.signatureAlgorithmName);
  console.log('Public key algorithm', parsed.publicKeyAlgorithmName);
  console.log('Key usage', parsed.keyUsage?.flags.join(', ') ?? 'none');
  console.log('Alternative names', sans);
}
```

</LiveCode>

### Verify a chain

<LiveCode>

```ts
import {
  createSelfSignedCertificate,
  createCertificate,
  generateKeyPair,
  verifyCertificateChain,
} from 'micro509';

// Create a CA root
const ca = await createSelfSignedCertificate({
  subject: { commonName: 'Demo Root CA' },
  extensions: {
    basicConstraints: { ca: true },
    keyUsage: ['keyCertSign', 'cRLSign'],
  },
});

// Issue a leaf signed by the CA
const leafKeys = await generateKeyPair();
const leaf = await createCertificate({
  issuer: { commonName: 'Demo Root CA' },
  subject: { commonName: 'app.example.com' },
  publicKey: leafKeys.publicKey,
  signerPrivateKey: ca.keyPair.privateKey,
  issuerCertificate: ca.certificate.pem,
  extensions: {
    subjectAltNames: [{ type: 'dns', value: 'app.example.com' }],
  },
});

// Verify the CA → leaf chain
const result = await verifyCertificateChain({
  leaf: leaf.pem,
  roots: [ca.certificate.pem],
  serviceIdentity: {
    type: 'dns',
    value: 'app.example.com',
  },
});

if (!result.ok) throw new Error(result.code);

const { leaf: verified, chain } = result.value;
console.log('Verified serial number', verified.serialNumberHex);
console.log('Verified host', verified.subject.values.commonName);
console.log('Issuer', verified.issuer.values.commonName);
console.log('Chain length', chain.length);
```

</LiveCode>

### Reject a self-signed leaf

<LiveCode>

```ts
import { createSelfSignedCertificate, verifyCertificateChain } from 'micro509';

const { certificate } = await createSelfSignedCertificate({
  subject: { commonName: 'rogue.example' },
});

// Listing a root and allowing that same certificate as the leaf are
// separate policy decisions.
const inputs = { leaf: certificate.pem, roots: [certificate.pem] };
const rejected = await verifyCertificateChain(inputs);
if (rejected.ok || rejected.code !== 'self_signed_leaf_not_allowed') {
  throw new Error('Expected self_signed_leaf_not_allowed');
}
console.log('Default policy', rejected.code);

const accepted = await verifyCertificateChain({
  ...inputs,
  allowSelfSignedLeaf: true,
});
if (!accepted.ok) throw new Error(accepted.code);
console.log('Accepted serial number', accepted.value.leaf.serialNumberHex);
console.log('Accepted leaf', accepted.value.leaf.subject.values.commonName);
```

</LiveCode>

## Working with results

Anything that parses untrusted input returns a `Result`: `{ ok: true, value }`
or `{ ok: false, error }` with a stable machine-readable `error.code`. Builders
taking developer-supplied config throw instead, and the thrown error carries
the same kind of code.

<LiveCode>

```ts
import {
  createSelfSignedCertificate,
  parseCertificatePem,
  unwrap,
  unwrapOr,
} from 'micro509';
import { isResultError } from 'micro509/result';

const { certificate } = await createSelfSignedCertificate({
  subject: { commonName: 'results.example' },
});

// Branch on ok for full control...
const parsed = parseCertificatePem(certificate.pem);
if (parsed.ok) {
  console.log(
    `subject:     ${parsed.value.subject.values.commonName}, serial ${parsed.value.serialNumberHex}`,
  );
}

// ...unwrap() to throw on failure...
const known = unwrap(parseCertificatePem(certificate.pem));

// ...or unwrapOr() for a fallback value.
const fallback = unwrapOr(parseCertificatePem('not a pem'), known);
console.log(`fallback:    ${fallback.subject.values.commonName}`);

// An unwrap() throw still carries the typed code.
try {
  unwrap(parseCertificatePem('not a pem'));
} catch (error) {
  if (isResultError(error)) {
    console.log(`caught code: ${error.code}`);
  }
}
```

</LiveCode>

When wrapping a throwing operation into your own `Result`-returning code,
`rethrowIfInvariant(error)` keeps the library's discipline: it rethrows
programmer bugs (`TypeError`, `RangeError`, …) so they are never flattened
into a "malformed input" failure, and returns for everything else.

## Imports

Use the root package for most applications:

```ts
import {
  createCertificate,
  parseCertificatePem,
  verifyCertificateChain,
} from 'micro509';
```

Use domain entrypoints for exhaustive advanced types or a narrower workflow surface:

```ts
import { parseCertificatePem } from 'micro509/x509';
import { verifyCertificateChain, matchServiceIdentity } from 'micro509/verify';
import {
  createOcspRequest,
  checkCertificateRevocation,
} from 'micro509/revocation';
import { createPfx } from 'micro509/pkcs';
import { signData, verifySignature } from 'micro509/crypto';
import { generateKeyPair } from 'micro509/keys';
import { pemDecode, pemEncode } from 'micro509/pem';
import { readDerRoot, decodeDerOid } from 'micro509/der';
import type { Micro509Error } from 'micro509/result';
```

## Next steps

Use the [recipes](./recipes.md) to verify existing certificates, issue from a CSR,
or import a PFX identity. See [runtime support](../reference/runtimes.md) and
[algorithms](../reference/algorithms.md) when choosing your deployment environment.
Upgrading from 0.14.0? Follow the [migration guide](./migration.md).
