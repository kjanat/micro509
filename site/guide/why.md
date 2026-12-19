# Why micro509

## The problem

A certificate can have a valid signature and still belong to the wrong host.
micro509 uses WebCrypto to check the chain and returns a typed result that
identifies the failed check.

## Typed verification results

The certificate below covers `app.example.com`. Asking for `evil.example.com`
fails at chain index 0, the leaf. The error details give both the requested
hostname and the names in the certificate.

<LiveCode>

```ts
import {
  createSelfSignedCertificate,
  createCertificate,
  generateKeyPair,
  verifyCertificateChain,
} from 'micro509';

const ca = await createSelfSignedCertificate({
  subject: { commonName: 'Demo CA' },
  extensions: {
    basicConstraints: { ca: true },
    keyUsage: ['keyCertSign'],
  },
});

const leafKeys = await generateKeyPair();
const leaf = await createCertificate({
  issuer: { commonName: 'Demo CA' },
  subject: { commonName: 'app.example.com' },
  publicKey: leafKeys.publicKey,
  signerPrivateKey: ca.keyPair.privateKey,
  issuerCertificate: ca.certificate.pem,
  extensions: {
    subjectAltNames: [{ type: 'dns', value: 'app.example.com' }],
  },
});

console.log('Certificate being checked', leaf.pem);

const result = await verifyCertificateChain({
  leaf: leaf.pem,
  roots: [ca.certificate.pem],
  serviceIdentity: {
    type: 'dns',
    value: 'evil.example.com',
  },
});

if (result.ok || result.code !== 'subject_alt_name_mismatch') {
  throw new Error('Expected a hostname mismatch');
}

const { code, index, details } = result.error;
console.log('Error', code);
console.log('Certificate index', index);
console.log('Requested host', details?.expected);
console.log('DNS names in the certificate', details?.actual);
```

</LiveCode>

## PKI surface

| Area                        | Guide                        |
| --------------------------- | ---------------------------- |
| [OCSP][ocsp]                | Check responders             |
| [CRLs][crls]                | Check revocation             |
| [PFX][pfx]                  | Bundle certificates and keys |
| [CMS][cms]                  | Sign and verify data         |
| [Keys][keys]                | Generate and convert keys    |
| [Encrypted keys][encrypted] | Inspect and decrypt PEM      |
| [Signatures][sig]           | Verify raw bytes             |
| [Identity][identity]        | Match service names          |

[ocsp]: ./revocation.md#ocsp
[crls]: ./revocation.md#crl-lifecycle
[pfx]: ./pkcs.md#create-a-pfx-bundle
[cms]: ./pkcs.md#cms-verification-policy
[keys]: ./keys.md
[encrypted]: ./keys.md#encrypted-pkcs-8
[sig]: ./cryptography-recipes.md#detached-signatures
[identity]: ./verification.md#service-identity-matching

## Design principles

- **Zero runtime dependencies**. The published package needs no other npm packages.
- **WebCrypto**. The same code runs in browsers, server runtimes and Workers.
- **Explicit verification policy**. Common name fallback and acceptance of self-signed leaves each require opt-in.
- **Tree-shaking**. Import individual operations from [domain entry points](../reference/runtimes.md#tree-shaking).
