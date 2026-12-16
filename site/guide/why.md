# Why micro509

## The problem

A certificate can have a valid signature and still belong to the wrong host.
micro509 uses WebCrypto to check the chain and returns a typed result that
identifies the failed check.

## Typed verification results

The certificate below covers `app.example.com`. Asking for `admin.example.com`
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
    value: 'admin.example.com',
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

| Area                | Capabilities                                                                                         |
| ------------------- | ---------------------------------------------------------------------------------------------------- |
| OCSP                | Build requests, parse and validate responses, verify responder authorization                         |
| PFX / PKCS#12       | Create and parse password-protected key+cert bundles                                                 |
| PKCS#7 / CMS        | Sign content, parse and verify SignedData with each signer's certificate resolved, extract cert bags |
| CRLs                | Create, parse, verify, and check revocation status                                                   |
| Encrypted keys      | PBES2 PKCS#8, legacy OpenSSL encrypted PEM, PKCS#1, SEC1, parameter inspection without the password  |
| Key import/export   | PKCS#8, SPKI, JWK, PKCS#1, SEC1 with generation for RSA, ECDSA, Ed25519                              |
| Detached signatures | Sign and verify raw bytes, ECDSA DER/raw signature conversion                                        |
| Service identity    | Wildcard DNS, IPv6 normalization, URI-ID, SRV-ID, explicit CN opt-in                                 |

## Design principles

- **Zero runtime dependencies**. The published package needs no other npm packages.
- **WebCrypto**. The same code runs in browsers, server runtimes and Workers.
- **Explicit verification policy**. Common name fallback and acceptance of self-signed leaves each require opt-in.
- **Tree-shaking**. Import individual operations from [domain entry points](../reference/runtimes.md#tree-shaking).
