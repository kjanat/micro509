# Certificates

## Create a self-signed certificate

<LiveCode>

```ts
import { createSelfSignedCertificate } from 'micro509';

const { certificate, keyPair } = await createSelfSignedCertificate({
  subject: {
    commonName: 'example.com',
    organization: 'Acme',
    country: 'US',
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

console.log(certificate.pem);
console.log(await keyPair.exportPkcs8Pem());
```

</LiveCode>

With no key input, a fresh ECDSA P-256 pair is generated. Pass
`algorithm: { kind: 'ed25519' }` (or `'rsa'`, or another curve) to pick the
key type, or `keyPair` to reuse keys you already hold. The two are mutually
exclusive by type.

## Distinguished-name field OIDs

```ts
import {
  getNameFieldOid,
  parseNameFieldAlias,
  parseNameFieldOid,
} from 'micro509/x509';

getNameFieldOid('commonName'); // '2.5.4.3'
parseNameFieldOid('2.5.4.3'); // 'commonName'
parseNameFieldOid('1.2.3.4'); // undefined
parseNameFieldAlias('CN'); // 'commonName'
parseNameFieldAlias('ST'); // 'state'
parseNameFieldAlias('stateOrProvinceName'); // 'state'
```

## Create a CA-signed certificate

Omit `issuer` to copy the exact subject DER of a PEM, DER or parsed
`issuerCertificate`, including repeated attributes and multi-valued RDNs.
An explicit name overrides the issuer DN. The certificate still supplies
the authority key identifier. If the certificate lacks a subject key
identifier, the builder derives it from the issuer's public key.

For an explicit issuer, `CreateCertificateInput` remains an interface with
a required `issuer: NameInput`. Use `CreateCertificateFromIssuerInput`
when the certificate supplies the entire name. The copied bytes preserve
the original string encodings and RDN order.

<LiveCode>

```ts
import {
  createCertificate,
  createSelfSignedCertificate,
  generateKeyPair,
  parseCertificatePem,
  unwrap,
} from 'micro509';

// Create a CA
const ca = await createSelfSignedCertificate({
  subject: { commonName: 'My CA' },
  validity: { days: 3650 },
  extensions: {
    basicConstraints: { ca: true },
    keyUsage: ['keyCertSign', 'cRLSign'],
  },
});

// Generate a key pair for the leaf certificate
const leafKeyPair = await generateKeyPair({
  kind: 'ecdsa',
  curve: 'P-256',
});

// Issue a leaf certificate
const leaf = await createCertificate({
  subject: { commonName: 'leaf.example.com' },
  validity: { days: 90 },
  publicKey: leafKeyPair.publicKey,
  signerPrivateKey: ca.keyPair.privateKey,
  issuerCertificate: ca.certificate.pem,
  extensions: {
    keyUsage: ['digitalSignature'],
    subjectAltNames: [{ type: 'dns', value: 'leaf.example.com' }],
    critical: { subjectAltNames: true },
  },
});

const parsed = unwrap(parseCertificatePem(leaf.pem));
console.log(`\
leaf:    ${parsed.subject.values.commonName}
issuer:  ${parsed.issuer.values.commonName}
serial:  ${parsed.serialNumberHex}
expires: ${parsed.notAfter.toISOString()}
sig:     ${parsed.signatureAlgorithmName}`);
```

</LiveCode>

## Create a CSR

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

## Parse a certificate

<LiveCode>

```ts
import {
  createSelfSignedCertificate,
  distinguishedNameToString,
  parseCertificatePem,
  subjectAltNameToString,
  unwrap,
} from 'micro509';

// Build a certificate inline, then parse it back
const { certificate } = await createSelfSignedCertificate({
  subject: {
    commonName: 'example.com',
    organization: 'Acme',
    country: 'US',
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

const parsed = unwrap(parseCertificatePem(certificate.pem));

// Typed metadata: RFC 4514 DN rendering, the random
// serial, the embedded subject key identifier, and the
// raw extension list with criticality
const sans = (parsed.subjectAltNames ?? []).map((name) =>
  subjectAltNameToString(name, { prefix: true }),
);
const days = Math.round(
  (parsed.notAfter.getTime() - parsed.notBefore.getTime()) / 86_400_000,
);
console.log(`\
subject:    ${distinguishedNameToString(parsed.subject)}
serial:     ${parsed.serialNumberHex}
public key: ${parsed.publicKeyAlgorithmName}, SKI ${parsed.subjectKeyIdentifier}
signature:  ${parsed.signatureAlgorithmName}
validity:   ${days} days from ${parsed.notBefore.toISOString().slice(0, 10)}
key usage:  ${parsed.keyUsage?.flags.join(', ')}
SANs:       ${sans.join(', ')}
extensions: ${parsed.extensions
  .map((ext) => `${ext.oid}${ext.critical ? ' (critical)' : ''}`)
  .join(', ')}`);
```

</LiveCode>

## Extract FOWL alternate certificates

A FOWL certificate can carry several issuer signatures for the same subject
and public key. The `extractAlternateCertificates` API in
`micro509/experimental` implements extraction for
[the individual Internet-Draft, revision 03](https://www.ietf.org/archive/id/draft-davidben-lamps-turducken-certs-03.html#section-5).
The wire identifiers may change in later drafts.

This [published example](https://github.com/davidben/turducken-certs/tree/8e6dc80011170ea3a94558528bd07daabbe5055c/test-vectors/cases/basic-mldsa44)
carries an ECDSA outer signature and an ML-DSA-44 alternate signature. You
can reconstruct the alternate even when the runtime cannot verify ML-DSA.
See the [IETF test vector notice](https://github.com/kjanat/micro509/blob/master/test/fixtures/fowl/README.md#ietf-test-vector-notice).

<LiveCode data-output="deterministic">

```ts
import { extractAlternateCertificates } from 'micro509/experimental';
import { unwrap } from 'micro509/result';
import { parseCertificatePem } from 'micro509/x509';

const response = await fetch(
  new URL('../fixtures/fowl-03.pem', import.meta.url),
);
if (!response.ok) throw new Error('Could not read the FOWL certificate');
const outer = unwrap(parseCertificatePem(await response.text()));
const alternates = unwrap(extractAlternateCertificates(outer));

for (const cert of [outer, ...alternates]) {
  console.log(
    cert.issuer.values.commonName,
    cert.serialNumberHex,
    cert.signatureAlgorithmOid,
  );
}
```

</LiveCode>

The extractor accepts a parsed certificate or its DER bytes. It reparses the
received DER with the ordinary certificate parser. This includes known issuer
extensions, even those only copied into the binding. It reads the final
embedded SCT list, copies shared DER fields and appends a non-critical binding
to the replaced outer fields. Results are **unverified** and follow SCT order.
Ordinary parsing and `verifyCertificateChain` never select another certificate.

Keep `outer.der` for uses tied to the received bytes. To try another target,
pass its own `der` as the leaf to [chain verification](./verification.md).
Apply issuer restrictions, identity checks, revocation checks and authorization
to that target. An alternate issuer signature leaves the subject key unchanged.

- A missing or non-final SCT list yields an empty array. Malformed outer DER
  or broken SCT list framing returns `malformed`. For an eligible outer certificate,
  framing is checked across the entire list before candidate limits or decoding.
  The extractor skips individual
  malformed or forbidden entries. If decoding any entry hits an implementation
  limit or an unsupported encoding, the entire call fails with `limit_exceeded`
  or `unsupported`, even within the configured budgets.
- By default, the extractor rejects changes to the nine subject-related
  extensions listed in §4.1 on either side of the binding. To add restrictions,
  extend `FOWL_FORBIDDEN_ISSUER_EXTENSION_OIDS` in `forbiddenIssuerExtensionOids`.
  Unrecognized extensions remain available for independent validation.
- `maxCandidates` defaults to 8 attempted draft entries, including malformed ones.
  `maxBytes` defaults to 1 MiB across the received DER and all reconstructed DER,
  including rejected reconstructions. This counts encoded sizes, not heap usage
  or parser copies. The extractor checks the size before assembling each
  alternate. Exceeding either limit returns
  `limit_exceeded` without partial results. Budget subsequent path searches
  across all candidates separately.

## Parse a certificate bundle

`parseCertificateChainPem` decodes a PEM bundle (a leaf plus its
intermediates, a trust store dump) into parsed certificates, skipping
non-CERTIFICATE blocks such as private keys. Combined with
`compareDistinguishedNames`, that is enough to reconstruct who issued whom
from a bundle in any order. When input arrives as "whatever the caller had",
`parseCertificateFromSource` accepts PEM text, DER bytes, or an
already-parsed certificate and returns the parsed form, throwing on
malformed input.

<LiveCode>

```ts
import {
  compareDistinguishedNames,
  createCertificate,
  createSelfSignedCertificate,
  generateKeyPair,
  parseCertificateChainPem,
  parseCertificateFromSource,
  unwrap,
} from 'micro509';

const ca = await createSelfSignedCertificate({
  subject: {
    commonName: 'Bundle Root CA',
    organization: 'Acme',
  },
  extensions: {
    basicConstraints: { ca: true },
    keyUsage: ['keyCertSign'],
  },
});
const leafKeys = await generateKeyPair();
const leaf = await createCertificate({
  issuer: {
    commonName: 'Bundle Root CA',
    organization: 'Acme',
  },
  subject: { commonName: 'bundle.example' },
  publicKey: leafKeys.publicKey,
  signerPrivateKey: ca.keyPair.privateKey,
  issuerCertificate: ca.certificate.pem,
});

// A typical fullchain dump: certificates in whatever
// order, with a stray private key between them
const bundle = [
  leaf.pem,
  await ca.keyPair.exportPkcs8Pem(),
  ca.certificate.pem,
].join('\n');

const chain = unwrap(parseCertificateChainPem(bundle));
console.log(`${chain.length} certificates parsed, key block skipped`);

// Sort out who is who: CA flags, then issuer -> subject
// links by RFC 5280 semantic DN comparison
for (const cert of chain) {
  const role = cert.basicConstraints?.ca === true ? 'CA  ' : 'leaf';
  const issuer = chain.find((candidate) =>
    compareDistinguishedNames(cert.issuer, candidate.subject),
  );
  const signer =
    issuer === cert
      ? 'self-signed'
      : `issued by ${issuer?.subject.values.commonName}`;
  console.log(
    `${role} ${(cert.subject.values.commonName ?? '?').padEnd(16)} ${signer}, serial ${cert.serialNumberHex}`,
  );
}

// PEM, DER, or already-parsed: one normalizer
const fromDer = parseCertificateFromSource(leaf.der);
console.log(
  `DER  ${(fromDer.subject.values.commonName ?? '?').padEnd(16)} same certificate: ${
    fromDer.serialNumberHex === chain[0]?.serialNumberHex
  }`,
);
```

</LiveCode>

## Get the subject public key

A parsed certificate (or CSR) exposes its SubjectPublicKeyInfo as raw DER plus
algorithm OIDs. `getSubjectPublicKey` turns that into a usable WebCrypto
`CryptoKey` directly — the algorithm, and for EC keys the curve, is inferred
from the SPKI itself, so there is no OID mapping to hand-roll. The returned
key is extractable with `verify` usage by default. Import RSA-OAEP explicitly
for `encrypt` usage.

<LiveCode>

```ts
import {
  createSelfSignedCertificate,
  distinguishedNameToString,
  exportSpkiPem,
  getSubjectPublicKey,
  parseCertificatePem,
  unwrap,
} from 'micro509';

const { certificate } = await createSelfSignedCertificate({
  subject: {
    commonName: 'spki.example',
    organization: 'Acme',
  },
});

const parsed = unwrap(parseCertificatePem(certificate.pem));

// Algorithm and curve are inferred from the certificate's own SPKI
const publicKey = unwrap(await getSubjectPublicKey(parsed));

console.log(`\
subject:  ${distinguishedNameToString(parsed.subject)}
serial:   ${parsed.serialNumberHex}
inferred: ${parsed.publicKeyAlgorithmName} -> ${JSON.stringify(publicKey.algorithm)}
usages:   ${publicKey.usages.join(', ')}, extractable ${publicKey.extractable}`);
console.log(await exportSpkiPem(publicKey));
```

</LiveCode>

## Fingerprint a certificate

The certificate fingerprint is a hash over the DER encoding — the identifier
`openssl x509 -fingerprint` and every TLS UI display. `certificateFingerprint`
accepts a PEM string, DER bytes, or an already-parsed certificate and returns
the digest as raw `bytes`, lowercase `hex`, and uppercase colon-separated
`colonHex` (the openssl form). It defaults to SHA-256; pass `'SHA-1'`,
`'SHA-384'`, or `'SHA-512'` for legacy interop.

<LiveCode>

```ts
import { certificateFingerprint, createSelfSignedCertificate } from 'micro509';

const { certificate } = await createSelfSignedCertificate({
  subject: { commonName: 'fingerprint.example' },
});

const sha256 = await certificateFingerprint(certificate.pem);
const sha1 = await certificateFingerprint(certificate.der, 'SHA-1');

console.log(`\
SHA-256: ${sha256.colonHex}
hex:     ${sha256.hex}
SHA-1:   ${sha1.colonHex}`);
```

</LiveCode>

## Match a certificate to a private key

Use `certificateMatchesPrivateKey` for an exact comparison. It derives the
public half of an extractable private key and compares its exported SPKI DER
with the certificate's SPKI. It accepts PEM, DER or a parsed certificate.
A difference in the key or its encoded algorithm identifier returns `false`.
For example, a parameterized PSS SPKI differs from a generic RSA SPKI even
when they contain the same modulus and exponent.

<LiveCode>

```ts
import {
  certificateFingerprint,
  certificateMatchesPrivateKey,
  createSelfSignedCertificate,
  generateKeyPair,
} from 'micro509';

const { certificate, keyPair } = await createSelfSignedCertificate({
  subject: { commonName: 'match.example' },
  algorithm: { kind: 'ecdsa', curve: 'P-256' },
});

const { colonHex } = await certificateFingerprint(certificate.pem);
console.log(`certificate:  ${colonHex.slice(0, 47)}…`);

// The subject key of this self-signed certificate matches.
console.log(
  `own key:      ${await certificateMatchesPrivateKey(certificate.pem, keyPair.privateKey)}`,
);

// ...an unrelated key of the same type does not.
const impostor = await generateKeyPair({
  kind: 'ecdsa',
  curve: 'P-256',
});
console.log(
  `impostor key: ${await certificateMatchesPrivateKey(certificate.pem, impostor.privateKey)}`,
);
```

</LiveCode>

Use `matchCertificatePrivateKey` for the same comparison with typed failures.
Success carries `undefined`. A different algorithm identifier yields
`key_type_mismatch`, a different key under the same algorithm yields
`key_mismatch`. These are the only two failures that make
`certificateMatchesPrivateKey` return `false`. Other failures throw a
`ResultError` with the same code as the typed comparison.

- `key_not_extractable` means the private key cannot be exported. Use the
  [operational check below](#check-a-non-extractable-private-key).
- `key_unsuitable` means the handle has the wrong role. `unsupported_algorithm`
  means the algorithm has no supported public-key derivation.
- `provider_failure` means WebCrypto could not complete the comparison. The
  key can still be valid.

Certificate decoding errors also have [typed codes](../reference/errors.md#matchcertificateprivatekeyerrorcode).

<LiveCode>

```ts
import {
  certificateFingerprint,
  generateKeyPair,
  matchCertificatePrivateKey,
  createSelfSignedCertificate,
} from 'micro509';

const { certificate } = await createSelfSignedCertificate({
  subject: { commonName: 'reason.example' },
  algorithm: { kind: 'ecdsa', curve: 'P-256' },
});

// A key of the wrong algorithm reports why, without throwing.
const rsa = await generateKeyPair({
  kind: 'rsa',
  modulusLength: 2048,
});
const result = await matchCertificatePrivateKey(
  certificate.pem,
  rsa.privateKey,
);
const { hex } = await certificateFingerprint(certificate.pem);
console.log(
  result.ok ? 'match' : result.code,
  `(certificate ${hex.slice(0, 40)}…)`,
);
```

</LiveCode>

## Check a non-extractable private key

Import the certificate's public key with `getSubjectPublicKey`, then use
`verifyKeyPair` to check a fresh challenge. This tests that the handles work
together. It does not compare encodings or establish trust in the certificate.
An ordinary RSA SPKI omits the scheme and hash. Supply the parameters bound
to the private key, independently of the issuer's signature algorithm.

<LiveCode>

```ts
import {
  certificateFingerprint,
  createSelfSignedCertificate,
  getSubjectPublicKey,
  parseCertificateDer,
  unwrap,
} from 'micro509';
import {
  importPrivateKeyPemOrThrow,
  verifyKeyPair,
  wrapKeyPair,
} from 'micro509/keys';

const algorithm = { kind: 'rsa', scheme: 'pss', hash: 'SHA-384' } as const;
const { certificate, keyPair } = await createSelfSignedCertificate({
  subject: { commonName: 'pair.example' },
  algorithm,
  signature: { kind: 'rsa-pss' },
});

// Simulate a key store that prevents later export of the private key.
const privatePem = await keyPair.exportPkcs8Pem();
const privateKey = await importPrivateKeyPemOrThrow(privatePem, algorithm, {
  extractable: false,
});

// The certificate carries the public key. Supply the same PSS binding.
const parsed = unwrap(parseCertificateDer(certificate.der));
const imported = await getSubjectPublicKey(parsed, algorithm);
const publicKey = unwrap(imported);

// Sign and verify a fresh challenge without exporting either handle.
const pairCheck = await verifyKeyPair(publicKey, privateKey);
unwrap(pairCheck);

// Wrapping adds export methods. The private key remains non-extractable.
const checkedPair = wrapKeyPair(publicKey, privateKey);
const fingerprint = await certificateFingerprint(certificate.der);
console.log('Checked certificate', fingerprint.colonHex);
console.log('Private key extractable', checkedPair.privateKey.extractable); // false
```

</LiveCode>

## Parse a CSR

<LiveCode>

```ts
import {
  createCertificateSigningRequest,
  generateKeyPair,
  parseCertificateSigningRequestPem,
  subjectAltNameToString,
  unwrap,
} from 'micro509';

// Build a CSR inline, then parse it back
const keyPair = await generateKeyPair({ kind: 'ed25519' });
const csr = await createCertificateSigningRequest({
  subject: { commonName: 'csr.example' },
  publicKey: keyPair.publicKey,
  signerPrivateKey: keyPair.privateKey,
  extensions: {
    subjectAltNames: [{ type: 'dns', value: 'csr.example' }],
  },
});

const parsed = unwrap(parseCertificateSigningRequestPem(csr.pem));
const sans = (parsed.subjectAltNames ?? []).map((name) =>
  subjectAltNameToString(name),
);
const body = csr.pem.trimEnd().split('\n').slice(1, -1).join('');
console.log(`\
subject:   ${parsed.subject.values.commonName}
sig algo:  ${parsed.signatureAlgorithmName}
SANs:      ${sans.join(', ')}
signature: …${body.slice(-44)}`);
```

</LiveCode>

For extensions micro509 has no typed field for, see
[Extensions](./extensions.md).
