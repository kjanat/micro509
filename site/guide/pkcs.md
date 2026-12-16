---
outline: [2, 3]
---

# PKCS

## CMS verification policy

`verifyPkcs7SignedData` defaults to the `id-data` content type
(`1.2.840.113549.1.7.1`) and requires signed attributes on every signer.
Pass the protocol's expected OID through `expectedContentTypeOid` when it uses
another content type. Choose this value from application configuration, not
from the received envelope.

`signedAttributes` accepts `'required'` (default), `'allowed'`, or `'forbidden'`.
The last two modes support legacy `id-data` protocols using bare signatures.
For non-`id-data`, attributes are mandatory under RFC 5652 §5.3 regardless of
this option. Policy is checked for all signers, including mixed envelopes,
for attached and detached content.

`content_type_mismatch`, `signed_attributes_required`, and
`signed_attributes_forbidden` identify policy failures separately from
`signature_invalid`. Invalid policy options return `invalid_options`.

When upgrading from 0.17.1, callers intentionally accepting bare `id-data`
signatures must opt into `'allowed'` or `'forbidden'`. The default builder
already generates signed attributes and needs no change.

This prevents interpreting a signed attribute SET as application content under
the default profile. It does not make cross-protocol key reuse safe: if the
same key also signs attacker-chosen bare content, an attacker may obtain a
signature over an attribute SET. Use protocol-specific keys and independently
validate signer trust, identity and authorization. Signature verification alone
does not establish those properties.

## PFX / PKCS#12

### Create a PFX bundle

<LiveCode>

```ts
import { createSelfSignedCertificate, unwrap } from 'micro509';
import { createPfx } from 'micro509/pkcs';

const ca = await createSelfSignedCertificate({
  subject: { commonName: 'Demo CA' },
  extensions: { basicConstraints: { ca: true } },
});
const cert = await createSelfSignedCertificate({
  subject: { commonName: 'leaf.example' },
});

// createPfx returns a typed result; unwrap once inputs are validated
const pfx = unwrap(
  await createPfx({
    certificates: [
      { certificate: cert.certificate.pem },
      { certificate: ca.certificate.pem },
    ],
    privateKeys: [{ privateKey: cert.keyPair.privateKey }],
    encryption: { password: 'secret' },
    mac: { password: 'secret' },
  }),
);

console.log(`\
der bytes:  ${pfx.der.length}
base64 len: ${pfx.base64.length}`);

console.log(pfx.pem);
```

</LiveCode>

### Parse a PFX bundle

<LiveCode>

```ts
import { createSelfSignedCertificate, unwrap } from 'micro509';
import { createPfx, parsePfxDer } from 'micro509/pkcs';

// Build a PFX inline to parse back
const cert = await createSelfSignedCertificate({
  subject: { commonName: 'leaf.example' },
});
const pfx = unwrap(
  await createPfx({
    certificates: [{ certificate: cert.certificate.pem }],
    privateKeys: [{ privateKey: cert.keyPair.privateKey }],
    encryption: { password: 'secret' },
    mac: { password: 'secret' },
  }),
);

const result = await parsePfxDer(pfx.der, {
  password: 'secret',
});

if (result.ok) {
  const { certificates, privateKeys, bags, macData } = result.value;
  const leafCert = certificates[0];
  console.log(`\
bags:    ${bags.map((bag) => bag.kind).join(', ')}
subject: ${leafCert?.subject.values.commonName}, serial ${leafCert?.serialNumberHex}
key:     ${privateKeys[0]?.length} bytes of PKCS#8 DER
MAC:     ${macData?.verification} (${macData?.digestAlgorithmName})`);
} else {
  console.log(`parse failed: ${result.error.code}`);
}
```

</LiveCode>

`parsePfxDer` accepts BER for the PFX, the AuthenticatedSafe and each
SafeContents, as [RFC 7292 §4][rfc7292-section-4] allows, and verifies the MAC over the
AuthenticatedSafe octets as received. Certificates and private keys inside the
bags must be DER.

If WebCrypto fails while deriving the PBES2 key or decrypting a bag,
`parsePfxDer` and `parsePfxPem` report `provider_failure`. Treat the password
as unverified. A rejected CBC padding check can mean a wrong password or
corrupt ciphertext and gives `invalid_password`.

Both the MAC and the PBES2 key bags carry their own KDF iteration counts, and
parsing refuses a count above its ceiling with `kdf_iterations_exceeded`. The
PBES2 bags share one budget of 2,000,000 PBKDF2 rounds per file, matching
encrypted PKCS#8. The [RFC 7292][rfc7292] MAC allows 100,000. [RFC 7292 Appendix B][rfc7292-appendix-B] derives
its key with one hash call per round, and each call is a separate WebCrypto
digest, while PBKDF2 runs natively inside WebCrypto. A PBMAC1 MAC allows
2,000,000 PBKDF2 rounds. `maxKdfIterations` in the options overrides each
ceiling.

`parsePkcs12MacData` without a password derives no key. It does not apply
`maxKdfIterations`, and it returns `verification: 'unchecked'` for any [RFC 7292][rfc7292]
MAC count from 1 to `Number.MAX_SAFE_INTEGER` and any PBMAC1 count from 1
to 4294967295. A PBKDF2 count above 4294967295, the most WebCrypto's PBKDF2
accepts, fails as `malformed` in a PBES2 bag or a PBMAC1 MAC, with or without a
password.

### MAC algorithms

The default MAC is the [RFC 7292][rfc7292] MAC with SHA-256, keyed by the PKCS#12 KDF. Its
password must be a BMPString, so a password with a UTF-16 surrogate (an emoji,
for example), U+FFFE or U+FFFF fails with `password_not_bmp_string`. Pass
`mac: { type: 'pbmac1', password }` to `createPfx` for an [RFC 9879][rfc9879] PBMAC1 MAC
instead. It uses PBKDF2-HMAC-SHA-256 with a 32-octet key and HMAC-SHA-256, and
encodes the password as UTF-8, so any well-formed string works. Parsing detects
the MAC type and reports it as `macData.type` (`'pkcs12-kdf'` or
`'pbmac1'`). PBMAC1 verification accepts HMAC-SHA-256, HMAC-SHA-384 and
HMAC-SHA-512 for both the PBKDF2 PRF and the MAC, requires `keyLength`, and
fails with `weak_mac_key_length` below 20 octets. Any other MAC returns
`unsupported_mac_algorithm`.

## PKCS#7 / CMS

### Create a certificate bag

<LiveCode>

```ts
import { createSelfSignedCertificate, unwrap } from 'micro509';
import { createPkcs7CertBag } from 'micro509/pkcs';

// Two real certificates to bundle
const a = await createSelfSignedCertificate({
  subject: { commonName: 'a.example' },
});
const b = await createSelfSignedCertificate({
  subject: { commonName: 'b.example' },
});

// createPkcs7CertBag returns a typed result; unwrap on the success path
const bag = unwrap(createPkcs7CertBag([a.certificate.pem, b.certificate.pem]));

console.log(`der bytes: ${bag.der.length}`);
console.log(bag.pem);
```

</LiveCode>

### Parse a certificate bag

<LiveCode>

```ts
import { createSelfSignedCertificate, unwrap } from 'micro509';
import { createPkcs7CertBag, parsePkcs7CertBagPem } from 'micro509/pkcs';

// Build a real cert bag inline
const a = await createSelfSignedCertificate({
  subject: { commonName: 'a.example' },
});
const b = await createSelfSignedCertificate({
  subject: { commonName: 'b.example' },
});
const bag = unwrap(createPkcs7CertBag([a.certificate.pem, b.certificate.pem]));

const result = parsePkcs7CertBagPem(bag.pem);

if (result.ok) {
  const certificates = result.value;
  console.log(`certs: ${certificates.length}`);
  for (const cert of certificates) {
    console.log(
      `${cert.subject.values.commonName}, serial ${cert.serialNumberHex}, ${cert.publicKeyAlgorithmName}`,
    );
  }
} else {
  console.log(`parse failed: ${result.error.code}`);
}
```

</LiveCode>

### Sign and verify content

<LiveCode>

```ts
import { createSelfSignedCertificate } from 'micro509';
import { createPkcs7SignedData, verifyPkcs7SignedData } from 'micro509/pkcs';

// A signer is a certificate + its matching private key
const signer = await createSelfSignedCertificate({
  subject: { commonName: 'signer.example' },
  extensions: { keyUsage: ['digitalSignature'] },
});

// Sign content -> attached CMS SignedData (RFC 5652)
const content = new TextEncoder().encode('hello');
const signed = await createPkcs7SignedData({
  content,
  signers: [
    {
      certificate: signer.certificate.pem,
      privateKey: signer.keyPair.privateKey,
    },
  ],
});

// Creation returns a typed result; verify on success
if (!signed.ok) {
  console.log(`sign failed: ${signed.error.code}`);
} else {
  const result = await verifyPkcs7SignedData(signed.value.pem);
  if (result.ok) {
    // result.signers pairs each SignerInfo with the
    // certificate that verified its signature
    const entry = result.signers[0];
    console.log(`\
verified:  true
signers:   ${result.signers.length}
signed by: ${entry?.certificate.subject.values.commonName}, serial ${entry?.certificate.serialNumberHex}
digest:    ${entry?.signerInfo.digestAlgorithmName}
signature: ${entry?.signerInfo.signatureAlgorithmName}, ${entry?.signerInfo.signatureHex.slice(0, 48)}…
der size:  ${signed.value.der.length} bytes`);
  } else {
    console.log(`verify: ${result.error.code}`);
  }
}
```

</LiveCode>

### Detached signatures

Pass `detached: true` to omit the content from the SignedData ([RFC 5652 §5.2][rfc5652-section-5.2]):
the signature still covers it via the `messageDigest` signed attribute, but
the verifier must supply the bytes externally. This is the shape git x509
commit signing and S/MIME detached signatures use — git stores only the CMS
blob in the commit header and provides the commit bytes at verification time.

<LiveCode>

```ts
import { createSelfSignedCertificate } from 'micro509';
import { createPkcs7SignedData, verifyPkcs7SignedData } from 'micro509/pkcs';

const signer = await createSelfSignedCertificate({
  subject: { commonName: 'detached.example' },
  extensions: { keyUsage: ['digitalSignature'] },
});

const content = new TextEncoder().encode('tree abc…');
const signed = await createPkcs7SignedData({
  content,
  detached: true,
  signers: [
    {
      certificate: signer.certificate.pem,
      privateKey: signer.keyPair.privateKey,
    },
  ],
});

if (!signed.ok) {
  console.log(`sign failed: ${signed.error.code}`);
} else {
  // Without the content, verification fails typed:
  const missing = await verifyPkcs7SignedData(signed.value.der);

  // Tampered content: digest check catches it
  const forged = await verifyPkcs7SignedData(signed.value.der, {
    content: new TextEncoder().encode('tree evil…'),
  });

  // The externally-held original bytes verify
  const result = await verifyPkcs7SignedData(signed.value.der, {
    content,
  });

  const info = result.ok ? result.value.signerInfos[0] : undefined;
  console.log(`\
blob size:   ${signed.value.der.length} bytes (no eContent)
no content:  ok=${missing.ok} (${missing.ok ? '' : missing.error.code})
forged:      ok=${forged.ok} (${forged.ok ? '' : forged.error.code})
original:    ok=${result.ok}
signature:   ${info?.signatureAlgorithmName}, ${info?.signatureHex.slice(0, 48)}…
digest:      ${info?.digestAlgorithmName}`);
}
```

</LiveCode>

When the SignedData embeds its own content (the attached default), the
embedded content is what gets verified and `options.content` is ignored.

## PEM utilities

<LiveCode>

```ts
import { createSelfSignedCertificate, unwrap } from 'micro509';
import {
  categorizePemBlocks,
  pemDecode,
  pemEncode,
  splitPemBlocks,
} from 'micro509/pem';

// A real certificate to feed the PEM helpers
const { certificate } = await createSelfSignedCertificate({
  subject: { commonName: 'pem.example' },
});
const pem = certificate.pem;

// Decode a single PEM block to DER (typed result)
const der = unwrap(pemDecode('CERTIFICATE', pem));

// Encode DER back to PEM
const pemEncoded = pemEncode('CERTIFICATE', der);

// Split a multi-block PEM file
const multiPem = `${pem}\n${pem}`;
const blocks = unwrap(splitPemBlocks(multiPem));

// Categorize blocks by type
const { certificates, certificateRequests, privateKeys } = unwrap(
  categorizePemBlocks(multiPem),
);

console.log(`\
der bytes:    ${der.length}
der tail:     ${[...der.slice(-8)].map((byte) => byte.toString(16).padStart(2, '0')).join(' ')}
round-trip:   ${pemEncoded === pem}
blocks:       ${blocks.map((block) => block.label).join(', ')}
certs:        ${certificates.length}
csrs:         ${certificateRequests.length}
private keys: ${privateKeys.length}`);
```

</LiveCode>

[rfc5652-section-5.2]: https://www.rfc-editor.org/rfc/rfc5652.html#section-5.2
[rfc7292]: https://www.rfc-editor.org/rfc/rfc7292.html
[rfc7292-appendix-B]: https://www.rfc-editor.org/rfc/rfc7292.html#appendix-B
[rfc7292-section-4]: https://www.rfc-editor.org/rfc/rfc7292.html#section-4
[rfc9879]: https://www.rfc-editor.org/rfc/rfc9879.html
