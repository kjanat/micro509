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

const { certificate, keyPair } = await createSelfSignedCertificate({
  subject: { commonName: 'leaf.example' },
});

// The key bag holds the private key for the bundled certificate.
// Encryption protects the key and the MAC authenticates the bundle.
const password = 'example password';
const result = await createPfx({
  certificates: [{ certificate: certificate.pem }],
  privateKeys: [{ privateKey: keyPair.privateKey }],
  encryption: { password },
  mac: { password },
});
const pfx = unwrap(result);

console.log('DER bytes', pfx.der.length);
console.log('Base64 characters', pfx.base64.length);
console.log(pfx.pem);
```

</LiveCode>

### Parse a PFX bundle

<LiveCode>

```ts
import { createSelfSignedCertificate, unwrap } from 'micro509';
import { createPfx, parsePfxDer } from 'micro509/pkcs';

const { certificate, keyPair } = await createSelfSignedCertificate({
  subject: { commonName: 'leaf.example' },
});
const password = 'example password';
const bundle = await createPfx({
  certificates: [{ certificate: certificate.pem }],
  privateKeys: [{ privateKey: keyPair.privateKey }],
  encryption: { password },
  mac: { password },
});
const pfx = unwrap(bundle);

// The password lets the parser verify the MAC and decrypt the key bag.
const parsed = await parsePfxDer(pfx.der, { password });
if (!parsed.ok) throw new Error(parsed.code);

const { certificates, privateKeys, bags, macData } = parsed.value;
console.log('Bag types', bags.map((bag) => bag.kind).join(', '));
console.log('Subject', certificates[0]?.subject.values.commonName);
console.log('Certificate serial', certificates[0]?.serialNumberHex);
console.log('Private keys', privateKeys.length);
console.log('MAC digest', macData?.digestAlgorithmName);
console.log('MAC verification', macData?.verification);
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

const first = await createSelfSignedCertificate({
  subject: { commonName: 'a.example' },
});
const second = await createSelfSignedCertificate({
  subject: { commonName: 'b.example' },
});

// A certificate bag carries certificates without the corresponding private keys.
const certificates = [first.certificate.pem, second.certificate.pem];
const bag = unwrap(createPkcs7CertBag(certificates));

console.log('DER bytes', bag.der.length);
console.log(bag.pem);
```

</LiveCode>

### Parse a certificate bag

<LiveCode>

```ts
import { createSelfSignedCertificate, unwrap } from 'micro509';
import { createPkcs7CertBag, parsePkcs7CertBagPem } from 'micro509/pkcs';

const first = await createSelfSignedCertificate({
  subject: { commonName: 'a.example' },
});
const second = await createSelfSignedCertificate({
  subject: { commonName: 'b.example' },
});
// A certificate bag carries certificates without the corresponding private keys.
const certificates = [first.certificate.pem, second.certificate.pem];
const bag = unwrap(createPkcs7CertBag(certificates));

const parsed = parsePkcs7CertBagPem(bag.pem);
if (!parsed.ok) throw new Error(parsed.code);

console.log('Certificate count', parsed.value.length);
for (const certificate of parsed.value) {
  console.log('Subject', certificate.subject.values.commonName);
  console.log('Serial number', certificate.serialNumberHex);
  console.log('Public key algorithm', certificate.publicKeyAlgorithmName);
}
```

</LiveCode>

### Sign and verify content

<LiveCode>

```ts
import { createSelfSignedCertificate } from 'micro509';
import { createPkcs7SignedData, verifyPkcs7SignedData } from 'micro509/pkcs';

const signer = await createSelfSignedCertificate({
  subject: { commonName: 'signer.example' },
  extensions: { keyUsage: ['digitalSignature'] },
});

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

if (!signed.ok) throw new Error(signed.code);

// Attached SignedData contains the original bytes, so verification only
// needs the envelope.
const verified = await verifyPkcs7SignedData(signed.value.pem);
if (!verified.ok) throw new Error(verified.code);

// Each SignerInfo is paired with the certificate that verified its signature.
for (const { certificate, signerInfo } of verified.signers) {
  console.log('Signer', certificate.subject.values.commonName);
  console.log('Digest', signerInfo.digestAlgorithmName);
  console.log('Signature algorithm', signerInfo.signatureAlgorithmName);
  console.log('Signature', signerInfo.signatureHex);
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

if (!signed.ok) throw new Error(signed.code);
const envelope = signed.value.der;

// A detached signature has no embedded content to verify.
const missing = await verifyPkcs7SignedData(envelope);
if (missing.ok || missing.code !== 'detached_content_required') {
  throw new Error('Expected detached_content_required');
}
console.log('No content', missing.code);

// Different bytes produce a different digest from the one the signer supplied.
const changed = await verifyPkcs7SignedData(envelope, {
  content: new TextEncoder().encode('tree def…'),
});
if (changed.ok || changed.code !== 'message_digest_mismatch') {
  throw new Error('Expected message_digest_mismatch');
}
console.log('Changed content', changed.code);

const original = await verifyPkcs7SignedData(envelope, { content });
if (!original.ok) throw new Error(original.code);
for (const signer of original.signers) {
  console.log('Verified signer', signer.certificate.subject.values.commonName);
  console.log('Detached signature', signer.signerInfo.signatureHex);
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

const { certificate, keyPair } = await createSelfSignedCertificate({
  subject: { commonName: 'pem.example' },
});

// The expected label identifies the block to decode.
const der = unwrap(pemDecode('CERTIFICATE', certificate.pem));
const encoded = pemEncode('CERTIFICATE', der);
console.log('Re-encoded certificate', encoded);
console.log('Certificate PEM matches', encoded === certificate.pem);

// Splitting preserves file order. Categorizing groups blocks by type.
const key = await keyPair.exportPkcs8Pem();
const bundle = certificate.pem + key;
const blocks = unwrap(splitPemBlocks(bundle));
for (const block of blocks) {
  console.log('Label', block.label);
}

const grouped = unwrap(categorizePemBlocks(bundle));
console.log('Certificates', grouped.certificates.length);
console.log('Private keys', grouped.privateKeys.length);
console.log('Certificate requests', grouped.certificateRequests.length);
```

</LiveCode>

[rfc5652-section-5.2]: https://www.rfc-editor.org/rfc/rfc5652.html#section-5.2
[rfc7292]: https://www.rfc-editor.org/rfc/rfc7292.html
[rfc7292-appendix-B]: https://www.rfc-editor.org/rfc/rfc7292.html#appendix-B
[rfc7292-section-4]: https://www.rfc-editor.org/rfc/rfc7292.html#section-4
[rfc9879]: https://www.rfc-editor.org/rfc/rfc9879.html
