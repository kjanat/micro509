---
outline: [2, 3]
---

# Revocation

The examples below build their own `ca`, `leaf`, CRL, and OCSP material
inline so each one runs on its own.

Revocation checking is opt-in. Pass CRLs or OCSP responses in the `revocation`
input to `verifyCertificateChain`. micro509 does not retrieve evidence from
certificate URLs or contact responders. Your application is responsible for
obtaining evidence and supplying it for evaluation. Omitting `revocation` skips
this step. Passing `revocation: {}` enables it with no evidence, so certificates
that need evidence receive an indeterminate status.

::: warning Revocation checking defaults to hard-fail
When chain-level revocation checking is enabled, `RevocationPolicy.mode`
defaults to `'hard-fail'`: certificates whose
revocation status is **indeterminate** (no applicable CRL/OCSP evidence,
expired evidence, untrusted signer) are **denied**. If availability matters
more than strictness — partial evidence is normal in your setup — opt out
explicitly with `policy: { mode: 'soft-fail' }`, which allows indeterminate
status and denies only on a confirmed `revoked` verdict.
:::

## CRL lifecycle

### Create a CRL

<LiveCode>

```ts
import {
  createSelfSignedCertificate,
  createCertificateRevocationList,
} from 'micro509';

const ca = await createSelfSignedCertificate({
  subject: { commonName: 'My CA' },
  extensions: {
    basicConstraints: { ca: true },
    keyUsage: ['keyCertSign', 'cRLSign'],
  },
});

const crl = await createCertificateRevocationList({
  issuer: { commonName: 'My CA' },
  signerPrivateKey: ca.keyPair.privateKey,
  issuerCertificate: ca.certificate.pem,
  crlNumber: 1,
  thisUpdate: new Date(),
  nextUpdate: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
  revokedCertificates: [
    {
      serialNumber: Uint8Array.of(0x01),
      revocationDate: new Date(),
      reasonCode: 'keyCompromise',
    },
  ],
});

console.log(crl.pem);
```

</LiveCode>

### CRL location and issuer identity

A URI in `distributionPoint.fullName` identifies where a CRL can be retrieved.
The separate `cRLIssuer` field identifies its signer. Under RFC 5280 §4.2.1.13,
that field may contain only the CRL issuer's `directoryName`, encoded exactly
as the CRL's issuer Name. A semantically equivalent name with different DER
encoding, or a list mixing a directory name with a URI, cannot authorize the CRL.

### Parse and validate a CRL

<LiveCode>

```ts
import { createSelfSignedCertificate } from 'micro509';
import {
  createCertificateRevocationList,
  isCertificateRevoked,
  validateCertificateRevocationList,
} from 'micro509/revocation';
import { toHex } from 'micro509/der';

const ca = await createSelfSignedCertificate({
  subject: { commonName: 'My CA' },
  extensions: {
    basicConstraints: { ca: true },
    keyUsage: ['keyCertSign', 'cRLSign'],
  },
});

const crl = await createCertificateRevocationList({
  issuer: { commonName: 'My CA' },
  signerPrivateKey: ca.keyPair.privateKey,
  issuerCertificate: ca.certificate.pem,
  crlNumber: 1,
  nextUpdate: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
  revokedCertificates: [
    {
      serialNumber: Uint8Array.of(0x01),
      reasonCode: 'keyCompromise',
    },
  ],
});

const validationResult = await validateCertificateRevocationList({
  crl: crl.pem,
  issuerCertificate: ca.certificate.pem,
});

if (!validationResult.ok) {
  console.log(`validation failed: ${validationResult.code}`);
} else {
  const parsed = validationResult.value;
  const entry = parsed.revokedCertificates[0];
  console.log('Signature algorithm', parsed.signatureAlgorithmName);
  console.log('CRL signature', toHex(parsed.signatureValue));
  console.log('Revoked serial', entry?.serialNumberHex);
  console.log('Reason', entry?.reasonCode);

  // Only serial 01 appears on this list.
  console.log('01 revoked', isCertificateRevoked('01', parsed));
  console.log('02 revoked', isCertificateRevoked('02', parsed));
}
```

</LiveCode>

[RFC 5280 §5.1.2.5][rfc5280-section-5.1.2.5] requires conforming CRL issuers to include `nextUpdate`, so
`createCertificateRevocationList` requires it. The builder also throws
`next_update_not_after_this_update` unless `nextUpdate` is at least one second
after `thisUpdate`. That ordering is a micro509 invariant, and [RFC 5280][rfc5280] and
X.509 do not specify it. [RFC 5280 §5.2][rfc5280-section-5.2] requires the Authority Key Identifier
and CRL Number extensions in every CRL, so `issuerCertificate` and `crlNumber` are required too.

[RFC 5280 §5.1.2.5][rfc5280-section-5.1.2.5] does not specify how a client handles a received CRL
without `nextUpdate`, and [§3.3][rfc5280-section-3.3] leaves the required recency of revocation data
to local policy. micro509 fails such a CRL with `stale_crl` unless you set a maximum age, which then
governs it.

Bound the age of `thisUpdate` with these options. A CRL older than the bound
fails with `stale_crl`, and the chain reports it as `crl_expired`. An entry
it lists for a certificate that has not expired still counts, as it does in a
CRL past its `nextUpdate`, unless its reason is `certificateHold`.

| Option                           | Where                                                                             |
| -------------------------------- | --------------------------------------------------------------------------------- |
| `maxAgeMs`                       | `validateCertificateRevocationList`, `checkCertificateRevocationAgainstCrl`       |
| `crlMaxAgeMs`                    | `checkCertificateRevocation`                                                      |
| `crlMaxAgeMs`                    | `policy` of `checkChainRevocation` and `verifyCertificateChain({ revocation })`   |
| `responderRevocationCrlMaxAgeMs` | `validateOcspResponse`, for the `responderRevocationCrls` of delegated responders |

A delegated CRL signer outside the chain needs CRLs from its issuer, or from an
authorized indirect CRL issuer, that cover every reason before its CRLs can
report a certificate `good`, unless it carries `noRevAvail` or
`id-pkix-ocsp-nocheck`. Every CA on its path outside the chain needs the same. A CRL the signer signed covers
the signer itself only when its cRLDistributionPoints names it as cRLIssuer;
`policy.crlSignerSelfEvidence: 'any'` accepts any such CRL. The
chain-level `crlMaxAgeMs` also applies to CRLs for CRL signers and
delegated OCSP responders. In `checkCertificateRevocation`, the CRLs in
`evidence`, delta CRLs included, also serve as revocation evidence for delegated OCSP responders,
and `crlMaxAgeMs` and `unrecognizedReasonCode` apply to them. `clockSkewMs`, on the same input or on the chain
`policy`, widens the bound by the same amount and also applies to the
`thisUpdate` and `nextUpdate` checks.

### Unrecognized reason codes

[RFC 5280 §5.3.1][rfc5280-section-5.3.1] lists CRLReason values 0 to 10, with 7 unused, and X.509
adds `weakAlgorithmOrKey (11)`. Neither says what a relying party does with a
code outside its list. Parsing keeps such a code as
`{ type: 'unrecognized', code }`, and the `unrecognizedReasonCode` option picks
the treatment of evidence that revokes a certificate with it.

| Value                 | Effect                                                                                                                                 |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `'revoked'` (default) | The certificate is revoked, and the code is reported                                                                                   |
| `'reject'`            | The evidence cannot settle the status and fails with `reason_code_unrecognized`. Other evidence then cannot settle it as `good` either |

| Option                                      | Where                                                                             |
| ------------------------------------------- | --------------------------------------------------------------------------------- |
| `unrecognizedReasonCode`                    | `checkCertificateRevocationAgainstCrl`, `checkCertificateRevocation`              |
| `unrecognizedReasonCode`                    | `policy` of `checkChainRevocation` and `verifyCertificateChain({ revocation })`   |
| `responderRevocationUnrecognizedReasonCode` | `validateOcspResponse`, for the `responderRevocationCrls` of delegated responders |

The chain reports a rejected code as `crl_reason_code_unrecognized` or
`ocsp_reason_code_unrecognized`. A CRL signer listed with a rejected code makes
the CRLs it signs unusable, reported as `crl_signer_indeterminate`. A delegated
OCSP responder listed with one fails `validateOcspResponse` with
`responder_revocation_unknown`, even when another CRL reports the responder
good. Codes are `bigint`, so a code of any length is kept exactly.

A CRL whose entry marks its cRLReason critical and holds an unrecognized code
is malformed, since [RFC 5280 Appendix B][rfc5280-appendix-B] requires rejecting a critical
extension with values the implementation does not recognize.

### Delta CRL attempt limits

Delta CRLs for one complete CRL are read newest first. At most four are checked
per complete CRL and signer, and 32 per `checkChainRevocation`,
`checkCertificateRevocation` or `validateOcspResponse` call. When those limits
leave a delta CRL unread, the status is indeterminate with
`delta_crl_retry_limit_exceeded`, unless the complete CRL holds a revocation
no delta CRL can remove. `mode` then decides: hard-fail denies and soft-fail
allows. Anyone who can add CRLs to the evidence, forged ones included, can
push a certificate into this state.

The `unreadSupersededDeltaCrls` option sets how an unread delta CRL counts
when a delta CRL already read supersedes it by both `thisUpdate` and CRL
number.

| Value                       | Effect                                                                                                                                                        |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `'indeterminate'` (default) | Every unread delta CRL counts                                                                                                                                 |
| `'ignore'`                  | After `good`, one the delta CRL settling it supersedes does not count; otherwise one past its `nextUpdate`, without one, or over the age bound does not count |

Under `'ignore'`, a permanent revocation that only an older unread delta CRL
lists goes unseen, since [RFC 5280 §5.3.1][rfc5280-section-5.3.1] and [§3.3][rfc5280-section-3.3] expect every
later CRL to keep listing it.

| Option                                         | Where                                                                             |
| ---------------------------------------------- | --------------------------------------------------------------------------------- |
| `unreadSupersededDeltaCrls`                    | `checkCertificateRevocation`                                                      |
| `unreadSupersededDeltaCrls`                    | `policy` of `checkChainRevocation` and `verifyCertificateChain({ revocation })`   |
| `responderRevocationUnreadSupersededDeltaCrls` | `validateOcspResponse`, for the `responderRevocationCrls` of delegated responders |

## OCSP

### Build a request

<LiveCode>

```ts
import {
  createCertificate,
  createSelfSignedCertificate,
  generateKeyPair,
} from 'micro509';
import {
  createOcspRequest,
  parseOcspRequestDerOrThrow,
} from 'micro509/revocation';

const ca = await createSelfSignedCertificate({
  subject: { commonName: 'Demo CA' },
  extensions: {
    basicConstraints: { ca: true },
    keyUsage: ['keyCertSign', 'cRLSign'],
  },
});

const leafKeys = await generateKeyPair();
const leaf = await createCertificate({
  issuer: { commonName: 'Demo CA' },
  subject: { commonName: 'app.example.com' },
  publicKey: leafKeys.publicKey,
  signerPrivateKey: ca.keyPair.privateKey,
  issuerCertificate: ca.certificate.pem,
});

const request = await createOcspRequest({
  requests: [
    {
      certificate: leaf.pem,
      issuerCertificate: ca.certificate.pem,
    },
  ],
});

// Parse it back to see the CertID the responder will look up
const certId = parseOcspRequestDerOrThrow(request.der).requests[0];
console.log('Serial number', certId?.serialNumberHex);
console.log('CertID hash algorithm', certId?.hashAlgorithmName);
console.log('Issuer key hash', certId?.issuerKeyHashHex);
console.log(request.pem);
```

</LiveCode>

### Parse and validate a response

<LiveCode>

```ts
import {
  createCertificate,
  createSelfSignedCertificate,
  generateKeyPair,
} from 'micro509';
import {
  createOcspRequest,
  createOcspResponse,
  parseOcspResponseDerOrThrow,
  validateOcspResponse,
} from 'micro509/revocation';

const ca = await createSelfSignedCertificate({
  subject: { commonName: 'Demo CA' },
  extensions: {
    basicConstraints: { ca: true },
    keyUsage: ['keyCertSign', 'cRLSign'],
  },
});

const leafKeys = await generateKeyPair();
const leaf = await createCertificate({
  issuer: { commonName: 'Demo CA' },
  subject: { commonName: 'app.example.com' },
  publicKey: leafKeys.publicKey,
  signerPrivateKey: ca.keyPair.privateKey,
  issuerCertificate: ca.certificate.pem,
});

const nonce = crypto.getRandomValues(new Uint8Array(16));
const nonceHex = Array.from(nonce, (byte) =>
  byte.toString(16).padStart(2, '0'),
).join('');
const request = await createOcspRequest({
  nonce,
  requests: [
    {
      certificate: leaf.pem,
      issuerCertificate: ca.certificate.pem,
    },
  ],
});

// Responder signs an OCSP response for the leaf
const ocsp = await createOcspResponse({
  signerPrivateKey: ca.keyPair.privateKey,
  signerCertificate: ca.certificate.pem,
  nonce,
  responses: [
    {
      certificate: leaf.pem,
      issuerCertificate: ca.certificate.pem,
      certStatus: 'good',
    },
  ],
});

const response = parseOcspResponseDerOrThrow(ocsp.der);

// Verifies the signature, binds and authorizes the
// responder against the issuer, matches the nonce and
// every requested CertID, and checks freshness
const result = await validateOcspResponse({
  response,
  request: request.der,
  issuerCertificate: ca.certificate.pem,
});

if (result.ok) {
  const entry = result.value.responses?.[0];
  const responder = response.responderId;
  console.log('Response status', response.responseStatus);
  console.log('Certificate status', entry?.certStatus);
  console.log('Serial number', entry?.certId.serialNumberHex);
  console.log('CertID hash algorithm', entry?.certId.hashAlgorithmName);
  if (responder?.type === 'byKeyHash') {
    console.log('Responder key hash', responder.keyHashHex);
  }
  console.log('Verified signature', response.signatureAlgorithmName);
  console.log('Nonce echoed', response.nonce === nonceHex);
  console.log('This update', entry?.thisUpdate.toISOString());
  console.log('Next update', entry?.nextUpdate?.toISOString() ?? 'omitted');
  console.log('Produced at', response.producedAt?.toISOString());
} else {
  console.log('Invalid response', result.code);
}
```

</LiveCode>

### Require nextUpdate (RFC 9919)

[RFC 6960 §4.2.2.1][rfc6960-section-4.2.2.1] lets a response omit `nextUpdate`, meaning newer information
is always available, and `validateOcspResponse` accepts such a response by
default. [RFC 9919][rfc9919] is a profile for lightweight, high-volume environments, and
its [§5][rfc9919-section-5] requires a client that follows it to reject a response without
`nextUpdate`. Opt in with `profile: 'rfc9919'` on `validateOcspResponse`, or
`ocspProfile: 'rfc9919'` on `checkCertificateRevocation` and the chain-level
revocation `policy`. `validateOcspResponse` then fails with
`next_update_missing`, `checkCertificateRevocation` reports
`next_update_missing` as the indeterminate reason, and the chain reports
`ocsp_next_update_missing`.

```ts
const result = await validateOcspResponse({
  response,
  issuerCertificate: ca.certificate.pem,
  profile: 'rfc9919',
});
```

## Orchestrated revocation check

`checkCertificateRevocation` accepts a certificate, its issuer, and an array of
CRL or OCSP evidence. Use `unwrap(result).status` to decide what to do:

| Status          | Meaning                                                                                             |
| --------------- | --------------------------------------------------------------------------------------------------- |
| `good`          | Applicable evidence reports the certificate as not revoked.                                         |
| `revoked`       | Evidence identifies the certificate as revoked. Inspect the revocation time and reason.             |
| `indeterminate` | The supplied evidence cannot establish a status. Inspect the reason before deciding how to proceed. |
| `skipped`       | The certificate carries `noRevAvail`, so no evidence was consulted (RFC 9608 §4).                   |

This API represents unusable evidence as an `indeterminate` status inside an
`ok` result. An `ok` result alone does not mean the certificate is good. Chain verification applies your revocation policy to that
status. The example below creates both a CRL and an OCSP response that report
the leaf as revoked.

<details>
<summary>Generate a certificate and evaluate CRL and OCSP evidence</summary>

<LiveCode>

```ts
import {
  createCertificate,
  createSelfSignedCertificate,
  generateKeyPair,
  parseCertificatePem,
  unwrap,
} from 'micro509';
import {
  checkCertificateRevocation,
  createCertificateRevocationList,
  createOcspResponse,
  revocationReasonFromCode,
} from 'micro509/revocation';

const ca = await createSelfSignedCertificate({
  subject: { commonName: 'Demo CA' },
  extensions: {
    basicConstraints: { ca: true },
    keyUsage: ['keyCertSign', 'cRLSign'],
  },
});

const leafKeys = await generateKeyPair();
const leaf = await createCertificate({
  issuer: { commonName: 'Demo CA' },
  subject: { commonName: 'app.example.com' },
  publicKey: leafKeys.publicKey,
  signerPrivateKey: ca.keyPair.privateKey,
  issuerCertificate: ca.certificate.pem,
});

// Leaf serial as bytes for the CRL entry
const parsedLeaf = unwrap(parseCertificatePem(leaf.pem));
const serialHex = parsedLeaf.serialNumberHex;
const leafSerial = Uint8Array.from(serialHex.match(/.{2}/g) ?? [], (byte) =>
  parseInt(byte, 16),
);

// CRL evidence that revokes the leaf
const crl = await createCertificateRevocationList({
  issuer: { commonName: 'Demo CA' },
  signerPrivateKey: ca.keyPair.privateKey,
  issuerCertificate: ca.certificate.pem,
  crlNumber: 1,
  nextUpdate: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
  revokedCertificates: [
    {
      serialNumber: leafSerial,
      revocationDate: new Date(),
      reasonCode: 'keyCompromise',
    },
  ],
});

// OCSP evidence that also reports revoked
const ocsp = await createOcspResponse({
  signerPrivateKey: ca.keyPair.privateKey,
  signerCertificate: ca.certificate.pem,
  responses: [
    {
      certificate: leaf.pem,
      issuerCertificate: ca.certificate.pem,
      certStatus: 'revoked',
      revokedAt: new Date(),
      revocationReasonCode: 1,
    },
  ],
});

const result = await checkCertificateRevocation({
  certificate: leaf.pem,
  issuerCertificate: ca.certificate.pem,
  evidence: [
    { kind: 'crl', crl: crl.pem },
    { kind: 'ocsp', response: ocsp.der },
  ],
});

// Evidence failures are represented by an indeterminate status.
const status = unwrap(result);
if (status.status === 'revoked') {
  // CRLs carry a reason name. Convert the OCSP reason number to the same name.
  const reason =
    status.revocationReason ??
    revocationReasonFromCode(status.revocationReasonCode);
  console.log('Revoked serial', serialHex);
  console.log('Revoked at', status.revokedAt?.toISOString());
  console.log('Reason', reason);
} else {
  console.log('Status', status.status);
}
```

</LiveCode>

</details>

## Chain-level revocation

`checkChainRevocation()` evaluates CRL **and** OCSP evidence for every
certificate in a validated chain (the trust anchor is never checked). When the
path ends below a bare trust anchor, pass it as `trustAnchor`: the last
certificate of the chain is then checked too, and the anchor's key signs its
CRLs and OCSP responses or certifies their signers.
`verifyCertificateChain()` does this for a path it builds to a bare anchor. Each
OCSP response is fully validated — signature, responder binding and
authorization, freshness — before its verdict is trusted, and a validated
`revoked` verdict from either evidence kind always wins, regardless of
`policy.prefer`.

When both sources yield a validated `good` verdict, `policy.prefer` decides
which one is reported: the default `'best-available'` picks the source with
the fresher evidence (later `thisUpdate`, ties favoring OCSP), while `'ocsp'`
and `'crl'` pin the reported source unconditionally. The winning evidence's
timestamp is reported as `source.thisUpdate` on each certificate's status,
so callers can enforce their own maximum evidence age.

The same inputs are available on `verifyCertificateChain()` via the
`revocation` option:

<LiveCode>

```ts
import {
  createCertificate,
  createOcspResponse,
  createSelfSignedCertificate,
  generateKeyPair,
  verifyCertificateChain,
} from 'micro509';

const ca = await createSelfSignedCertificate({
  subject: { commonName: 'Demo CA' },
  extensions: {
    basicConstraints: { ca: true },
    keyUsage: ['keyCertSign', 'cRLSign'],
  },
});

const leafKeys = await generateKeyPair();
const leaf = await createCertificate({
  issuer: { commonName: 'Demo CA' },
  subject: { commonName: 'app.example.com' },
  publicKey: leafKeys.publicKey,
  signerPrivateKey: ca.keyPair.privateKey,
  issuerCertificate: ca.certificate.pem,
});

const ocsp = await createOcspResponse({
  signerPrivateKey: ca.keyPair.privateKey,
  signerCertificate: ca.certificate.pem,
  responses: [
    {
      certificate: leaf.pem,
      issuerCertificate: ca.certificate.pem,
      certStatus: 'good',
      thisUpdate: new Date(Date.now() - 60_000),
      nextUpdate: new Date(Date.now() + 3_600_000),
    },
  ],
});

const result = await verifyCertificateChain({
  leaf: leaf.pem,
  roots: [ca.certificate.pem],
  revocation: {
    // hard-fail is the default: indeterminate status ⇒ verification fails
    ocspResponses: [ocsp.der],
  },
});

if (result.ok) {
  const parsedLeaf = result.value.leaf;
  console.log('Verified leaf', parsedLeaf.subject.values.commonName);
  console.log('Serial number', parsedLeaf.serialNumberHex);
  console.log('Chain length', result.value.chain.length);
} else {
  console.log('Verification failed', result.code);
}
```

</LiveCode>

[rfc5280]: https://www.rfc-editor.org/rfc/rfc5280.html
[rfc5280-section-3.3]: https://www.rfc-editor.org/rfc/rfc5280.html#section-3.3
[rfc5280-section-5.1.2.5]: https://www.rfc-editor.org/rfc/rfc5280.html#section-5.1.2.5
[rfc5280-section-5.2]: https://www.rfc-editor.org/rfc/rfc5280.html#section-5.2
[rfc5280-section-5.3.1]: https://www.rfc-editor.org/rfc/rfc5280.html#section-5.3.1
[rfc5280-appendix-B]: https://www.rfc-editor.org/rfc/rfc5280.html#appendix-B
[rfc6960-section-4.2.2.1]: https://www.rfc-editor.org/rfc/rfc6960.html#section-4.2.2.1
[rfc9919]: https://www.rfc-editor.org/rfc/rfc9919.html
[rfc9919-section-5]: https://www.rfc-editor.org/rfc/rfc9919.html#section-5
