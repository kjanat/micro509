# Verification

## What verification establishes

`parseCertificatePem` reads a certificate into typed fields.
`verifyCertificateChain` builds a path to a trust anchor and validates it using
the inputs below.

| Input             | Supply                |
| ----------------- | --------------------- |
| `leaf`            | Certificate to verify |
| `intermediates`   | Issuer certificates   |
| `roots`           | Trusted CAs           |
| `purpose`         | Intended use          |
| `serviceIdentity` | Expected identity     |
| `at`              | Validation time       |
| `revocation`      | Evidence and policy   |

Supply the issuers and roots yourself. The verifier neither fetches missing
issuers nor loads a system trust store. You can also supply bare `trustAnchors`.

Time defaults to now. Set `purpose` for a use such as `serverAuth` and
`serviceIdentity` for a DNS, IP, URI or SRV identity. Omitting either skips
that check. **Omitting `revocation` skips revocation checking.** Pass
`revocation: {}` to enable the default hard-fail policy, or supply CRL or
OCSP evidence and choose a policy.

A successful result contains the validated chain and parsed leaf. It reflects
the purpose, identity, time, and revocation options you supplied. For certificates
that require revocation evidence, the default hard-fail policy rejects
missing or unusable evidence when the check is enabled. See [chain-level revocation](./revocation.md#chain-level-revocation)
for evidence selection and certificates exempted from checking.

### Authenticating a peer

A successful result shows that the supplied `leaf` chains to one of your roots
under the options you passed. Certificates are public, so anyone can present a
copy of one. Authenticating a remote peer also takes proof that the peer holds
the leaf's private key, and the transport supplies that proof. A TLS handshake
proves possession of the key in the first certificate of the peer's chain, and
of that key only.

Pass that first certificate as `leaf` and the rest of the peer's chain as
`intermediates`. The other certificates serve path building and carry no
identity: a peer can append any certificate it has seen to its own chain.
Apply your identity and authorization policy to `result.value.leaf`, the
certificate the handshake authenticated. The
[TLS client recipe](./recipes.md#authenticate-a-tls-client) shows the whole
flow.

[Exact SPKI comparison and a local key challenge](./certificates.md#match-a-certificate-to-a-private-key)
check keys you already hold. Only the transport's proof of possession ties a certificate to
the peer on the other end of a session.

`buildCandidatePath` builds a path and checks its signatures, issuer validity
periods, CA and `keyCertSign` constraints, path lengths and key identifiers.
`validateCandidatePath` checks the leaf's validity period, unrecognized
critical extensions, certificate policies, name constraints and purpose.
`verifyCertificateChain` runs both and then checks service identity and
revocation when requested. On a path you built and validated yourself, call
`matchServiceIdentity` and `checkChainRevocation` for those two checks.

## Chain verification

For existing certificates, pass the leaf, intermediates, and trusted roots to
`verifyCertificateChain`. The [server verification recipe](./recipes.md#verify-a-server-certificate)
shows a function you can use with your application's PEM inputs.

The runnable example below creates its own three-certificate chain. Its successful
result contains the certificates in leaf-to-root order. On failure, branch on
`result.error.code`. Read the optional `result.error.index` together with
`result.error.details.source` to distinguish a chain certificate from a bad
root or intermediate input. A `no_trusted_root` failure has no index.

<details>
<summary>Generate and verify a complete root, intermediate, and leaf chain</summary>

<LiveCode>

```ts
import {
  createSelfSignedCertificate,
  createCertificate,
  generateKeyPair,
  verifyCertificateChain,
} from 'micro509';

// Build a root CA
const root = await createSelfSignedCertificate({
  subject: { commonName: 'Demo Root CA' },
  extensions: {
    basicConstraints: { ca: true },
    keyUsage: ['keyCertSign', 'cRLSign'],
  },
});

// Intermediate CA signed by the root
const intKeys = await generateKeyPair();
const intermediate = await createCertificate({
  issuer: { commonName: 'Demo Root CA' },
  subject: { commonName: 'Demo Intermediate CA' },
  publicKey: intKeys.publicKey,
  signerPrivateKey: root.keyPair.privateKey,
  issuerCertificate: root.certificate.pem,
  extensions: {
    basicConstraints: { ca: true },
    keyUsage: ['keyCertSign', 'cRLSign'],
  },
});

// Leaf signed by the intermediate
const leafKeys = await generateKeyPair();
const leaf = await createCertificate({
  issuer: { commonName: 'Demo Intermediate CA' },
  subject: { commonName: 'api.example.com' },
  publicKey: leafKeys.publicKey,
  signerPrivateKey: intKeys.privateKey,
  issuerCertificate: intermediate.pem,
  extensions: {
    extendedKeyUsage: ['serverAuth'],
    subjectAltNames: [{ type: 'dns', value: 'api.example.com' }],
  },
});

const result = await verifyCertificateChain({
  leaf: leaf.pem,
  intermediates: [intermediate.pem],
  roots: [root.certificate.pem],
  purpose: 'serverAuth',
  serviceIdentity: {
    type: 'dns',
    value: 'api.example.com',
  },
});

if (result.ok) {
  const parsedLeaf = result.value.leaf;
  console.log('Chain length', result.value.chain.length);
  console.log('Verified leaf', parsedLeaf.subject.values.commonName);
  console.log('Serial number', parsedLeaf.serialNumberHex);
  console.log('Expires', parsedLeaf.notAfter.toISOString());
} else {
  console.log('Verification failed', result.code);
  console.log('Certificate index', result.error.index);
}
```

</LiveCode>

</details>

## Verification purposes

Four built-in validation profiles. `serverAuth`,
`clientAuth`, and `ca` are passed as `purpose` to
`verifyCertificateChain`, or through the equivalent
`validateForTlsServer`, `validateForTlsClient`, and
`validateForCa` wrappers; code signing has its own
`validateForCodeSigning` profile:

<LiveCode>

```ts
import {
  createSelfSignedCertificate,
  createCertificate,
  generateKeyPair,
  verifyCertificateChain,
  validateForCodeSigning,
} from 'micro509';

// Shared root CA
const root = await createSelfSignedCertificate({
  subject: { commonName: 'Demo Root CA' },
  extensions: {
    basicConstraints: { ca: true },
    keyUsage: ['keyCertSign', 'cRLSign'],
  },
});

// Issue a leaf with the extended key usage under test
async function issue(
  hostname: string,
  purpose: 'serverAuth' | 'clientAuth' | 'codeSigning',
) {
  const keys = await generateKeyPair();
  return createCertificate({
    issuer: { commonName: 'Demo Root CA' },
    subject: { commonName: hostname },
    publicKey: keys.publicKey,
    signerPrivateKey: root.keyPair.privateKey,
    issuerCertificate: root.certificate.pem,
    extensions: {
      extendedKeyUsage: [purpose],
      subjectAltNames: [{ type: 'dns', value: hostname }],
    },
  });
}

// Require the serverAuth usage for the server certificate.
const server = await issue('srv.example', 'serverAuth');
const serverCheck = await verifyCertificateChain({
  leaf: server.pem,
  roots: [root.certificate.pem],
  purpose: 'serverAuth',
});

// TLS client
const client = await issue('cli.example', 'clientAuth');
const clientCheck = await verifyCertificateChain({
  leaf: client.pem,
  roots: [root.certificate.pem],
  purpose: 'clientAuth',
});

// Code signing
const signer = await issue('sign.example', 'codeSigning');
const signingCheck = await validateForCodeSigning({
  leaf: signer.pem,
  roots: [root.certificate.pem],
});

// CA certificate (verify an intermediate as a CA)
const caKeys = await generateKeyPair();
const intermediate = await createCertificate({
  issuer: { commonName: 'Demo Root CA' },
  subject: { commonName: 'Demo Intermediate CA' },
  publicKey: caKeys.publicKey,
  signerPrivateKey: root.keyPair.privateKey,
  issuerCertificate: root.certificate.pem,
  extensions: {
    basicConstraints: { ca: true },
    keyUsage: ['keyCertSign', 'cRLSign'],
  },
});
const caCheck = await verifyCertificateChain({
  leaf: intermediate.pem,
  roots: [root.certificate.pem],
  purpose: 'ca',
});

for (const [purpose, result] of [
  ['TLS server', serverCheck],
  ['TLS client', clientCheck],
  ['Code signing', signingCheck],
  ['Intermediate CA', caCheck],
] as const) {
  if (!result.ok) throw new Error(result.code);
  const verified = result.value.leaf;
  console.log(purpose, verified.subject.values.commonName);
  console.log('Certificate serial', verified.serialNumberHex);
}
```

</LiveCode>

## Service identity matching

<LiveCode>

```ts
import {
  createSelfSignedCertificate,
  parseCertificatePem,
  subjectAltNameToString,
  unwrap,
} from 'micro509';
import { matchServiceIdentity } from 'micro509/verify';

// Create and parse a certificate to match against
const { certificate } = await createSelfSignedCertificate({
  subject: { commonName: 'example.com' },
  extensions: {
    subjectAltNames: [{ type: 'dns', value: 'example.com' }],
  },
});

const parsed = unwrap(parseCertificatePem(certificate.pem));

const hostname = 'example.com';
const result = matchServiceIdentity({
  certificate: parsed,
  serviceIdentity: { type: 'dns', value: hostname },
});

const sans = (parsed.subjectAltNames ?? [])
  .map((name) => subjectAltNameToString(name, { prefix: true }))
  .join(', ');

if (result.ok) {
  console.log('Certificate serial', parsed.serialNumberHex);
  console.log('Matched DNS name', hostname);
  console.log('Certificate names', sans);
} else {
  console.log('No match', result.code);
}
```

</LiveCode>

Supported identity types:

- **DNS-ID** — with wildcard matching and case-insensitive comparison
- **IP-ID** — with IPv6 normalization
- **URI-ID** — scheme + host matching, with wildcard matching except for SIP
  and IP hosts compared by octets
- **SRV-ID** — service name matching via otherName SAN, with wildcard matching

## Caller signature verifiers

WebCrypto runs RSA, ECDSA and Ed25519. A certification path signed with
another algorithm, such as DSA in a legacy PKI, fails with
`unsupported_signature_algorithm_parameters` by default. To verify one, pass
`signatureVerifiers`, keyed by signature algorithm OID. micro509 calls a
verifier only for a signature it would otherwise refuse with that code. A key
for an algorithm micro509 verifies natively throws `RangeError`.

A verifier receives the signature algorithm, the signer's
SubjectPublicKeyInfo, the key parameters to verify with, the signature, the
unused bits of its `signatureValue` BIT STRING and the signed bytes. It
resolves `true` for a valid signature. Any other resolution, or a rejection,
counts as an invalid signature. When the signer's key
omits its parameters, `signerPublicKeyParametersDer` carries the parameters it
inherits along the path, as [RFC 5280 §6.1.4 (e)][rfc5280-section-6.1.4] and
[RFC 3279 §2.3.2][rfc3279-section-2.3.2] describe for DSA. It is absent when
the path leaves none, and the verifier then refuses the signature.

Pass `signatureVerifiers` to the operation that checks the signature.

- **Paths** use `verifyCertificateChain`, `buildCandidatePath`,
  `validateCandidatePath` or a `validateFor*` profile.
- **CRLs** use `verifyCertificateRevocationListSignature`,
  `validateCertificateRevocationList` or `checkCertificateRevocationAgainstCrl`.
- **OCSP** uses `verifyOcspResponseSignature` or `validateOcspResponse`.
- **Revocation** uses `checkChainRevocation` or `checkCertificateRevocation`.
  The `revocation` option of `verifyCertificateChain` reuses the chain's verifiers.
- **CSRs, CMS and detached signatures** use `verifyCertificateSigningRequest`,
  `verifyPkcs7SignedData` and `verifySignature` respectively.

## Advanced validation policy

Use the default checks above for ordinary certificate verification. Add a
[key blocklist](#distrust-a-public-key) or a [candidate filter](#filter-candidate-paths)
when your application needs additional trust restrictions.

Path building tries every issuer candidate and bare trust anchor whose subject
matches, so an input with many same-subject certificates costs more work than
its size suggests. `maxPathBuildingChecks` on `verifyCertificateChain`,
`buildCandidatePath` and the `validateFor*` profiles bounds how many candidates
and anchors one search may examine, including those it skips because they are
already on the path or their names do not match. The default is 100,000. When the bound stops the search before a trusted path
is found, the result is `path_building_limit_exceeded`.

After path building, `maxNameConstraintChecks` limits comparisons of names
with subtrees of the same form. The default of 65,536 covers, for example,
256 DNS names checked against 256 excluded DNS subtrees. All certificates
share this limit, including subject email addresses when no SAN is present.
Set it on `verifyCertificateChain`, `validateCandidatePath` or a `validateFor*`
profile. A nested `nameConstraints.maxNameConstraintChecks` takes precedence.
Use a positive safe integer. The next comparison past the limit returns
`limit_exceeded` with the index of the affected certificate.

A user notice `explicitText` or `noticeRef` organization longer than the 200
characters [RFC 5280 §4.2.1.4][rfc5280-section-4.2.1.4] allows a DisplayText is kept whole by the parser
and reported as `oversizedExplicitText` on the qualifier or
`oversizedOrganization` on the `noticeRef`, and the chain validates. [§4.2.1.4][rfc5280-section-4.2.1.4]
asks certificate users to handle an oversized `explicitText` gracefully, and
micro509 applies the same policy to the organization.
`rejectOversizedDisplayText: true` on `verifyCertificateChain` or
`validateCandidatePath` rejects such a certificate with
`display_text_oversized` instead, and `details.userNoticeField` names the
field. PKITS 4.8.19 leaves that choice for `explicitText` to the application.

## Distrust a public key

`subjectPublicKeyInfoFingerprint(cert)` returns SHA-256 over the certificate's
DER SubjectPublicKeyInfo as `{ bytes, hex, colonHex }`. Supply one or more
64-digit hexadecimal SHA-256 values through `distrustedSpkiSha256` to
`verifyCertificateChain`, `buildCandidatePath`, `validateCandidatePath`, or
any `validateFor*` profile. Values are case-insensitive and must not contain
colons. The default list is empty. Invalid values throw `RangeError`.

The check applies to every certificate key in candidate paths, including
cross-signs and roots, and to bare trust anchors. Path building can try another
unblocked issuer candidate. A blocked key fails with
`public_key_distrusted`; `details.actual` is its lowercase SHA-256 hex value.
On an error, there is no returned chain. `error.index` identifies the
certificate's position in the candidate path. A bare trust anchor has no index.
micro509 ships no blocklist and makes no network lookup. The caller supplies
and updates the list.

This is application trust policy. [RFC 5280 §6.2](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.2)
allows additional restrictions on acceptable certification paths.

When validating a path built against a bare trust anchor, pass the
`buildCandidatePath` result's `value.trustAnchor` and set
`anchorCertificateInChain: false` on `validateCandidatePath`. When the
distrust list is nonempty, omitting that anchor throws `RangeError` because the
bare anchor's public key must also be checked.

### eMudhra: one compromised key, two issuer paths

In October 2026, eight eMudhra intermediate CA keys were found to be
compromised. The same keys also appeared in Sectigo cross-certificates.
[The published incident evidence](https://emudhra.we-have-a-problem.com/)
includes both paths. Removing the eMudhra root alone does not block the path
through Sectigo's AAA Certificate Services root.

Run this example against the actual DV G3B certificates. It loads copies
hosted with these docs, uses a fixed verification time, and prints the
intermediate's fingerprint and the verification result for each issuer path.
The distrust list contains the published compromised key hash.

<LiveCode data-output="deterministic">

```ts
import {
  parseCertificatesFromSource,
  subjectPublicKeyInfoFingerprint,
  verifyCertificateChain,
} from 'micro509';

const fixtures = new URL('../fixtures/emudhra/', import.meta.url);
async function loadFixture(name: string) {
  const response = await fetch(new URL(name, fixtures));
  if (!response.ok) throw new Error(`Fixture download failed: ${name}`);
  return response;
}
const aaaRoot = new Uint8Array(
  await (await loadFixture('aaa-certificate-services-root.crt')).arrayBuffer(),
);
const compromisedKey =
  'ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105';

for (const host of [
  'dv-g3b-emudhra.we-have-a-problem.com',
  'dv-g3b-aaa-emudhra.we-have-a-problem.com',
]) {
  const pem = await (await loadFixture(`${host}.pem`)).text();
  const [leaf, intermediate, embeddedRoot] = parseCertificatesFromSource(pem);
  if (!leaf || !intermediate) throw new Error('Incomplete incident fixture');

  const fingerprint = await subjectPublicKeyInfoFingerprint(intermediate);
  console.log(host, { intermediate: intermediate.subject.values, fingerprint });
  const input = {
    leaf: leaf.der,
    intermediates: [intermediate.der],
    roots: [embeddedRoot?.der ?? aaaRoot],
    at: new Date('2026-10-23T20:00:00Z'),
  };
  const baseline = await verifyCertificateChain(input);
  console.log('Without distrust or revocation evidence:', baseline.ok);
  const blocked = await verifyCertificateChain({
    ...input,
    distrustedSpkiSha256: [compromisedKey],
  });
  console.log('With the compromised key blocked:', blocked);
}
```

</LiveCode>

Both baseline paths validate with the supplied roots at that time. Both then
fail with `error.code: 'public_key_distrusted'`, `error.index: 1`, and the same
SPKI hash in `error.details.actual`. The intermediate certificates have
different issuers but carry the same compromised public key.

The baseline omits revocation evidence to demonstrate why signature and path
validation alone do not reject this compromised key. The intermediates were
also revoked. The repository's [offline incident tests](https://github.com/kjanat/micro509/blob/master/test/emudhra.test.ts)
exercise their issuer CRLs, with [fixture provenance and hashes](https://github.com/kjanat/micro509/blob/master/test/fixtures/emudhra/README.md).

## Filter candidate paths

Use [`distrustedSpkiSha256`](#distrust-a-public-key) to block a known key
wherever it appears. Use `pathPolicy` when a decision depends on the whole chain,
its trust anchor, or the verification time. Checking the final result can
reject a chain, but it cannot ask the builder to try another issuer.

Say your application accepts at most one intermediate. The filter can reject
a longer cross-signed route while still allowing a shorter route for the same
leaf. Pass your PEM inputs and expected hostname to this function:

```ts
import { verifyCertificateChain } from 'micro509';

export function verifyServer(
  leaf: string,
  intermediates: readonly string[],
  roots: readonly string[],
  hostname: string,
) {
  return verifyCertificateChain({
    leaf,
    intermediates,
    roots,
    purpose: 'serverAuth',
    serviceIdentity: { type: 'dns', value: hostname },
    pathPolicy(path) {
      // Exclude the leaf and, if present in the chain, the root.
      const issuers = path.chain.slice(
        1,
        path.anchorCertificateInChain ? -1 : undefined,
      );
      return issuers.length <= 1;
    },
  });
}
```

The filter sees a candidate after its links have been verified to a trust
anchor, but before full certificate validation. Return `false` to keep
searching. Return `true` to validate that candidate. If validation fails, the
verifier returns the failure without trying another path.

If the search finishes with only rejected anchored candidates, the failure
is `path_policy_rejected`. The [search budget](#advanced-validation-policy)
still takes precedence. The filter can be async; thrown exceptions and
rejected promises abort verification.

Treat the candidate as read-only. `path.chain` starts with the leaf. The anchor
is `path.root` if `path.anchorCertificateInChain` is true and `path.trustAnchor`
otherwise. The second filter argument is a copy of the verification time (`at`).

`buildCandidatePath` also applies `pathPolicy` during search.
`validateCandidatePath` checks only the path you supplied. Pass `trustAnchor`
when that path ends at a bare anchor.

### Example: apply a cutoff to selected trust anchors

The [Chromium-inspired test](https://github.com/kjanat/micro509/blob/master/test/path-policy.test.ts)
uses both the supplied verification time and a caller-managed set of known
root keys. At the cutoff it rejects P-256 CA keys on paths to those roots
without rejecting a P-256 leaf solely for its curve. micro509 supplies no
browser root list, cutoff, or host preload rules.

## Error codes

::: info Stability
Error-code unions (`VerifyErrorCode` and every other `*ErrorCode` /
`*ReasonCode` union) may **gain new members in minor releases** as
functionality grows. Treat them as non-exhaustive: keep a `default` branch
in `switch` statements over codes. Renaming or removing a code is a
breaking change and only happens in a major release.
:::

`VERIFY_ERROR_CODES` lists the values of `VerifyErrorCode` at runtime.
See the [error reference](../reference/errors.md) for other operations.

### Input and decoding

- `malformed` — Certificate input does not decode.
- `unsupported` — The certificate uses an unsupported encoding.
- `limit_exceeded` — Certificate decoding or name constraint evaluation exceeded its limit.

### Trust and path building

- `no_trusted_root` — No trust anchor matched the chain.
- `issuer_not_found` — Could not find issuer for a certificate.
- `certificate_expired` — Certificate outside validity window.
- `path_building_limit_exceeded` — Path building exceeded bounded work limits.
- `self_signed_leaf_not_allowed` — Self-signed leaf without explicit opt-in.
- `path_policy_rejected` — The application filter rejected the available anchored paths.
- `public_key_distrusted` — Certificate or anchor public key is distrusted.

### Signatures and issuers

- `signature_invalid` — Cryptographic signature check failed.
- `ca_required` — Non-CA certificate used as issuer.
- `key_cert_sign_required` — Issuer missing `keyCertSign` key usage.
- `path_length_exceeded` — Chain exceeds `pathLenConstraint`.
- `authority_key_identifier_mismatch` — AKI/SKI cross-check failed.
- `unsupported_signature_algorithm_parameters` — Unsupported signature algorithm or parameters.
- `ec_domain_parameters_missing` — EC public key without a named curve.

### Service identity and key usage

- `extended_key_usage_invalid` — EKU doesn't match requested purpose.
- `subject_alt_name_mismatch` — SAN doesn't match service identity.
- `common_name_fallback_suppressed` — CN match suppressed by presented identifiers.
- `intermediate_eku_constraint` — Intermediate has restrictive EKU.

### Extensions and policies

- `unrecognized_critical_extension` — The verifier cannot process all or part
  of a critical extension. `details.actual` gives the OID. For a
  [critical SAN](./extensions.md#check-critical-subject-alternative-names),
  `details.unprocessedSubjectAltNameType` identifies the first name type it
  could not process.
- `no_rev_avail_conflict` — noRevAvail with cA or a revocation pointer.
- `display_text_oversized` — The policy rejects notice text over 200 characters.
- `explicit_policy_required` — Policy required but not satisfied.
- `initial_policy_set_not_satisfied` — Initial policy set not met.

### Name constraints

- `unsupported_initial_name_constraints` — Initial name constraints use unsupported forms.
- `unsupported_name_constraints` — Unsupported name constraint form.
- `name_constraints_violated` — Name constraints check failed.

### Revocation

- `certificate_revoked` — Revocation evidence confirms revocation.
- `revocation_indeterminate` — Revocation unknown under hard-fail policy.

## CSR verification

<LiveCode>

```ts
import {
  createCertificateSigningRequest,
  generateKeyPair,
  subjectAltNameToString,
  verifyCertificateSigningRequest,
} from 'micro509';
import { toHex } from 'micro509/der';

// Sign the request with the private key for the public key in the CSR.
const keyPair = await generateKeyPair({ kind: 'ed25519' });
const csr = await createCertificateSigningRequest({
  subject: { commonName: 'csr.example' },
  publicKey: keyPair.publicKey,
  signerPrivateKey: keyPair.privateKey,
  extensions: {
    subjectAltNames: [{ type: 'dns', value: 'csr.example' }],
  },
});

const result = await verifyCertificateSigningRequest(csr.pem);

if (result.ok) {
  const sans = (result.value.subjectAltNames ?? [])
    .map((name) => subjectAltNameToString(name))
    .join(', ');
  console.log('Verified subject', result.value.subject.values.commonName);
  console.log('Signature algorithm', result.value.signatureAlgorithmName);
  console.log('Verified signature', toHex(result.value.signatureValue));
  console.log('Requested names', sans);
} else {
  console.log('CSR invalid', result.code);
}
```

</LiveCode>

## Other verification workflows

<span id="hash-bytes-and-generate-oauth-values"></span>
<span id="authenticate-webhook-bytes"></span>
<span id="detached-signatures"></span>
<span id="verify-with-an-imported-key"></span>

For raw bytes rather than certificate chains, see [Cryptography recipes](./cryptography-recipes.md):

- [Generate OAuth PKCE values](./cryptography-recipes.md#hash-bytes-and-generate-oauth-values)
- [Authenticate webhook bytes](./cryptography-recipes.md#authenticate-webhook-bytes)
- [Verify detached signatures](./cryptography-recipes.md#detached-signatures)

[rfc5280-section-4.2.1.4]: https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.4
[rfc3279-section-2.3.2]: https://www.rfc-editor.org/rfc/rfc3279.html#section-2.3.2
[rfc5280-section-6.1.4]: https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1.4
