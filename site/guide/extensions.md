# Extensions

## Look up an object identifier

Use `micro509/oids` for named identifiers across extensions, distinguished names,
algorithms and key purposes.

```ts
import type { KnownOid, OidName } from 'micro509/oids';
import { OIDS } from 'micro509/oids';

const name: OidName = 'keyUsage';
const oid: KnownOid = OIDS[name]; // '2.5.29.15'
```

The registry is frozen. New entries may appear in minor releases. An OID
identifies an algorithm even when a runtime cannot use it. Use `string` for
inputs that also accept private or unregistered OIDs.

The npm package also exposes the hierarchy of registration arcs as JSON.
Use `import tree from 'micro509/oids.json' with { type: 'json' }` to read it.

## Choose which extensions are critical

Set `extensions.critical` on a certificate or CSR, for example
`{ keyUsage: false, extendedKeyUsage: true, subjectAltNames: true }`.
The same defaults apply to certificates and CSR extension requests.
The frozen `EXTENSION_CRITICALITY` registry from `micro509/x509` describes
each field's policy. For example, `EXTENSION_CRITICALITY.keyUsage` has
`kind: 'configurable'` and `default: true`.

| Field                   | Critical |
| ----------------------- | -------- |
| `basicConstraints`      | Yes      |
| `keyUsage`              | Yes      |
| `policyMappings`        | Yes      |
| `extendedKeyUsage`      | No       |
| `subjectAltNames`       | No       |
| `certificatePolicies`   | No       |
| `crlDistributionPoints` | No       |

Overrides affect only extensions the builder emits. A certificate with an
empty subject requires a nonempty SAN. The builder marks it critical and
rejects an explicit `false`.

In an issued certificate, `keyCertSign` requires `basicConstraints.ca: true`
and critical basic constraints. A `pathLength` also requires `keyCertSign`.
For a CA key used exclusively for other purposes, such as key management,
[RFC 5280 §4.2.1.9](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9)
allows `critical.basicConstraints: false`. This flag does not restrict how
the key can be used. If the key will verify certificate or CRL signatures,
[include key usage](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3)
with `keyCertSign` or `cRLSign` as appropriate. An Ed25519 CA that specifies
key usage must include `keyCertSign`.

A CSR can request basic constraints and key usage independently. For example,
it can request a path length before the CA assigns key usage. The CA must
check the final combination when issuing the certificate.

Name constraints, policy constraints and inhibit anyPolicy must be critical.
Authority information access, noRevAvail and both key identifiers must be
non-critical. Raw `customExtensions` have their own `critical` flag, defaulting
to false. Both builders check the DER and fixed criticality of known OIDs.
A raw basic constraints extension replaces the implicit end-entity default.
Supplying both typed and raw basic constraints is a duplicate. Issuer
alternative names are certificate-only and supplied through the raw path.

### Check critical subject alternative names

With a non-empty subject, keep the default non-critical SAN unless your
profile requires otherwise. An empty subject [requires a critical SAN](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6).

A verifier must [process the entire critical extension](https://www.rfc-editor.org/rfc/rfc5280#section-4.2).
For example, micro509 can issue and decode a SAN containing both a DNS name
and a user principal name (UPN). It cannot process the UPN in a critical SAN,
so verification fails even when the DNS name matches. The result carries
`unrecognized_critical_extension` and `details.unprocessedSubjectAltNameType`
is `'upn'`.

Before deployment, [verify the issued certificate](./certificates.md#create-a-ca-signed-certificate)
with the verifier, trust roots and identity your application will use. If a
deployed certificate fails this check, reissue and replace it. Changing the
builder settings cannot change a signed certificate.

## GeneralName tags and key usages

`micro509/x509` exports `KEY_USAGES` in bit order and
`KNOWN_EXTENDED_KEY_USAGES` for named purposes. Use
`encodeAlternativeNames(names)` for a DER GeneralNames sequence.

For a DNS name, these two lookups in `micro509/x509` both return `'dns'`.

- `generalNameTypeByTagNumber(2)` takes the ASN.1 context number
  (`GeneralNameTagNumber`).
- `generalNameTypeByWireTag(0x82)` takes the complete DER identifier
  (`GeneralNameWireTag`).

For the reverse direction, `GENERAL_NAME_TAGS.dns` gives
`{ tagNumber: 2, wireTag: 0x82 }`. The collection and its entries are frozen.
Both lookups accept numbers and return a `GeneralNameType` or `undefined`.
A raw `{ type: 'unknown', tag: 0x82, value }` needs the complete identifier,
including class and constructed bit. Passing `2` there is an error. Tag
number 0 (wire tag `0xa0`) identifies `otherName`. Its OID and value can
select a specialized variant such as `srv` or `upn` during decoding.

## Embed a custom extension

`customExtensions` takes a pre-encoded DER payload for the extnValue.
`micro509/der` ships the builders to produce one without hand-assembling
bytes:

<LiveCode>

```ts
import { createSelfSignedCertificate, unwrap } from 'micro509';
import {
  derIntegerFromNumber,
  derSequence,
  derUtf8String,
  toHex,
} from 'micro509/der';
import { findExtension, parseCertificatePem } from 'micro509/x509';

// A private extension: SEQUENCE { tier UTF8String, seats INTEGER }
const LICENSE_OID = '1.3.6.1.4.1.55555.1';
const seats = 25;
const payload = derSequence([
  derUtf8String('enterprise'),
  derIntegerFromNumber(seats),
]);

const { certificate } = await createSelfSignedCertificate({
  subject: { commonName: 'licensed.example' },
  extensions: {
    customExtensions: [{ oid: LICENSE_OID, value: payload }],
  },
});

const parsed = unwrap(parseCertificatePem(certificate.pem));
const raw = findExtension(parsed.extensions, LICENSE_OID);

if (!raw) throw new Error('Missing license extension');
console.log('Certificate serial', parsed.serialNumberHex);
console.log('Extension OID', raw.oid);
console.log('Critical', raw.critical);
console.log('Encoded license', toHex(payload));
console.log('Value in the certificate', raw.valueHex);
```

</LiveCode>

## Decode it back as a typed value

A `defineExtensionDecoder` registered through `ParseOptions` runs during
parsing and lands its typed result on the parsed certificate, next to the
built-in fields:

<LiveCode>

```ts
import { createSelfSignedCertificate, unwrap } from 'micro509';
import {
  decodeDerIntegerOrThrow,
  decodeDerStringOrThrow,
  derIntegerFromNumber,
  derSequence,
  derUtf8String,
  readDerSequenceOrThrow,
} from 'micro509/der';
import { defineExtensionDecoder, parseCertificatePem } from 'micro509/x509';

const LICENSE_OID = '1.3.6.1.4.1.55555.1';

const license = defineExtensionDecoder({
  oid: LICENSE_OID,
  decode(extension) {
    const [tier, seats] = readDerSequenceOrThrow(extension.valueDer);
    if (tier === undefined || seats === undefined) {
      throw new Error('license needs tier and seats');
    }
    return {
      tier: decodeDerStringOrThrow(tier),
      seats: decodeDerIntegerOrThrow(seats),
    };
  },
});

// Encode the license in the same field order the decoder expects.
const seats = 25;
const { certificate } = await createSelfSignedCertificate({
  subject: { commonName: 'licensed.example' },
  extensions: {
    customExtensions: [
      {
        oid: LICENSE_OID,
        value: derSequence([
          derUtf8String('enterprise'),
          derIntegerFromNumber(seats),
        ]),
      },
    ],
  },
});

const parsed = unwrap(
  parseCertificatePem(certificate.pem, {
    decoderMap: { license },
  }),
);

const decoded = parsed.decodedExtensionMap?.license;
if (!decoded) throw new Error('Missing decoded license');
console.log('Certificate serial', parsed.serialNumberHex);
console.log('Tier', decoded.value.tier);
console.log('Seats', decoded.value.seats);
```

</LiveCode>

A decoder that throws marks that extension undecoded instead of failing the
whole parse; the raw bytes stay reachable through `findExtension`. For a
one-off read without `ParseOptions`, `decodeExtension(parsed.extensions,
license)` applies a single decoder after the fact.

## Walk arbitrary DER

The readers work on any DER, not only extension payloads. Every reader has
two forms. The plain form returns a typed `Result` and `OrThrow` throws, the same split
as the rest of the library.

<LiveCode>

```ts
import { createSelfSignedCertificate } from 'micro509';
import {
  decodeDerOidOrThrow,
  derChildrenOrThrow,
  readDerRootOrThrow,
  toHex,
} from 'micro509/der';

const { certificate } = await createSelfSignedCertificate({
  subject: { commonName: 'walk.example' },
  algorithm: { kind: 'ed25519' },
});

// Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature }
const root = readDerRootOrThrow(certificate.der);
const [tbs, sigAlg, sig] = derChildrenOrThrow(certificate.der, root);
if (tbs === undefined || sigAlg === undefined || sig === undefined) {
  throw new Error('expected three certificate fields');
}

// AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, ... }
const [algorithm] = derChildrenOrThrow(certificate.der, sigAlg);
if (algorithm === undefined) {
  throw new Error('empty AlgorithmIdentifier');
}

console.log('TBSCertificate tag (hex)', tbs.tag.toString(16));
console.log('Signature algorithm OID', decodeDerOidOrThrow(algorithm));

// The first octet of a DER BIT STRING counts unused bits.
console.log('Unused bits', sig.value[0]);
const signature = sig.value.subarray(1);
console.log('Signature', toHex(signature));
```

</LiveCode>
