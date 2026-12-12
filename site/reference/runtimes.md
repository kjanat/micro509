# Runtime Support

micro509 is ESM-only, side-effect-free, and uses only WebCrypto APIs.

## Compatibility

| Runtime            | Status    | Notes                                                            |
| ------------------ | --------- | ---------------------------------------------------------------- |
| Node.js            | supported | Modern Node with WebCrypto globals (tested on 24+)               |
| Bun                | supported | Bun 1.3+                                                         |
| Deno               | supported | Requires WebCrypto and web text/base64 globals                   |
| Browser            | supported | Modern browsers only                                             |
| Cloudflare Workers | supported | Full WebCrypto available                                         |
| Edge runtimes      | supported | Any runtime with WebCrypto + TextEncoder/TextDecoder + atob/btoa |

[`micro509/kdf`](../guide/key-derivation.md) supports Argon2d, Argon2i, and Argon2id versions
`0x10` and `0x13` across these runtimes.

## ML-DSA in JOSE

[`micro509/jose`](../guide/jose.md#use-ml-dsa) delegates ML-DSA directly to
WebCrypto. Signing and verification need `subtle.sign` or `subtle.verify` for
the selected parameter set. Local and remote JWKS resolution also need
`subtle.importKey('jwk', …)` for AKP. Support can vary by runtime and version.

The shared smoke tests verify the published RFC 9964 signatures through a
public JWKS and load the published example private keys for signing. They
check generation and export separately. The results below apply to all three
parameter sets.

| Runtime                                              | Public AKP import and JWS verification                         | Private AKP import and signing      | Generation and public JWK export       |
| ---------------------------------------------------- | -------------------------------------------------------------- | ----------------------------------- | -------------------------------------- |
| Node.js 26.15.0, Bun 1.4.5, Deno 2.9.6, Chromium 159 | Passed                                                         | Passed                              | Passed                                 |
| Node.js 22.24.0, workerd 2026-12-03                  | Import and `verifyCompactJws` returned `unsupported_algorithm` | Import unavailable, signing skipped | Generation unavailable, export skipped |

A public import refusal prevents the JWKS path from reaching native verification.
Parsing and key selection still work. micro509 never retries with a different algorithm.

## Requirements

micro509 requires these global APIs:

- `crypto.subtle` (WebCrypto)
- `TextEncoder` / `TextDecoder`
- `atob` / `btoa`

Argon2's TypeScript implementation uses `BigInt`, typed arrays, `WeakRef`, and timers.
Native WebCrypto is used when it supports the requested variant and version.
An unsupported native operation uses the TypeScript implementation in the
current thread; other native failures are returned to the caller.

*No* Node.js builtins (`crypto`, `buffer`, `fs`, etc.) are used in library code.

## Tree-shaking

micro509 is fully tree-shakeable. Import from domain entrypoints to minimize bundle size. Certificate and key-format
imports do not load Argon2:

```ts
// Only pulls in verification code
import { verifyCertificateChain } from 'micro509/verify';

// Only pulls in key handling code
import { generateKeyPair } from 'micro509/keys';
```
