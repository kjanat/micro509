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

The shared smoke tests exercised all three parameter sets on Node.js 26.14.0,
Bun 1.4.5, Deno 2.9.6 and Chromium 159. Node.js 22.24.0 and workerd 2026-12-03
reported `NotSupportedError`. micro509 reports that refusal as
`unsupported_algorithm` and never retries with a different algorithm.
Parsing and key selection work without native ML-DSA support.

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
