# Runtime Support

micro509 is ESM-only, side-effect-free, and uses only WebCrypto APIs.

## Compatibility

micro509 supports the following runtimes.

- **Node.js** with global WebCrypto, tested on Node.js 24 and later.
- **Bun** 1.3 and later.
- **Deno** with global WebCrypto, text encoders and Base64 functions.
- **Modern browsers** with WebCrypto.
- **Cloudflare Workers**. For ML-DSA, enable [`webcrypto_modern_algorithms`](#cloudflare-workers).
- **Other edge runtimes** with WebCrypto, `TextEncoder`, `TextDecoder`, `atob` and `btoa`.

[`micro509/kdf`](../guide/key-derivation.md) supports Argon2d, Argon2i, and Argon2id versions
`0x10` and `0x13` across these runtimes.

## ML-DSA in JOSE

[`micro509/jose`](../guide/jose.md#use-ml-dsa) delegates ML-DSA directly to
WebCrypto. Signing and verification need `subtle.sign` or `subtle.verify` for
the selected parameter set. Local and remote JWKS resolution also need
`subtle.importKey('jwk', …)` for AKP. Support can vary by runtime and version.

The [WebCrypto Modern Algorithms draft](https://wicg.github.io/webcrypto-modern-algos/#ml-dsa)
specifies the operations. [Chrome's digital signatures guide](https://developer.chrome.com/docs/modern-web-guidance/guides/security/digital-signatures)
covers key formats and signing.

The tests cover ML-DSA-44, ML-DSA-65 and ML-DSA-87. A pass means the runtime
imported public and private AKP keys, verified the RFC 9964 signatures through
a public JWKS, signed new messages, generated key pairs and exported public JWKs.

| Runtime and version      | ML-DSA                        |
| ------------------------ | ----------------------------- |
| Node.js 22.24.0          | Unavailable[^unavailable]     |
| Node.js 24.22.3, 26.15.0 | Passed                        |
| Bun 1.4.5                | Passed                        |
| Deno 2.9.6, 2.9.9        | Passed                        |
| Chromium 156, 159        | Passed                        |
| workerd 2026-12-08       | [Opt-in](#cloudflare-workers) |

### Cloudflare Workers

To enable ML-DSA on [Cloudflare Workers](https://developers.cloudflare.com/changelog/post/2026-09-28-webcrypto-modern-algorithms/),
add `webcrypto_modern_algorithms` to `compatibility_flags` in `wrangler.toml`.

```toml
compatibility_flags = [
  # Keep any other flags here.
  "webcrypto_modern_algorithms",
]
```

On workerd 2026-12-08 with compatibility date `2026-06-29`, all three parameter
sets passed with `webcrypto_modern_algorithms` enabled. Without it, ML-DSA
was unavailable, as on Node.js 22.24.0.

### Public key export

workerd 2026-12-08 exported all three public AKP keys with 15 extra fields
set to `undefined`, including `priv`. No private key bytes were present.
Node.js 24.22.3, Bun 1.4.5, Deno 2.9.9 and Chromium 156.0.8078.79 exported
only `kty`, `alg`, `key_ops`, `ext` and `pub`.

For a trusted WebCrypto export, [serialize the public JWKS](../guide/jose.md#use-ml-dsa)
before passing it to `parseJwks`. This omits undefined fields. `validateJwks`
requires plain JSON data and rejects `undefined`.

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

[^unavailable]: On Node.js 22.24.0 and workerd without `webcrypto_modern_algorithms`,
    parsing and key selection worked. Public key import and `verifyCompactJws`
    returned `unsupported_algorithm` before WebCrypto could verify the signature.
    The tests skipped signing and public key export because private key import
    and key generation were unavailable. micro509 never retries with a different
    algorithm.
