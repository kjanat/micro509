import { signData } from '#micro509/crypto';
import { base64UrlEncode } from '#micro509/jose/codecs/base64url';
import type { KeyPairMaterial } from '#micro509/keys';
import { generateKeyPair } from '#micro509/keys';

let joseKeyPairs: Promise<readonly [KeyPairMaterial, KeyPairMaterial]> | undefined;

/** Two distinct memoized RSA-2048 key pairs for the JOSE suites. */
export function joseTestKeys(): Promise<readonly [KeyPairMaterial, KeyPairMaterial]> {
	joseKeyPairs ??= Promise.all([
		generateKeyPair({ kind: 'rsa' }),
		generateKeyPair({ kind: 'rsa' }),
	]);
	return joseKeyPairs;
}

/** Unpadded base64url of UTF-8 text. */
export function base64UrlOfText(text: string): string {
	return base64UrlEncode(new TextEncoder().encode(text));
}

/**
 * Signs RS256 over header and payload text exactly as given, so a suite can build tokens whose
 * JSON a well-behaved signer would never emit (duplicate members, odd whitespace).
 */
export async function signRawRs256Token(
	privateKey: CryptoKey,
	headerText: string,
	payloadText: string,
): Promise<string> {
	const signingInput = `${base64UrlOfText(headerText)}.${base64UrlOfText(payloadText)}`;
	const { signature } = await signData(privateKey, new TextEncoder().encode(signingInput));
	return `${signingInput}.${base64UrlEncode(signature)}`;
}

/** Public RSA JWK of a key pair, with the metadata a JWKS entry carries. */
export async function rsaJwkEntry(
	pair: KeyPairMaterial,
	metadata: { readonly kid?: string; readonly [member: string]: unknown },
): Promise<Record<string, unknown>> {
	const { n, e } = await pair.exportPublicJwk();
	return { kty: 'RSA', n, e, ...metadata };
}
