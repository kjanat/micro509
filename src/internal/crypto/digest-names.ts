/** WebCrypto digest names and sizes, independent of wire identifiers. @module */

/** Canonical WebCrypto SHA-2 digest names supported by micro509. */
export type Sha2DigestName = 'SHA-256' | 'SHA-384' | 'SHA-512';
export type DigestName = keyof typeof DIGEST_BYTES;

export const DIGEST_BYTES = { 'SHA-1': 20, 'SHA-256': 32, 'SHA-384': 48, 'SHA-512': 64 } as const;

export function isDigestName(name: unknown): name is DigestName {
	return typeof name === 'string' && Object.hasOwn(DIGEST_BYTES, name);
}

export function isSha2DigestName(name: unknown): name is Sha2DigestName {
	return isDigestName(name) && name !== 'SHA-1';
}

/** Normalize common spellings of SHA-256, SHA-384 and SHA-512. Other digests return undefined. */
export function normalizeSha2Digest(input: string): Sha2DigestName | undefined {
	const name = input
		.trim()
		.toUpperCase()
		.replace(/^SHA[ _]?(?=\d)/, 'SHA-');
	return isSha2DigestName(name) ? name : undefined;
}
