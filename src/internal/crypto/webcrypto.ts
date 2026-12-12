/**
 * Shared WebCrypto runtime access helper.
 *
 * @module
 */

/** Return the global `Crypto` object. Throws when WebCrypto is unavailable. */
export function getCrypto(): Crypto {
	const c = globalThis.crypto;
	if (c?.subtle === undefined) {
		throw new Error('WebCrypto subtle API is required');
	}
	return c;
}

/** Read a key's bound hash without assuming the runtime supplies RSA metadata. */
export function keyHashName(algorithm: KeyAlgorithm): string | undefined {
	if (
		'hash' in algorithm &&
		typeof algorithm.hash === 'object' &&
		algorithm.hash !== null &&
		'name' in algorithm.hash &&
		typeof algorithm.hash.name === 'string'
	) {
		return algorithm.hash.name;
	}
	return undefined;
}
