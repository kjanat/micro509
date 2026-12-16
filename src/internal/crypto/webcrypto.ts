/**
 * Shared WebCrypto runtime access helper.
 *
 * @module
 */

import { rethrowIfInvariant, throwMicro509Error } from '#micro509/result/result';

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

/**
 * Run a provider operation after validating the key and its usages.
 * Importing untrusted bytes needs a separate boundary in importBackendStage
 * because a native rejection there can also mean invalid key data.
 */
export async function runProviderOperation<T>(
	message: string,
	run: () => T | Promise<T>,
): Promise<T> {
	try {
		return await run();
	} catch (error) {
		rethrowIfInvariant(error);
		throwMicro509Error('provider_failure', message);
	}
}
