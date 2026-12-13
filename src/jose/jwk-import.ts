/** Import admitted verification keys and retain successful imports per JWK snapshot. @module */

import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import type { JoseResult } from '#micro509/jose/errors';
import { joseFailure } from '#micro509/jose/errors';
import type { Jwks, SupportedJwkEntry } from '#micro509/jose/jwks';
import { selectJwk, unsuitableReason } from '#micro509/jose/jwks';
import type { JwsKeyResolver } from '#micro509/jose/jws';
import type { JwsAlgorithm } from '#micro509/jose/jws-profile';
import { checkJwsVerificationKey, jwsAlgorithmProfile } from '#micro509/jose/jws-profile';
import type { ImportKeyResult } from '#micro509/keys/import';
import { importPublicJwk } from '#micro509/keys/jwk';
import { successResult } from '#micro509/result/result';

/**
 * Imports a selected entry as a verify-only key for `algorithm`. Pass the selected algorithm
 * explicitly for every profile other than RS256. AKP requires native ML-DSA JWK import.
 */
export async function importJwkEntry(
	entry: SupportedJwkEntry,
	algorithm: JwsAlgorithm = 'RS256',
): Promise<JoseResult<CryptoKey, 'key_unsuitable' | 'unsupported_algorithm'>> {
	const reason = unsuitableReason(entry, algorithm);
	if (reason !== undefined) {
		return joseFailure(
			'key_unsuitable',
			reason,
			entry.kid === undefined ? undefined : { kid: entry.kid },
		);
	}
	const imported = await importVerificationKey(entry, algorithm);
	if (!imported.ok) return imported;
	const suitable = checkJwsVerificationKey(imported.value, algorithm);
	return suitable.ok ? imported : suitable;
}

async function importVerificationKey(
	entry: SupportedJwkEntry,
	algorithm: JwsAlgorithm,
): Promise<JoseResult<CryptoKey, 'key_unsuitable' | 'unsupported_algorithm'>> {
	if (entry.kind === 'akp') {
		// Only pass the validated public fields to the runtime, never the original JWK.
		const jwk = { kty: 'AKP', alg: algorithm, pub: entry.pub };
		try {
			return successResult(
				await getCrypto().subtle.importKey('jwk', jwk, algorithm, false, ['verify']),
			);
		} catch (error) {
			if (error instanceof Error && error.name === 'NotSupportedError') {
				return joseFailure('unsupported_algorithm', 'WebCrypto cannot import this AKP key', {
					alg: algorithm,
				});
			}
			return joseFailure('key_unsuitable', 'The AKP key cannot be imported');
		}
	}
	const profile = jwsAlgorithmProfile(algorithm);
	const metadata = { alg: algorithm, key_ops: ['verify'], ext: true };
	let imported: ImportKeyResult<CryptoKey> | undefined;
	if (entry.kind === 'rsa' && profile.kind === 'rsa') {
		imported = await importPublicJwk(
			{ kty: 'RSA', n: entry.n, e: entry.e, ...metadata },
			{ kind: 'rsa', scheme: profile.scheme, hash: profile.hash },
		);
	} else if (entry.kind === 'ec' && profile.kind === 'ec') {
		imported = await importPublicJwk(
			{ kty: 'EC', crv: entry.crv, x: entry.x, y: entry.y, ...metadata },
			{ kind: 'ecdsa', curve: profile.curve },
		);
	}
	if (!imported?.ok) {
		return joseFailure('key_unsuitable', 'The JWK cannot be imported', {
			...(entry.kid === undefined ? {} : { kid: entry.kid }),
		});
	}
	return successResult(imported.value);
}

/** Cache identity includes the admitted algorithm, which binds the RSA import hash. */
export function jwkEntryCacheKey(entry: SupportedJwkEntry, algorithm: JwsAlgorithm): string {
	if (entry.kind === 'akp') return `${algorithm}.akp.${entry.pub}`;
	return entry.kind === 'rsa'
		? `${algorithm}.rsa.${entry.n}.${entry.e}`
		: `${algorithm}.ec.${entry.crv}.${entry.x}.${entry.y}`;
}

/** Per-snapshot imports keyed by public material and the requested algorithm. */
export type JwkImportCache = Map<string, ReturnType<typeof importJwkEntry>>;

/** Every snapshot sharing a pending import must evict it if that import fails. */
export function trackJwkImport(
	cache: JwkImportCache,
	key: string,
	pending: ReturnType<typeof importJwkEntry>,
): void {
	cache.set(key, pending);
	function forget(): void {
		if (cache.get(key) === pending) cache.delete(key);
	}
	void pending.then((result) => {
		if (!result.ok) forget();
	}, forget);
}

/** Share work only after selection has checked the current entry's metadata. */
export function importCachedJwk(
	cache: JwkImportCache,
	entry: SupportedJwkEntry,
	algorithm: JwsAlgorithm,
): ReturnType<typeof importJwkEntry> {
	const key = jwkEntryCacheKey(entry, algorithm);
	const cached = cache.get(key);
	if (cached !== undefined) return cached;
	const pending = importJwkEntry(entry, algorithm);
	trackJwkImport(cache, key, pending);
	return pending;
}

/**
 * Creates a key resolver over a fixed JWK Set.
 *
 * The resolver selects with {@linkcode selectJwk} on each call. Concurrent requests share
 * the pending import. Successful imports reuse the same `CryptoKey` for the resolver's lifetime.
 * Every failed import can be retried by the next call. Keep one resolver per trusted source and
 * replace it when that snapshot changes so removed keys do not survive rotation.
 *
 * @see https://micro509.kjanat.dev/guide/jose-cache for application-owned raw JWKS caches.
 */
export function createJwksKeyResolver(jwks: Jwks): JwsKeyResolver {
	const imported: JwkImportCache = new Map();
	return async (request) => {
		const selected = selectJwk(jwks, {
			algorithm: request.algorithm,
			...(request.kid === undefined ? {} : { kid: request.kid }),
		});
		if (!selected.ok) return selected;
		return await importCachedJwk(imported, selected.value, request.algorithm);
	};
}
