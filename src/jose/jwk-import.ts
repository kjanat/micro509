/** Import admitted verification keys and retain successful imports per JWK snapshot. @module */

import type { JoseErrorResult, JoseResult } from '#micro509/jose/errors';
import { joseFailure } from '#micro509/jose/errors';
import type { Jwks, SupportedJwkEntry } from '#micro509/jose/jwks';
import { selectJwk, unsuitableReason } from '#micro509/jose/jwks';
import type { JwsKeyResolver } from '#micro509/jose/jws';
import type { JwsAlgorithm } from '#micro509/jose/jws-profile';
import { checkJwsVerificationKey, jwsAlgorithmProfile } from '#micro509/jose/jws-profile';
import type { ImportKeyResult } from '#micro509/keys/import';
import { importBackendStage, importResult } from '#micro509/keys/import';
import { importPublicJwk } from '#micro509/keys/jwk';
import { successResult } from '#micro509/result/result';

/**
 * Imports a selected entry as a verify-only key for `algorithm`. Pass the selected algorithm
 * explicitly for every profile other than RS256. AKP requires native ML-DSA JWK import.
 */
export async function importJwkEntry(
	entry: SupportedJwkEntry,
	algorithm: JwsAlgorithm = 'RS256',
): Promise<
	JoseResult<CryptoKey, 'key_unsuitable' | 'unsupported_algorithm' | 'key_resolution_failed'>
> {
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
): Promise<ImportResult> {
	const profile = jwsAlgorithmProfile(algorithm);
	const metadata = { alg: algorithm, key_ops: ['verify'], ext: true };
	let imported: ImportKeyResult<CryptoKey> | undefined;
	if (entry.kind === 'akp') {
		// Only pass the validated public fields to the runtime, never the original JWK.
		const jwk = { kty: 'AKP', alg: algorithm, pub: entry.pub };
		imported = await importResult(() =>
			importBackendStage('jwk', (subtle) =>
				subtle.importKey('jwk', jwk, algorithm, false, ['verify']),
			),
		);
	} else if (entry.kind === 'rsa' && profile.kind === 'rsa') {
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
	if (imported?.ok) return successResult(imported.value);
	if (imported?.details?.reason === 'unsupported_algorithm') {
		return joseFailure('unsupported_algorithm', 'WebCrypto cannot import this algorithm', {
			alg: algorithm,
		});
	}
	if (imported?.code === 'provider_failure' || imported?.code === 'backend_rejected') {
		return joseFailure('key_resolution_failed', 'WebCrypto could not complete JWK import');
	}
	return joseFailure('key_unsuitable', 'The JWK cannot be imported', {
		...(entry.kid === undefined ? {} : { kid: entry.kid }),
	});
}

/** Cache identity includes the admitted algorithm, which binds the RSA import hash. */
export function jwkEntryCacheKey(entry: SupportedJwkEntry, algorithm: JwsAlgorithm): string {
	if (entry.kind === 'akp') return `${algorithm}.akp.${entry.pub}`;
	return entry.kind === 'rsa'
		? `${algorithm}.rsa.${entry.n}.${entry.e}`
		: `${algorithm}.ec.${entry.crv}.${entry.x}.${entry.y}`;
}

type ImportResult = Awaited<ReturnType<typeof importJwkEntry>>;
type Waiter = (result: ImportResult | Promise<ImportResult>) => void;

interface SharedImport {
	state:
		| { readonly kind: 'pending'; readonly waiters: Set<Waiter> }
		| { readonly kind: 'ready'; readonly result: ImportResult }
		| { readonly kind: 'failed' };
}

/** Snapshots share records. The provider promise never holds a reference to a snapshot. */
export type JwkImportCache = Map<string, SharedImport>;

function shareImport(pending: Promise<ImportResult>, waiters: Set<Waiter>): SharedImport {
	const record: SharedImport = { state: { kind: 'pending', waiters } };
	function settle(result?: ImportResult): void {
		record.state = result?.ok ? { kind: 'ready', result } : { kind: 'failed' };
		// On rejection, forward the original rejection to the current callers only.
		for (const finish of waiters) finish(result ?? pending);
		waiters.clear();
	}
	void pending.then(settle, () => settle());
	return record;
}

const cancelled = () => joseFailure('aborted', 'Key resolution was cancelled');
type Resolution = ImportResult | JoseErrorResult<'aborted'>;

// A race against the provider promise would retain each cancelled waiter until it settles.
function waitForImport(waiters: Set<Waiter>, signal?: AbortSignal): Promise<Resolution> {
	return new Promise((resolve) => {
		const abort = (): void => {
			waiters.delete(finish);
			resolve(cancelled());
		};
		const finish: Waiter = (result) => {
			signal?.removeEventListener('abort', abort);
			resolve(result);
		};
		waiters.add(finish);
		signal?.addEventListener('abort', abort, { once: true });
		if (signal?.aborted) abort();
	});
}

/** Share work only after selection has checked the current entry's metadata. */
export function importCachedJwk(
	cache: JwkImportCache,
	entry: SupportedJwkEntry,
	algorithm: JwsAlgorithm,
	signal?: AbortSignal,
	importKey: typeof importJwkEntry = importJwkEntry,
): Promise<Resolution> {
	if (signal?.aborted) return Promise.resolve(cancelled());
	const key = jwkEntryCacheKey(entry, algorithm);
	const state = cache.get(key)?.state;
	if (state?.kind === 'ready') return Promise.resolve(state.result);
	if (state?.kind === 'pending') return waitForImport(state.waiters, signal);
	const waiters = new Set<Waiter>();
	cache.set(key, shareImport(importKey(entry, algorithm), waiters));
	return waitForImport(waiters, signal);
}

/**
 * Creates a key resolver over a fixed JWK Set.
 *
 * The resolver selects with {@linkcode selectJwk} on each call. Concurrent requests share
 * the pending import. Successful imports reuse the same `CryptoKey` for the resolver's lifetime.
 * Aborting every caller still leaves the import pending. Replace the resolver to retry a
 * stalled import; this cannot stop the underlying WebCrypto operation.
 * Every failed import can be retried by the next call. Keep one resolver per trusted source and
 * replace it when that snapshot changes so removed keys do not survive rotation.
 *
 * @see https://micro509.kjanat.dev/guide/jose-cache for application-owned raw JWKS caches.
 */
export function createJwksKeyResolver(jwks: Jwks): JwsKeyResolver {
	const imported: JwkImportCache = new Map();
	return (request) => {
		const selected = selectJwk(jwks, {
			algorithm: request.algorithm,
			...(request.kid === undefined ? {} : { kid: request.kid }),
		});
		if (!selected.ok) return Promise.resolve(selected);
		return importCachedJwk(imported, selected.value, request.algorithm, request.signal);
	};
}
