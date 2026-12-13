import { describe, expect, it } from 'bun:test';
import { exportJWK, generateKeyPair } from 'jose';
import type { JwsAlgorithm, JwsKeyResolver } from '#micro509/jose';
import {
	createJwksKeyResolver,
	createRemoteJwksKeyResolver,
	DEFAULT_JWKS_LIMITS,
	parseJwks,
	signCompactJws,
	validateJwks,
	verifyCompactJws,
	verifyJwt,
} from '#micro509/jose';
import { base64UrlEncode } from '#micro509/jose/codecs/base64url';
import { joseFailure } from '#micro509/jose/errors';
import { importJwkEntry } from '#micro509/jose/jwk-import';
import { remoteResolver } from '#micro509/jose/remote-jwks';
import { unwrap } from '#micro509/result';

const algorithm = 'ML-DSA-87';
const url = 'https://issuer.example/jwks.json';
const encoder = new TextEncoder();
const payload = encoder.encode('{}');

async function publicEntry(kid: string) {
	const pair = await generateKeyPair(algorithm);
	const { pub } = await exportJWK(pair.publicKey);
	if (typeof pub !== 'string') throw new Error('Expected an AKP public key');
	return { kty: 'AKP', alg: algorithm, pub, kid, key_ops: ['verify'], ext: true };
}

function resolve(resolver: JwsKeyResolver, kid: string) {
	return resolver({ algorithm, kid, header: { alg: algorithm, kid, members: {} } });
}

describe('JWKS rotation with public AKP keys', () => {
	it('bounds the response by UTF-8 bytes independently of key count', async () => {
		const keys = await Promise.all(Array.from({ length: 19 }, (_, i) => publicEntry(String(i))));
		const compact = JSON.stringify({ keys });
		const bytes = encoder.encode(compact).byteLength;
		expect(bytes).toBe(67_260);
		expect(keys.length).toBeLessThan(DEFAULT_JWKS_LIMITS.maxKeys);
		expect(parseJwks(compact)).toMatchObject({ code: 'limit_exceeded' });
		expect(validateJwks({ keys })).toMatchObject({ code: 'limit_exceeded' });
		expect(parseJwks(compact, { maxBytes: bytes }).ok).toBe(true);
		expect(validateJwks({ keys }, { maxBytes: bytes }).ok).toBe(true);
		const remote = (body: string, maxResponseBytes?: number) =>
			createRemoteJwksKeyResolver({
				url,
				maxResponseBytes,
				transport: async () => new Response(body),
			});
		expect(await resolve(remote(compact), '0')).toMatchObject({
			code: 'jwks_malformed',
			details: { maxResponseBytes: 65_536 },
		});
		expect((await resolve(remote(compact, bytes), '0')).ok).toBe(true);

		const smaller = JSON.stringify({ keys: keys.slice(0, 18), label: 'café' });
		const exact = smaller + ' '.repeat(65_536 - encoder.encode(smaller).byteLength);
		expect(parseJwks(exact).ok).toBe(true);
		expect((await resolve(remote(exact), '0')).ok).toBe(true);
		expect(parseJwks(`${exact} `)).toMatchObject({ code: 'limit_exceeded' });
		const { privateKey } = await generateKeyPair(algorithm);
		const token = await signCompactJws({ algorithm, privateKey, payload, header: { kid: '0' } });
		expect(
			await verifyCompactJws(token, {
				algorithms: [algorithm],
				key: remote(`${exact} `),
				tokenType: { absent: true },
			}),
		).toMatchObject({ code: 'jwks_malformed', details: { maxResponseBytes: 65_536 } });
	});

	it('shares pending imports, reuses unchanged keys and drops retired keys on refresh', async () => {
		const [keep, retire, add] = await Promise.all([
			publicEntry('stay'),
			publicEntry('old'),
			publicEntry('new'),
		]);
		let now = 0;
		let hits = 0;
		const resolver = createRemoteJwksKeyResolver({
			url,
			now: () => now,
			cooldownMs: 10,
			defaultTtlMs: 1000,
			transport: async () => Response.json({ keys: ++hits === 1 ? [keep, retire] : [keep, add] }),
		});
		const [first, second] = await Promise.all([
			resolve(resolver, 'stay'),
			resolve(resolver, 'stay'),
		]);
		const original = unwrap(first);
		expect(unwrap(second)).toBe(original);
		expect((await resolve(resolver, 'old')).ok).toBe(true);
		expect(hits).toBe(1);
		now = 11;
		expect((await resolve(resolver, 'new')).ok).toBe(true);
		expect(unwrap(await resolve(resolver, 'stay'))).toBe(original);
		expect(await resolve(resolver, 'old')).toMatchObject({ code: 'key_not_found' });
		expect(hits).toBe(2);
		now = 1012;
		expect(unwrap(await resolve(resolver, 'stay'))).not.toBe(original);
		expect(hits).toBe(3);
	});

	it('carries one pending import through refresh and retries failure without fetching', async () => {
		const keep = await publicEntry('keep');
		const started = Promise.withResolvers<void>();
		const release = Promise.withResolvers<void>();
		let hits = 0;
		let imports = 0;
		let now = 0;
		const resolver = remoteResolver(
			{
				url,
				now: () => now,
				cooldownMs: 10,
				transport: async () => {
					hits++;
					return Response.json({ keys: [keep] });
				},
			},
			async (entry, alg) => {
				if (++imports === 1) {
					started.resolve();
					await release.promise;
					return joseFailure('key_unsuitable', 'Temporary provider refusal');
				}
				return importJwkEntry(entry, alg);
			},
		);
		const controller = new AbortController();
		const cancelled = resolver({
			algorithm,
			kid: 'keep',
			header: { alg: algorithm, members: {} },
			signal: controller.signal,
		});
		await started.promise;
		const original = resolve(resolver, 'keep');
		now = 11;
		expect(await resolve(resolver, 'missing')).toMatchObject({ code: 'key_not_found' });
		const carried = resolve(resolver, 'keep');
		controller.abort();
		expect(await cancelled).toMatchObject({ code: 'aborted' });
		expect(imports).toBe(1);
		release.resolve();
		for (const result of await Promise.all([original, carried])) {
			expect(result).toMatchObject({ code: 'key_unsuitable' });
		}
		const retry = unwrap(await resolve(resolver, 'keep'));
		expect(unwrap(await resolve(resolver, 'keep'))).toBe(retry);
		expect(imports).toBe(2);
		expect(hits).toBe(2);
	});

	it('shares a stalled import after all callers leave until the resolver is replaced', async () => {
		const entry = await publicEntry('keep');
		const started = Promise.withResolvers<void>();
		const release = Promise.withResolvers<void>();
		let now = 0;
		let hits = 0;
		let imports = 0;
		const config = {
			url,
			now: () => now,
			cooldownMs: 10,
			transport: async () => {
				hits++;
				return Response.json({ keys: [entry] });
			},
		};
		const provider: typeof importJwkEntry = async (selected, alg) => {
			if (++imports === 1) {
				started.resolve();
				await release.promise;
			}
			return importJwkEntry(selected, alg);
		};
		const resolver = remoteResolver(config, provider);
		const controller = new AbortController();
		const wait = () =>
			resolver({
				algorithm,
				kid: 'keep',
				header: { alg: algorithm, kid: 'keep', members: {} },
				signal: controller.signal,
			});
		const callers = [wait(), wait()];
		await started.promise;
		controller.abort();
		for (const result of await Promise.all(callers))
			expect(result).toMatchObject({ code: 'aborted' });

		now = 11;
		expect(await resolve(resolver, 'missing')).toMatchObject({ code: 'key_not_found' });
		const rejoined = resolve(resolver, 'keep');
		const replacement = remoteResolver(config, provider);
		const fresh = unwrap(await resolve(replacement, 'keep'));
		expect(hits).toBe(3);
		expect(imports).toBe(2);

		release.resolve();
		const original = unwrap(await rejoined);
		expect(original).not.toBe(fresh);
		expect(unwrap(await resolve(resolver, 'keep'))).toBe(original);
		expect(unwrap(await resolve(replacement, 'keep'))).toBe(fresh);
		expect(imports).toBe(2);
	});

	it('honours an in-flight selection but checks refreshed metadata for new calls', async () => {
		const entry = await publicEntry('key');
		const started = Promise.withResolvers<void>();
		const release = Promise.withResolvers<void>();
		let now = 0;
		let imports = 0;
		const resolver = remoteResolver(
			{
				url,
				now: () => now,
				cooldownMs: 10,
				transport: async () =>
					Response.json({ keys: [now === 0 ? entry : { ...entry, use: 'enc' }] }),
			},
			async (selected, alg) => {
				imports++;
				started.resolve();
				await release.promise;
				return importJwkEntry(selected, alg);
			},
		);
		const original = resolve(resolver, 'key');
		await started.promise;
		now = 11;
		expect(await resolve(resolver, 'missing')).toMatchObject({ code: 'key_not_found' });
		expect(await resolve(resolver, 'key')).toMatchObject({ code: 'key_unsuitable' });
		release.resolve();
		expect((await original).ok).toBe(true);
		expect(await resolve(resolver, 'key')).toMatchObject({ code: 'key_unsuitable' });
		expect(imports).toBe(1);
	});

	it('retries a rejected provider promise', async () => {
		const entry = await publicEntry('key');
		let calls = 0;
		const resolver = remoteResolver(
			{ url, transport: async () => Response.json({ keys: [entry] }) },
			async (selected, alg) => {
				if (++calls === 1) throw new Error('import rejected');
				return importJwkEntry(selected, alg);
			},
		);
		expect(await resolve(resolver, 'key').catch((error: unknown) => error)).toEqual(
			new Error('import rejected'),
		);
		expect((await resolve(resolver, 'key')).ok).toBe(true);
	});
});

function token(alg: JwsAlgorithm, bytes: number): string {
	const header = base64UrlEncode(
		encoder.encode(JSON.stringify({ alg, typ: 'JWT', kid: 'missing' })),
	);
	return `${header}.${base64UrlEncode(payload)}.${base64UrlEncode(new Uint8Array(bytes))}`;
}

describe('signature width before key resolution', () => {
	for (const [alg, width] of [
		['ML-DSA-44', 2420],
		['ML-DSA-65', 3309],
		['ML-DSA-87', 4627],
		['ES256', 64],
		['ES384', 96],
	] as const) {
		it(`refuses short and long ${alg} signatures without calling the resolver`, async () => {
			let calls = 0;
			const local = createJwksKeyResolver(unwrap(validateJwks({ keys: [] })));
			const key: JwsKeyResolver = (request) => {
				calls++;
				return local(request);
			};
			const options = { algorithms: [alg], key, tokenType: 'JWT' } as const;
			for (const length of [width - 1, width + 1]) {
				expect(await verifyCompactJws(token(alg, length), options)).toMatchObject({
					code: 'invalid_signature',
				});
			}
			expect(
				await verifyCompactJws(token(alg, 1), { ...options, tokenType: 'other' }),
			).toMatchObject({ code: 'token_type_mismatch' });
			expect(
				await verifyCompactJws(token(alg, 1), { ...options, algorithms: ['RS256'] }),
			).toMatchObject({ code: 'algorithm_not_allowed' });
			expect(calls).toBe(0);
			expect(await verifyCompactJws(token(alg, width), options)).toMatchObject({
				code: 'key_not_found',
			});
			expect(calls).toBe(1);
		});
	}

	it('preserves the remote refresh for the next token and resolves RSA before checking width', async () => {
		let hits = 0;
		const key = createRemoteJwksKeyResolver({
			url,
			transport: async () => {
				hits++;
				return Response.json({ keys: [] });
			},
		});
		expect(
			await verifyJwt(token(algorithm, 4626), {
				algorithms: [algorithm],
				key,
				tokenType: 'JWT',
				claims: { issuer: 'issuer', audience: 'audience' },
			}),
		).toMatchObject({ code: 'invalid_signature' });
		expect(hits).toBe(0);
		expect(
			await verifyCompactJws(token('RS256', 1), { algorithms: ['RS256'], key, tokenType: 'JWT' }),
		).toMatchObject({ code: 'key_not_found' });
		expect(hits).toBe(1);
	});
});
