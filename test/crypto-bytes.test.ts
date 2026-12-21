import { describe, expect, it } from 'bun:test';
import { createHash } from 'node:crypto';
import {
	importHmacSha256Key,
	normalizeSha2Digest,
	randomBytes,
	sha2Digest,
	sha256,
	signHmacSha256,
	verifyHmacSha256,
} from '#micro509/crypto';
import { hexToBytes, toHex } from '#micro509/der';
import { base64UrlEncode } from '#micro509/jose';
import { generateKeyPair, rebindRsaHash, verifyKeyPair } from '#micro509/keys';
import { unwrap } from '#micro509/result';
import {
	callUntyped,
	expectBuildErrorCode,
	expectRejectedErrorCode,
} from '#test/helpers/assertions';

const utf8 = new TextEncoder();

describe('SHA-2 digest names', () => {
	it.each([
		['sha256', 'SHA-256'],
		['  Sha-384 ', 'SHA-384'],
		['SHA_512', 'SHA-512'],
		['sha 512', 'SHA-512'],
	] as const)('normalizes "%s" to %s', (input, expected) => {
		expect(normalizeSha2Digest(input)).toBe(expected);
	});

	it.each(['', 'sha1', 'MD5', 'SHA--256', 'sha-256x', 'SHA-224', 'sha3-256'])(
		'rejects unsupported digest "%s"',
		(name) => {
			expect(normalizeSha2Digest(name)).toBeUndefined();
		},
	);
});

it('hashes empty input, an offset view and the RFC 7636 Appendix B verifier', async () => {
	expect(toHex(await sha256(new Uint8Array()))).toBe(
		'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
	);
	const abc = utf8.encode('_abc_').subarray(1, 4);
	const digest = await sha256(abc);
	expect(digest).toHaveLength(32);
	expect(toHex(digest)).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
	const shared = new Uint8Array(new SharedArrayBuffer(5));
	shared.set(abc, 1);
	expect(await sha256(shared.subarray(1, 4))).toEqual(digest);
	const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
	expect(base64UrlEncode(await sha256(utf8.encode(verifier)))).toBe(
		'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
	);
});

it('matches Node digests for every supported SHA-2 byte digest', async () => {
	const bytes = utf8.encode('_abc_').subarray(1, 4);
	for (const [digest, nodeName] of [
		['SHA-256', 'sha256'],
		['SHA-384', 'sha384'],
		['SHA-512', 'sha512'],
	] as const) {
		expect(toHex(await sha2Digest(digest, bytes))).toBe(
			createHash(nodeName).update(bytes).digest('hex'),
		);
	}
	await expectRejectedErrorCode(callUntyped(sha2Digest, 'SHA-1', bytes), 'unsupported_algorithm');
});

it('allocates independent random buffers and bounds each request before allocation', () => {
	const state = randomBytes(32);
	const verifier = randomBytes(32);
	expect(state.buffer).not.toBe(verifier.buffer);
	for (const bytes of [state, verifier]) {
		expect(bytes).toHaveLength(32);
		expect(base64UrlEncode(bytes)).toMatch(/^[a-zA-Z0-9_-]{43}$/);
	}
	expect(randomBytes(1)).toHaveLength(1);
	expect(randomBytes(65_536)).toHaveLength(65_536);
	for (const size of [-1, 0, 1.5, NaN, Infinity, 65_537, Number.MAX_SAFE_INTEGER]) {
		expectBuildErrorCode(() => randomBytes(size), 'invalid_length');
	}
});

describe('HMAC-SHA-256', () => {
	it('checks hash, key type and operation usage even for externally imported keys', async () => {
		const secret = utf8.encode('shared key');
		const message = new Uint8Array();
		const hmac = (hash: string, usages: KeyUsage[]) =>
			crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash }, false, usages);
		const signer = await hmac('SHA-256', ['sign']);
		const verifier = await hmac('SHA-256', ['verify']);
		const tag = unwrap(await signHmacSha256(signer, message));
		expect((await verifyHmacSha256(verifier, message, tag)).ok).toBe(true);
		const wrongHash = await hmac('SHA-384', ['sign', 'verify']);
		const aes = await crypto.subtle.importKey('raw', new Uint8Array(16), 'AES-GCM', false, [
			'encrypt',
		]);
		for (const result of [
			await importHmacSha256Key(new Uint8Array()),
			await signHmacSha256(verifier, message),
			await verifyHmacSha256(signer, message, tag),
			await signHmacSha256(wrongHash, message),
			await verifyHmacSha256(wrongHash, message, tag),
			await signHmacSha256(aes, message),
		])
			expect(result).toMatchObject({ ok: false, code: 'key_unsuitable' });
	});

	it('matches RFC 4231 cases 1 and 2 and the GitHub webhook fixture', async () => {
		for (const [secret, message, hex] of [
			[
				new Uint8Array(20).fill(0x0b),
				'Hi There',
				'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7',
			],
			[
				utf8.encode('_Jefe_').subarray(1, 5),
				'what do ya want for nothing?',
				'5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843',
			],
			[
				utf8.encode("It's a Secret to Everybody"),
				'Hello, World!',
				'757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17',
			],
		] as const) {
			const key = unwrap(await importHmacSha256Key(secret));
			expect(key.extractable).toBe(false);
			const payload = utf8.encode(` ${message} `).subarray(1, -1);
			const tag = unwrap(await signHmacSha256(key, payload));
			expect(toHex(tag)).toBe(hex);
			const received = hexToBytes(`00${hex}ff`).subarray(1, -1);
			expect(unwrap(await verifyHmacSha256(key, payload, received))).toBe(true);
		}
	});

	it('rejects altered bytes, wrong secrets and non-full tags', async () => {
		const key = unwrap(await importHmacSha256Key(utf8.encode('secret')));
		const other = unwrap(await importHmacSha256Key(utf8.encode('other')));
		const payload = utf8.encode('raw body');
		const tag = unwrap(await signHmacSha256(key, payload));
		for (const result of [
			await verifyHmacSha256(key, utf8.encode('raw body\n'), tag),
			await verifyHmacSha256(other, payload, tag),
			await verifyHmacSha256(key, payload, tag.subarray(0, 16)),
			await verifyHmacSha256(key, payload, new Uint8Array(33)),
		])
			expect(result).toMatchObject({ ok: false, code: 'tag_mismatch' });
	});
});

it.serial('reports missing WebCrypto without exposing provider messages or bytes', async () => {
	const secret = utf8.encode('private-marker');
	const message = utf8.encode('body-marker');
	const key = unwrap(await importHmacSha256Key(secret));
	const tag = unwrap(await signHmacSha256(key, message));
	const { publicKey, privateKey } = await generateKeyPair({ kind: 'rsa', hash: 'SHA-256' });
	// Restore the real provider before yielding to the event loop, even if an assertion fails.
	function withoutCrypto() {
		const descriptor = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
		if (!descriptor) throw new Error('Expected the WebCrypto global');
		try {
			Reflect.deleteProperty(globalThis, 'crypto');
			expectBuildErrorCode(() => randomBytes(32), 'random_unavailable');
			return [
				importHmacSha256Key(secret),
				signHmacSha256(key, message),
				verifyHmacSha256(key, message, tag),
				verifyKeyPair(publicKey, privateKey),
				rebindRsaHash(privateKey, 'SHA-384'),
			];
		} finally {
			Object.defineProperty(globalThis, 'crypto', descriptor);
		}
	}
	for (const result of await Promise.all(withoutCrypto())) {
		expect(result).toMatchObject({ ok: false, code: 'provider_failure' });
		expect(JSON.stringify(result)).not.toMatch(/private-marker|body-marker|subtle API/);
	}
});
