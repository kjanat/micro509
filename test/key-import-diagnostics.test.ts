import { expect, it } from 'bun:test';
import { execFileSync } from 'node:child_process';
import { importPrivateKeyPem as rootImport } from '#micro509';
import {
	bitString,
	concatBytes,
	integerFromNumber,
	objectIdentifier,
	octetString,
	sequence,
	tlv,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import { signJwt, verifyJwt } from '#micro509/jose';
import {
	derivePublicKey,
	exportEncryptedPkcs1Pem,
	exportEncryptedPkcs8Pem,
	exportEncryptedSec1Pem,
	exportPkcs1Der,
	exportPkcs1Pem,
	exportPkcs8Der,
	exportSec1Der,
	exportSec1Pem,
	generateKeyPair,
	importEncryptedPkcs8Pem,
	importPkcs1DerOrThrow,
	importPkcs1Pem,
	importPkcs1PemOrThrow,
	importPkcs8Base64,
	importPkcs8Base64OrThrow,
	importPkcs8Der,
	importPkcs8Pem,
	importPkcs8PemOrThrow,
	importPrivateJwk,
	importPrivateJwkOrThrow,
	importPrivateKeyPem,
	importPrivateKeyPemOrThrow,
	importPublicJwk,
	importPublicJwkOrThrow,
	importSec1Der,
	importSec1DerOrThrow,
	importSec1PemOrThrow,
	importSpkiBase64OrThrow,
	importSpkiDer,
	importSpkiPem,
	importSpkiPemOrThrow,
} from '#micro509/keys';
import { pemEncode } from '#micro509/pem';
import { isResultError, unwrap } from '#micro509/result';
import { callUntyped } from '#test/helpers/assertions';
import { childAt, hexToBytes } from '#test/helpers/der';
import { joseTestKeys } from '#test/helpers/jose';
import { openSslAvailable } from '#test/oracles/openssl-availability';

it.each(['P-256', 'P-384', 'P-521'] as const)(
	'checks both the x coordinate and y parity of a compressed %s public key in OneAsymmetricKey',
	async (curve) => {
		const pair = await generateKeyPair({ kind: 'ecdsa', curve });
		const pkcs8 = await exportPkcs8Der(pair.privateKey);
		const point = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
		const x = point.subarray(1, (point.length + 1) / 2);
		const parity = Number(point.at(-1)) & 1;
		function withPoint(prefix: number, coordinate: Uint8Array) {
			return sequence([
				integerFromNumber(1),
				childAt(pkcs8, 1),
				childAt(pkcs8, 2),
				tlv(0x81, concatBytes([Uint8Array.of(0, prefix), coordinate])),
			]);
		}

		const matching = withPoint(2 + parity, x);
		expect(unwrap(await importPkcs8Der(matching)).type).toBe('private');
		const protectedKey = unwrap(
			await importPrivateKeyPem(pemEncode('PRIVATE KEY', matching), undefined, {
				extractable: false,
			}),
		);
		expect(protectedKey.extractable).toBe(false);

		for (const invalid of [
			withPoint(3 - parity, x),
			withPoint(2 + parity, new Uint8Array(x.length)),
			withPoint(2 + parity, x.subarray(1)),
			withPoint(5, x),
		]) {
			expect(await importPkcs8Der(invalid)).toMatchObject({
				code: 'malformed',
				details: { reason: 'public_key_mismatch' },
			});
		}
	},
);

const [rsa] = await joseTestKeys();
const ec = await generateKeyPair({ kind: 'ecdsa', curve: 'P-256' });

async function assertPkcs8ExportDenied(key: CryptoKey): Promise<void> {
	const error: unknown = await crypto.subtle
		.exportKey('pkcs8', key)
		.catch((error: unknown) => error);
	expect(error).toHaveProperty('name', 'InvalidAccessError');
}

it('bounds the original private PEM before scanning, including metadata and whitespace', async () => {
	for (const key of [await exportPkcs1Pem(rsa.privateKey), await rsa.exportPkcs8Pem()]) {
		const pem = `🔑\n${key} `;
		const options = { maxInputChars: pem.length, extractable: false };
		expect(unwrap(await importPrivateKeyPem(pem, undefined, options)).extractable).toBe(false);
		expect((await importPrivateKeyPemOrThrow(pem, undefined, options)).extractable).toBe(false);
		expect(await importPrivateKeyPem(`${pem} `, undefined, options)).toMatchObject({
			code: 'limit_exceeded',
			details: { stage: 'pem', reason: 'input_too_large' },
		});
	}
});

it('reports a size refusal before malformed armor and distinguishes invalid limits', async () => {
	const pem = '-----BEGIN PRIVATE KEY-----\nprivate-marker';
	for (const [maxInputChars, code, reason] of [
		[pem.length - 1, 'limit_exceeded', 'input_too_large'],
		...[0, -1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1].map(
			(limit) => [limit, 'malformed', 'invalid_input_limit'] as const,
		),
	] as const) {
		const options = { maxInputChars };
		const result = await importPrivateKeyPem(pem, undefined, options);
		expect(result).toMatchObject({ ok: false, code, details: { stage: 'pem', reason } });
		expect(JSON.stringify(result)).not.toContain('private-marker');
		const error = await importPrivateKeyPemOrThrow(pem, undefined, options).catch(
			(cause: unknown) => cause,
		);
		if (!isResultError(error)) throw new Error('Expected a typed key import failure');
		expect(error.error).toMatchObject({ code, details: { stage: 'pem', reason } });
		expect(error.message).not.toContain('private-marker');
	}
	expect(await importPrivateKeyPem(pem)).toMatchObject({ code: 'malformed' });
});

it('dispatches single private-key labels using existing importers, inference and explicit descriptors', async () => {
	expect(rootImport).toBe(importPrivateKeyPem);
	const cases = [
		[await rsa.exportPkcs8Pem(), rsa.publicKey],
		[await exportPkcs1Pem(rsa.privateKey), rsa.publicKey],
		[await exportSec1Pem(ec.privateKey), ec.publicKey],
	] as const;
	for (const [pem, publicKey] of cases) {
		const key = unwrap(await importPrivateKeyPem(`metadata\n${pem}`));
		const algorithm = key.algorithm.name === 'ECDSA' ? 'ES256' : 'RS256';
		const token = await signJwt({
			privateKey: key,
			algorithm,
			claims: { iss: 'a', aud: 'b', exp: 200 },
		});
		expect(
			(
				await verifyJwt(token, {
					key: publicKey,
					algorithms: [algorithm],
					tokenType: { unchecked: true },
					claims: { issuer: 'a', audience: 'b', now: () => new Date(100_000) },
				})
			).ok,
		).toBe(true);
	}
	const sha512 = unwrap(
		await importPrivateKeyPem(await exportPkcs1Pem(rsa.privateKey), {
			kind: 'rsa',
			scheme: 'oaep',
			hash: 'SHA-512',
		}),
	);
	expect(sha512.algorithm).toMatchObject({ name: 'RSA-OAEP', hash: { name: 'SHA-512' } });
	expect(sha512.usages).toEqual(['decrypt']);
	const ed = await generateKeyPair({ kind: 'ed25519' });
	expect(unwrap(await importPrivateKeyPem(await ed.exportPkcs8Pem())).algorithm.name).toBe(
		'Ed25519',
	);
});

it('imports non-extractable private keys from every supported PEM container on request', async () => {
	const ed25519PublicKeyHex = 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';
	const oneAsymmetricKeyV2Pem = (publicKeyHex: string) =>
		pemEncode(
			'PRIVATE KEY',
			hexToBytes(
				'3053020101300506032b657004220420' +
					'9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60' +
					`a000812100${publicKeyHex}`,
			),
		);
	const ed25519PublicKey = await crypto.subtle.importKey(
		'raw',
		new Uint8Array(hexToBytes(ed25519PublicKeyHex)),
		'Ed25519',
		true,
		['verify'],
	);
	const rsaSignature = { name: 'RSASSA-PKCS1-v1_5' };
	const cases = [
		[await rsa.exportPkcs8Pem(), rsa.publicKey, rsaSignature],
		[await exportPkcs1Pem(rsa.privateKey), rsa.publicKey, rsaSignature],
		[await exportSec1Pem(ec.privateKey), ec.publicKey, { name: 'ECDSA', hash: 'SHA-256' }],
		[oneAsymmetricKeyV2Pem(ed25519PublicKeyHex), ed25519PublicKey, { name: 'Ed25519' }],
	] as const;
	const message = new TextEncoder().encode('micro509');
	for (const [pem, publicKey, signature] of cases) {
		const nonExtractable = unwrap(
			await importPrivateKeyPem(pem, undefined, { extractable: false }),
		);
		expect(nonExtractable.extractable).toBe(false);
		expect(
			(await importPrivateKeyPemOrThrow(pem, undefined, { extractable: false })).extractable,
		).toBe(false);
		expect(
			await crypto.subtle.verify(
				signature,
				publicKey,
				await crypto.subtle.sign(signature, nonExtractable, message),
				message,
			),
		).toBe(true);
		await assertPkcs8ExportDenied(nonExtractable);

		const deriveError: unknown = await derivePublicKey(nonExtractable).catch(
			(error: unknown) => error,
		);
		expect(isResultError(deriveError)).toBe(true);
		expect(deriveError).toHaveProperty('code', 'key_not_extractable');
		expect(unwrap(await importPrivateKeyPem(pem)).extractable).toBe(true);
		expect(
			(await importPrivateKeyPemOrThrow(pem, undefined, { extractable: true })).extractable,
		).toBe(true);
	}
	const mismatchedPublicKeyHex = `${ed25519PublicKeyHex.slice(0, -2)}1b`;
	for (const extractable of [true, false])
		expect(
			await importPrivateKeyPem(oneAsymmetricKeyV2Pem(mismatchedPublicKeyHex), undefined, {
				extractable,
			}),
		).toMatchObject({
			code: 'malformed',
			details: { container: 'pkcs8', stage: 'asn1', reason: 'public_key_mismatch' },
		});
});

it('decrypts with a non-extractable PKCS#1 key imported as RSA-OAEP with SHA-512', async () => {
	const algorithm = { kind: 'rsa', scheme: 'oaep', hash: 'SHA-512' } as const;
	const privateKey = unwrap(
		await importPrivateKeyPem(await exportPkcs1Pem(rsa.privateKey), algorithm, {
			extractable: false,
		}),
	);
	const publicKey = await importSpkiPemOrThrow(await rsa.exportSpkiPem(), algorithm);

	expect(privateKey.algorithm).toMatchObject({ name: 'RSA-OAEP', hash: { name: 'SHA-512' } });
	expect(privateKey.usages).toEqual(['decrypt']);
	expect(privateKey.extractable).toBe(false);

	const message = new TextEncoder().encode('micro509');
	const ciphertext = await crypto.subtle.encrypt('RSA-OAEP', publicKey, message);
	const plaintext = await crypto.subtle.decrypt('RSA-OAEP', privateKey, ciphertext);
	expect(new Uint8Array(plaintext)).toEqual(message);
	await assertPkcs8ExportDenied(privateKey);
});

it('signs with a non-extractable PKCS#8 key imported as RSA-PSS with SHA-384', async () => {
	const algorithm = { kind: 'rsa', scheme: 'pss', hash: 'SHA-384' } as const;
	const privateKey = await importPrivateKeyPemOrThrow(await rsa.exportPkcs8Pem(), algorithm, {
		extractable: false,
	});
	const publicKey = await importSpkiPemOrThrow(await rsa.exportSpkiPem(), algorithm);

	expect(privateKey.algorithm).toMatchObject({ name: 'RSA-PSS', hash: { name: 'SHA-384' } });
	expect(privateKey.usages).toEqual(['sign']);
	expect(privateKey.extractable).toBe(false);

	const message = new TextEncoder().encode('micro509');
	const pss = { name: 'RSA-PSS', saltLength: 48 };
	const signature = await crypto.subtle.sign(pss, privateKey, message);
	expect(await crypto.subtle.verify(pss, publicKey, signature, message)).toBe(true);
	await assertPkcs8ExportDenied(privateKey);
});

it('rejects bundles, unsupported containers, encrypted keys, broken armor and family/curve mismatches', async () => {
	const pem = await rsa.exportPkcs8Pem();
	const cases = [
		[pem + pem, 'multiple_blocks'],
		[pem + pemEncode('CERTIFICATE', Uint8Array.of(1)), 'multiple_blocks'],
		['', 'unsupported_container'],
		[await rsa.exportSpkiPem(), 'unsupported_container'],
		[pemEncode('OPENSSH PRIVATE KEY', Uint8Array.of(1)), 'unsupported_container'],
		[
			await exportEncryptedPkcs8Pem(rsa.privateKey, { password: 'secret', iterations: 1 }),
			'encrypted_key',
		],
		[await exportEncryptedPkcs1Pem(rsa.privateKey, { password: 'secret' }), 'encrypted_key'],
		[await exportEncryptedSec1Pem(ec.privateKey, { password: 'secret' }), 'encrypted_key'],
	] as const;
	for (const [input, reason] of cases)
		expect(await importPrivateKeyPem(input)).toMatchObject({
			code: 'malformed',
			details: { stage: 'container', reason },
		});
	expect(
		await importPrivateKeyPem('-----BEGIN PRIVATE KEY-----\nAA==\n-----END PUBLIC KEY-----'),
	).toMatchObject({ details: { stage: 'pem', reason: 'invalid_armor' } });
	for (const input of [pem, await exportPkcs1Pem(rsa.privateKey)])
		expect(await importPrivateKeyPem(input, { kind: 'ecdsa', curve: 'P-256' })).toMatchObject({
			details: { stage: 'algorithm', reason: 'algorithm_mismatch' },
		});
	expect(
		await importPrivateKeyPem(await exportSec1Pem(ec.privateKey), { kind: 'rsa' }),
	).toMatchObject({ details: { stage: 'algorithm', reason: 'algorithm_mismatch' } });
	expect(
		await importPrivateKeyPem(await exportSec1Pem(ec.privateKey), {
			kind: 'ecdsa',
			curve: 'P-384',
		}),
	).toMatchObject({ details: { stage: 'algorithm', reason: 'algorithm_mismatch' } });
});

it('imports an Ed25519 PKCS#8 file with the whole-input policy', async () => {
	const pair = await generateKeyPair({ kind: 'ed25519' });
	const pem = await pair.exportPkcs8Pem();
	const algorithm = { kind: 'ed25519' } as const;
	const options = { wholeInput: true } as const;
	const crlf = pem.replaceAll('\n', '\r\n');
	const imported = unwrap(await importPkcs8Pem(crlf, algorithm, options));
	const inferred = await importPkcs8PemOrThrow(crlf.trimEnd(), undefined, options);
	const message = Uint8Array.of(1, 2, 3);
	const signature = await crypto.subtle.sign('Ed25519', imported, message);
	expect(await crypto.subtle.verify('Ed25519', pair.publicKey, signature, message)).toBe(true);
	expect(inferred.algorithm.name).toBe('Ed25519');

	const withPreamble = `fixture note\n${pem}`;
	expect(await importPkcs8Pem(withPreamble, algorithm)).toMatchObject({ ok: true });
	expect(await importPkcs8Pem(withPreamble, algorithm, options)).toMatchObject({
		ok: false,
		code: 'malformed',
		details: { container: 'pkcs8', stage: 'pem', reason: 'invalid_armor' },
	});
	expect(await importPkcs8Pem(pem + pem, algorithm, options)).toMatchObject({
		ok: false,
		code: 'malformed',
	});
});

it('rejects PKCS#8 PEM errors through the returned promise in either mode', async () => {
	const pair = await generateKeyPair({ kind: 'ed25519' });
	const pem = await pair.exportPkcs8Pem();
	const badBase64 = '-----BEGIN PRIVATE KEY-----\nAB==\n-----END PRIVATE KEY-----';
	const wholeInput = { wholeInput: true } as const;
	const cases = [
		['not a pem', undefined, 'pem', 'invalid_armor'],
		[`fixture note\n${pem}`, wholeInput, 'pem', 'invalid_armor'],
		[badBase64, undefined, 'base64', 'invalid_base64'],
		[badBase64, wholeInput, 'base64', 'invalid_base64'],
	] as const;
	for (const [input, options, stage, reason] of cases) {
		const failure: unknown = await importPkcs8PemOrThrow(input, undefined, options).catch(
			(error: unknown) => error,
		);
		if (!isResultError(failure)) throw new Error('Expected a typed key import failure');
		expect(failure.code).toBe('malformed');
		expect(failure.error.details).toMatchObject({ container: 'pkcs8', stage, reason });
	}
});

it('rejects SPKI, PKCS#1, SEC 1 and base64 decoding errors through the returned promise', async () => {
	const cases = [
		[() => importSpkiPemOrThrow('not a pem'), 'spki', 'pem', 'invalid_armor'],
		[() => importPkcs1PemOrThrow('not a pem'), 'pkcs1', 'pem', 'invalid_armor'],
		[() => importSec1PemOrThrow('not a pem'), 'sec1', 'pem', 'invalid_armor'],
		[() => importSpkiBase64OrThrow('@@@@'), 'spki', 'base64', 'invalid_base64'],
		[() => importPkcs8Base64OrThrow('@@@@'), 'pkcs8', 'base64', 'invalid_base64'],
	] as const;
	for (const [importKey, container, stage, reason] of cases) {
		const failure: unknown = await importKey().catch((error: unknown) => error);
		if (!isResultError(failure)) throw new Error('Expected a typed key import failure');
		expect(failure.code).toBe('malformed');
		expect(failure.error.details).toMatchObject({ container, stage, reason });
	}
});

it('reports safe stages through result.error, flattened result, OrThrow and unwrap', async () => {
	const badBody = '-----BEGIN PRIVATE KEY-----\nAB==\n-----END PRIVATE KEY-----';
	const badDer = pemEncode('PRIVATE KEY', Uint8Array.of(0x30, 0));
	for (const [input, stage, reason] of [
		[badBody, 'base64', 'invalid_base64'],
		[badDer, 'asn1', 'invalid_asn1'],
	] as const) {
		const result = await importPkcs8Pem(input);
		expect(result).toMatchObject({
			code: 'malformed',
			details: { container: 'pkcs8', stage, reason },
		});
		if (result.ok) throw new Error('unexpected import');
		expect(result.details).toEqual(result.error.details);
		for (const run of [
			() => importPkcs8PemOrThrow(input),
			async () => unwrap(result),
			() => importPrivateKeyPemOrThrow(input),
		]) {
			try {
				await run();
				throw new Error('unexpected success');
			} catch (error) {
				expect(isResultError(error)).toBe(true);
				if (!isResultError(error)) throw error;
				expect(error.error.details).toMatchObject({ stage, reason });
			}
		}
		expect(JSON.stringify(result)).not.toContain(input);
	}
	expect(await importPkcs8Pem('broken')).toMatchObject({
		details: { stage: 'pem', reason: 'invalid_armor' },
	});
	expect(await importPkcs8Base64('AB==')).toMatchObject({
		details: { stage: 'base64', reason: 'invalid_base64' },
	});
	expect(await importSpkiPem('broken')).toMatchObject({
		details: { container: 'spki', stage: 'pem' },
	});
	expect(await importSec1Der(Uint8Array.of(0x30, 0))).toMatchObject({
		details: { container: 'sec1', stage: 'asn1' },
	});
});

it('separates ASN.1, unsupported algorithm, explicit mismatch and backend refusal without native prose', async () => {
	const oid = objectIdentifier(OIDS.sha256);
	const unsupported = sequence([sequence([oid]), bitString(Uint8Array.of(1))]);
	expect(await importSpkiDer(unsupported)).toMatchObject({
		details: { stage: 'algorithm', reason: 'unsupported_algorithm' },
	});
	expect(
		await importSpkiDer(await rsa.exportSpkiDer(), { kind: 'ecdsa', curve: 'P-256' }),
	).toMatchObject({ details: { stage: 'algorithm', reason: 'algorithm_mismatch' } });
	const invalidPoint = {
		kty: 'EC',
		crv: 'P-256',
		x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
		y: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
	};
	const backend = await importPublicJwk(invalidPoint, { kind: 'ecdsa', curve: 'P-256' });
	expect(backend).toMatchObject({
		details: { stage: 'backend', reason: 'backend_rejected', container: 'jwk' },
	});
	expect(JSON.stringify(backend)).not.toContain(invalidPoint.x);
	const overlongOid = Uint8Array.of(0x06, 66, 42, ...new Array<number>(64).fill(0x81), 0);
	const limited = sequence([sequence([overlongOid]), bitString(Uint8Array.of(1))]);
	expect(await importSpkiDer(limited)).toMatchObject({
		code: 'limit_exceeded',
		details: { stage: 'asn1', reason: 'decode_limit' },
	});
	const badPkcs8 = sequence([integerFromNumber(0), sequence([oid]), octetString(Uint8Array.of(1))]);
	expect(await importPkcs8Der(badPkcs8)).toMatchObject({
		details: { stage: 'algorithm', reason: 'unsupported_algorithm' },
	});
});

it('keeps encrypted-import codes and lets programmer errors escape', async () => {
	const encrypted = await exportEncryptedPkcs8Pem(ec.privateKey, {
		password: 'secret',
		iterations: 2,
	});
	expect(await importEncryptedPkcs8Pem(encrypted, 'wrong')).toMatchObject({
		code: 'invalid_password',
	});
	expect(
		await importEncryptedPkcs8Pem(encrypted, 'secret', undefined, { maxKdfIterations: 1 }),
	).toMatchObject({ code: 'kdf_iterations_exceeded' });
	let rejected: unknown;
	try {
		await callUntyped(importPrivateKeyPem, 42);
	} catch (error) {
		rejected = error;
	}
	expect(rejected).toBeInstanceOf(TypeError);
});

it.skipIf(!openSslAvailable)(
	'preserves valid multiprime RSA imports through PKCS1 and label dispatch',
	async () => {
		const pem = execFileSync('openssl', ['genrsa', '-traditional', '-primes', '3', '2048'], {
			encoding: 'utf8',
			stdio: ['ignore', 'pipe', 'pipe'],
		});
		for (const result of [await importPkcs1Pem(pem), await importPrivateKeyPem(pem)]) {
			// Backends may not implement multiprime RSA; the container parser must allow its valid shape.
			if (!result.ok) {
				expect(result.details?.stage).toBe('backend');
				continue;
			}
			const signature = await crypto.subtle.sign(
				'RSASSA-PKCS1-v1_5',
				result.value,
				new Uint8Array(1),
			);
			expect(signature.byteLength).toBe(256);
		}
	},
);

it('maps native JWK key_ops validation into structured backend refusals', async () => {
	for (const pair of [rsa, ec]) {
		const publicJwk = { ...(await pair.exportPublicJwk()), key_ops: ['bogus'] };
		const privateJwk = { ...(await pair.exportPrivateJwk()), key_ops: ['bogus'] };
		for (const result of [await importPublicJwk(publicJwk), await importPrivateJwk(privateJwk)]) {
			expect(result).toMatchObject({
				code: 'malformed',
				details: { container: 'jwk', stage: 'backend', reason: 'backend_rejected' },
			});
			if (!result.ok) expect(result.error.details).toEqual(result.details);
		}
		for (const run of [
			() => importPublicJwkOrThrow(publicJwk),
			() => importPrivateJwkOrThrow(privateJwk),
		]) {
			let rejected: unknown;
			try {
				await run();
			} catch (error) {
				rejected = error;
			}
			expect(isResultError(rejected)).toBe(true);
			if (!isResultError(rejected)) throw new Error('expected coded backend refusal');
			expect(rejected.error).toMatchObject({
				code: 'malformed',
				details: { stage: 'backend', reason: 'backend_rejected' },
			});
		}
	}
});

it('does not hide a TypeError thrown while preparing developer algorithm parameters', async () => {
	const algorithm = {
		kind: 'rsa',
		get hash(): 'SHA-256' {
			throw new TypeError('broken configuration getter');
		},
	} as const;
	let rejected: unknown;
	try {
		await importPublicJwk(await rsa.exportPublicJwk(), algorithm);
	} catch (error) {
		rejected = error;
	}
	expect(rejected).toBeInstanceOf(TypeError);
	expect(isResultError(rejected)).toBe(false);
});

it('returns PEM dispatch refusals as catchable Promise rejections', async () => {
	for (const pem of [
		'',
		'not PEM',
		'-----BEGIN PRIVATE KEY-----\nAA==\n-----END PUBLIC KEY-----',
	]) {
		let caught = false;
		await importPrivateKeyPemOrThrow(pem).catch((error: unknown) => {
			caught = true;
			expect(isResultError(error)).toBe(true);
			if (!isResultError(error)) throw error;
			expect(error.code).toBe('malformed');
		});
		expect(caught).toBe(true);
	}
});

it('retains known encrypted PEM containers in the diagnostic', async () => {
	const inputs = [
		[
			await exportEncryptedPkcs8Pem(ec.privateKey, { password: 'synthetic', iterations: 1 }),
			'pkcs8',
		],
		[await exportEncryptedPkcs1Pem(rsa.privateKey, { password: 'synthetic' }), 'pkcs1'],
		[await exportEncryptedSec1Pem(ec.privateKey, { password: 'synthetic' }), 'sec1'],
	] as const;
	for (const [pem, container] of inputs)
		expect(await importPrivateKeyPem(pem)).toMatchObject({
			code: 'malformed',
			details: { stage: 'container', reason: 'encrypted_key', container },
		});
});

it('keeps unknown algorithm kinds outside PEM dispatch and nested import refusal boundaries', async () => {
	const rsaPem = await exportPkcs1Pem(rsa.privateKey);
	const ecPem = await exportSec1Pem(ec.privateKey);
	const rsaDer = await exportPkcs1Der(rsa.privateKey);
	const ecDer = await exportSec1Der(ec.privateKey);
	const unknown = { kind: 'unsupported', curve: 'P-256' };
	for (const run of [
		() => callUntyped(importPrivateKeyPemOrThrow, rsaPem, unknown),
		() => callUntyped(importPrivateKeyPemOrThrow, ecPem, unknown),
		() => callUntyped(importPrivateKeyPem, rsaPem, unknown),
		() => callUntyped(importPrivateKeyPem, ecPem, unknown),
		() => callUntyped(importPkcs1DerOrThrow, rsaDer, unknown),
		() => callUntyped(importSec1DerOrThrow, ecDer, unknown),
	]) {
		let rejected: unknown;
		try {
			await run();
		} catch (error) {
			rejected = error;
		}
		expect(rejected).toBeInstanceOf(Error);
		expect(isResultError(rejected)).toBe(false);
	}
});

it('preserves catchable Promise rejections for malformed PKCS1 DER', async () => {
	let caught = false;
	await importPkcs1DerOrThrow(Uint8Array.of(0x30, 0)).catch((error: unknown) => {
		caught = true;
		expect(isResultError(error)).toBe(true);
		if (!isResultError(error)) throw error;
		expect(error.error).toMatchObject({
			code: 'malformed',
			details: { stage: 'asn1', reason: 'invalid_asn1', container: 'pkcs1' },
		});
	});
	expect(caught).toBe(true);
});
