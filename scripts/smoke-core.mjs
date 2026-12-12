/**
 * Shared smoke assertions, run in every supported runtime (Node, Deno, workerd, browser).
 * @module
 */

import { libargon2Vectors, rfc9106Vectors } from '../test/fixtures/argon2.mjs';
import { forgeExponentOneJwt } from '../test/fixtures/jose-exponent-one.mjs';
import * as exponentThree from '../test/fixtures/rsa-exponent-three.mjs';
import * as legacyOaep from '../test/fixtures/rsa-oaep-sha1.mjs';

/**
 * @param {typeof import('#micro509')} micro509
 * @param {typeof import('#micro509/crypto')} cryptoApi
 * @param {typeof import('#micro509/kdf')} kdfApi
 * @param {typeof import('#micro509/ssh')} sshApi
 * @param {typeof import('#micro509/jose')} joseApi
 */
export async function runSmoke(micro509, cryptoApi, kdfApi, sshApi, joseApi) {
	const { signData, verifySignatureWithKey } = cryptoApi;
	const { certificate, keyPair } = await micro509.createSelfSignedCertificate({
		subject: { commonName: 'smoke.example' },
		validity: { days: 1 },
	});

	const parsed = micro509.unwrap(micro509.parseCertificatePem(certificate.pem));
	if (parsed.subject.values.commonName !== 'smoke.example') {
		throw new Error('smoke: parsed commonName mismatch');
	}

	const verified = await micro509.verifyCertificateChain({
		leaf: certificate.pem,
		roots: [certificate.pem],
		allowSelfSignedLeaf: true,
	});
	if (!verified.ok) {
		throw new Error(`smoke: verifyCertificateChain failed: ${verified.error.code}`);
	}

	const data = new TextEncoder().encode('detached smoke payload');
	const signed = await signData(keyPair.privateKey, data);
	const publicKey = await crypto.subtle.importKey(
		'jwk',
		await micro509.exportPublicJwk(keyPair.publicKey),
		{ name: 'ECDSA', namedCurve: 'P-256' },
		false,
		['verify'],
	);
	const input = {
		publicKey,
		signatureAlgorithm: { oid: signed.algorithmOid },
		/** @type {'der'} */
		signatureEncoding: 'der',
		signature: signed.signature,
		data,
	};
	const valid = await verifySignatureWithKey(input);
	const changed = await verifySignatureWithKey({ ...input, data: new Uint8Array([0]) });
	if (publicKey.extractable || !valid.ok || !valid.valid || !changed.ok || changed.valid) {
		throw new Error('smoke: reused non-extractable public key verification failed');
	}

	const legacyKey = await micro509.importPkcs8DerOrThrow(
		Uint8Array.from(atob(legacyOaep.pkcs8), (char) => char.charCodeAt(0)),
		{ kind: 'rsa', scheme: 'oaep', hash: 'SHA-1' },
	);
	const decrypted = await micro509.decryptRsaOaepOrThrow(
		legacyKey,
		Uint8Array.from(atob(legacyOaep.ciphertext), (char) => char.charCodeAt(0)),
	);
	if (new TextDecoder().decode(decrypted) !== legacyOaep.plaintext) {
		throw new Error('smoke: independently generated SHA-1 OAEP ciphertext failed');
	}

	await runKeyImportSmoke(micro509, keyPair);
	await runExponentThreeSmoke(cryptoApi);
	await runArgon2Smoke(kdfApi);
	await runSshSmoke(micro509, sshApi);
	await runJoseSmoke(micro509, joseApi);
	await runJweSmoke(micro509, joseApi);
	return 'smoke OK';
}

/**
 * @param {typeof import('#micro509')} api
 * @param {import('#micro509/keys').KeyPairMaterial} pair
 */
async function runKeyImportSmoke(api, pair) {
	const pkcs8 = await pair.exportPkcs8Pem();
	const sec1 = await api.exportSec1Pem(pair.privateKey);
	for (const pem of [pkcs8, sec1]) {
		const imported = api.unwrap(await api.importPrivateKeyPem(pem));
		const data = Uint8Array.of(1, 2, 3);
		const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, imported, data);
		if (
			!(await crypto.subtle.verify(
				{ name: 'ECDSA', hash: 'SHA-256' },
				pair.publicKey,
				signature,
				data,
			))
		)
			throw new Error('smoke: private PEM dispatch changed key');
	}
	const failures = [
		await api.importPkcs8Pem('broken'),
		await api.importPkcs8Pem('-----BEGIN PRIVATE KEY-----\nAB==\n-----END PRIVATE KEY-----'),
		await api.importPkcs8Der(Uint8Array.of(0x30, 0)),
		await api.importPkcs8Pem(pkcs8, { kind: 'rsa' }),
		await api.importPublicJwk(
			{ ...(await pair.exportPublicJwk()), ext: false },
			{ kind: 'ecdsa', curve: 'P-256' },
		),
	];
	for (const [index, result] of failures.entries()) {
		if (
			result.ok ||
			result.code !== 'malformed' ||
			result.details?.stage !== ['pem', 'base64', 'asn1', 'algorithm', 'backend'][index]
		)
			throw new Error(
				`smoke: key import diagnostic stage mismatch at ${index}: ${result.ok ? 'success' : result.details?.stage}`,
			);
		if (JSON.stringify(result.details) !== JSON.stringify(result.error.details))
			throw new Error('smoke: flattened key import details lost');
	}
	// Web IDL may report invalid key_ops with TypeError rather than DOMException.
	for (const result of [
		await api.importPublicJwk({ ...(await pair.exportPublicJwk()), key_ops: ['bogus'] }),
		await api.importPrivateJwk({ ...(await pair.exportPrivateJwk()), key_ops: ['bogus'] }),
	]) {
		if (
			result.ok ||
			result.code !== 'malformed' ||
			result.details?.stage !== 'backend' ||
			result.details.reason !== 'backend_rejected'
		)
			throw new Error('smoke: JWK key_ops input escaped the Result boundary');
	}
}

/**
 * Runs the GHSA-6qrw-m8cv-hcxf DigestInfo vectors through this runtime's RSA backend.
 * @param {typeof import('#micro509/crypto')} cryptoApi
 */
async function runExponentThreeSmoke(cryptoApi) {
	const algorithm = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
	const privateKey = await crypto.subtle.importKey(
		'pkcs8',
		Uint8Array.from(atob(exponentThree.pkcs8), (char) => char.charCodeAt(0)),
		algorithm,
		true,
		['sign'],
	);
	const { n, e } = await crypto.subtle.exportKey('jwk', privateKey);
	const publicKey = await crypto.subtle.importKey('jwk', { kty: 'RSA', n, e }, algorithm, true, [
		'verify',
	]);
	const signerSpkiDer = new Uint8Array(await crypto.subtle.exportKey('spki', publicKey));
	const { data, digest } = await exponentThree.oddDigestMessage('smoke exponent three');
	/** @param {Uint8Array} signature */
	const verify = async (signature) => {
		const signatureAlgorithm = { oid: '1.2.840.113549.1.1.11' };
		const results = [
			await cryptoApi.verifySignature({
				signerSpkiDer,
				signatureAlgorithm,
				publicKeyAlgorithm: { oid: '1.2.840.113549.1.1.1' },
				signature,
				data,
			}),
			await cryptoApi.verifySignatureWithKey({
				publicKey,
				signatureAlgorithm,
				signatureEncoding: 'raw',
				signature,
				data,
			}),
		];
		if (results.some((result) => !result.ok)) throw new Error('smoke: e=3 verification errored');
		return results.map((result) => result.ok && result.valid);
	};
	for (const variant of exponentThree.digestInfoVariants(digest)) {
		const signature = await exponentThree.signDigestInfo(privateKey, variant.digestInfo);
		if ((await verify(signature)).some((valid) => valid !== variant.valid)) {
			throw new Error(`smoke: e=3 DigestInfo "${variant.name}" verified as ${!variant.valid}`);
		}
	}
	const forged = exponentThree.forgeExponentThreeSignature(
		digest,
		await exponentThree.modulusLength(publicKey),
	);
	if ((await verify(forged)).some(Boolean)) {
		throw new Error('smoke: e=3 cube-root forgery verified');
	}
}

/** @param {typeof import('#micro509/kdf')} kdfApi */
async function runArgon2Smoke(kdfApi) {
	for (const { input, expected } of [...rfc9106Vectors, ...libargon2Vectors]) {
		for (const backend of /** @type {const} */ ([undefined, 'portable'])) {
			const derived = await kdfApi.deriveArgon2(input, { backend });
			if (!derived.ok) throw new Error(`smoke: Argon2 failed: ${derived.error.code}`);
			const actual = Array.from(derived.value, (byte) => byte.toString(16).padStart(2, '0')).join(
				'',
			);
			if (actual !== expected) throw new Error('smoke: Argon2 independent vector mismatch');
			derived.value.fill(0);
		}
	}
}

/**
 * @param {typeof import('#micro509')} micro509
 * @param {typeof import('#micro509/ssh')} sshApi
 */
async function runSshSmoke(micro509, sshApi) {
	/** @type {readonly import('#micro509/keys').KeyAlgorithmInput[]} */
	const algorithms = [
		{ kind: 'rsa', modulusLength: 2048 },
		{ kind: 'ed25519' },
		{ kind: 'ecdsa', curve: 'P-256' },
		{ kind: 'ecdsa', curve: 'P-384' },
		{ kind: 'ecdsa', curve: 'P-521' },
	];
	for (const algorithm of algorithms) {
		const pair = await micro509.generateKeyPair(algorithm);
		const comment = '\ufeffsmoke@host';
		const line = await sshApi.exportSshPublicKey(pair.publicKey, { comment });
		const file = await sshApi.exportOpenSshPrivateKey(pair.privateKey, { comment });
		const pub = micro509.unwrap(await sshApi.importSshPublicKey(line));
		const priv = micro509.unwrap(await sshApi.importOpenSshPrivateKey(file));
		if (
			pub.comment !== comment ||
			priv.comment !== comment ||
			pub.fingerprint !== priv.fingerprint ||
			pub.fingerprint !== (await sshApi.sshFingerprintSha256(pair.publicKey))
		) {
			throw new Error(`smoke: SSH ${algorithm.kind} round-trip failed`);
		}
		const invalid = await sshApi.importSshPublicKey(line, { minRsaModulusBits: NaN });
		if (invalid.ok || invalid.error.code !== 'invalid_options') {
			throw new Error('smoke: SSH accepted an invalid policy');
		}
	}
}

/**
 * Signs and verifies a JWT, resolves its key from a local JWK Set, and proves none of it uses the network.
 * @param {typeof import('#micro509')} micro509
 * @param {typeof import('#micro509/jose')} joseApi
 */
async function runJoseSmoke(micro509, joseApi) {
	const originalFetch = globalThis.fetch;
	let requests = 0;
	const guarded = Reflect.set(globalThis, 'fetch', () => {
		requests += 1;
		throw new Error('smoke: JOSE used the network');
	});
	try {
		const keys = await micro509.generateKeyPair({ kind: 'rsa' });
		const now = Math.floor(Date.now() / 1000);
		const token = await joseApi.signJwt({
			privateKey: keys.privateKey,
			algorithm: 'RS256',
			header: { kid: 'smoke-1' },
			claims: { iss: 'https://smoke.example', aud: 'smoke', exp: now + 60 },
		});
		const policy = { issuer: 'https://smoke.example', audience: 'smoke' };
		const direct = await joseApi.verifyJwt(token, {
			algorithms: ['RS256'],
			key: keys.publicKey,
			tokenType: 'JWT',
			claims: policy,
		});
		if (!direct.ok || direct.value.registered.iss !== 'https://smoke.example') {
			throw new Error('smoke: JWT verification failed');
		}

		const jwks = joseApi.parseJwks(
			JSON.stringify({ keys: [{ ...(await keys.exportPublicJwk()), kid: 'smoke-1', use: 'sig' }] }),
		);
		if (!jwks.ok) throw new Error(`smoke: parseJwks failed: ${jwks.code}`);
		const viaJwks = await joseApi.verifyJwt(token, {
			algorithms: ['RS256'],
			key: joseApi.createJwksKeyResolver(jwks.value),
			tokenType: 'JWT',
			claims: policy,
		});
		if (!viaJwks.ok) throw new Error('smoke: JWKS verification failed');
		await runExponentOneSmoke(joseApi, keys.publicKey, now);
		await runJoseAlgorithmSmoke(micro509, joseApi, now);

		const [header, body, signature] = token.split('.');
		const forged = `${header}.${body}.${signature?.slice(0, -4)}AAAA`;
		const refused = await joseApi.verifyJwt(forged, {
			algorithms: ['RS256'],
			key: keys.publicKey,
			tokenType: 'JWT',
			claims: policy,
		});
		if (refused.ok || refused.code !== 'invalid_signature') {
			throw new Error('smoke: a forged JWT was not refused');
		}

		joseApi.createRemoteJwksKeyResolver({ url: 'https://smoke.example/jwks.json' });
		if (requests !== 0) throw new Error('smoke: JOSE made a request before it was needed');
	} finally {
		if (guarded) Reflect.set(globalThis, 'fetch', originalFetch);
	}
}

/**
 * Exercises each additional JOSE profile against the actual runtime's WebCrypto.
 * @param {typeof import('#micro509')} micro509
 * @param {typeof import('#micro509/jose')} joseApi
 * @param {number} now
 */
async function runJoseAlgorithmSmoke(micro509, joseApi, now) {
	const profiles = /** @type {const} */ ([
		{ algorithm: 'RS384', key: { kind: 'rsa', hash: 'SHA-384' } },
		{ algorithm: 'RS512', key: { kind: 'rsa', hash: 'SHA-512' } },
		{ algorithm: 'ES256', key: { kind: 'ecdsa', curve: 'P-256' } },
		{ algorithm: 'ES384', key: { kind: 'ecdsa', curve: 'P-384' } },
		{ algorithm: 'ML-DSA-44', publicKeyBytes: 1312 },
		{ algorithm: 'ML-DSA-65', publicKeyBytes: 1952 },
		{ algorithm: 'ML-DSA-87', publicKeyBytes: 2592 },
	]);
	for (const profile of profiles) {
		const { algorithm } = profile;
		const keys =
			'key' in profile
				? await micro509.generateKeyPair(profile.key)
				: await mlDsaSmokeKeys(joseApi, profile.algorithm, profile.publicKeyBytes);
		if (keys === undefined) continue;
		const token = await joseApi.signJwt({
			algorithm,
			privateKey: keys.privateKey,
			claims: { iss: 'https://smoke.example', aud: 'smoke', exp: now + 60 },
		});
		const publicJwk =
			'exportPublicJwk' in keys
				? await keys.exportPublicJwk()
				: await crypto.subtle.exportKey('jwk', keys.publicKey);
		const set = joseApi.parseJwks(JSON.stringify({ keys: [publicJwk] }));
		if (!set.ok) throw new Error(`smoke: ${algorithm} JWKS parsing failed`);
		for (const verificationKey of [keys.publicKey, joseApi.createJwksKeyResolver(set.value)]) {
			const result = await joseApi.verifyJwt(token, {
				algorithms: [algorithm],
				key: verificationKey,
				tokenType: 'JWT',
				claims: { issuer: 'https://smoke.example', audience: 'smoke' },
			});
			if (!result.ok) throw new Error(`smoke: ${algorithm} verification failed: ${result.code}`);
		}
	}
}

/**
 * Exercise the real native provider, including the unsupported-runtime result.
 * @param {typeof import('#micro509/jose')} joseApi
 * @param {import('#micro509/jose').MlDsaAlgorithm} algorithm
 * @param {number} publicKeyBytes
 */
async function mlDsaSmokeKeys(joseApi, algorithm, publicKeyBytes) {
	try {
		const keys = await crypto.subtle.generateKey(algorithm, false, ['sign', 'verify']);
		if (!('publicKey' in keys)) throw new Error(`smoke: expected a ${algorithm} key pair`);
		return keys;
	} catch (error) {
		if (!(error instanceof Error && error.name === 'NotSupportedError')) throw error;
	}
	const pub = joseApi.base64UrlEncode(new Uint8Array(publicKeyBytes));
	const set = joseApi.validateJwks({ keys: [{ kty: 'AKP', alg: algorithm, pub }] });
	if (!set.ok) throw new Error(`smoke: ${algorithm} JWKS validation failed`);
	const result = await joseApi.createJwksKeyResolver(set.value)({
		algorithm,
		header: { alg: algorithm, members: {} },
	});
	if (result.ok || result.code !== 'unsupported_algorithm') {
		throw new Error(`smoke: expected unavailable WebCrypto to report unsupported ${algorithm}`);
	}
}

/**
 * @param {typeof import('#micro509/jose')} joseApi
 * @param {CryptoKey} publicKey
 * @param {number} now
 */
async function runExponentOneSmoke(joseApi, publicKey, now) {
	const forged = await forgeExponentOneJwt(publicKey, {
		iss: 'https://smoke.example',
		aud: 'smoke',
		exp: now + 60,
	});
	const parsed = joseApi.parseJwks(JSON.stringify({ keys: [forged.jwk] }));
	if (!parsed.ok) throw new Error(`smoke: exponent-one JWKS did not parse: ${parsed.code}`);
	const policy = {
		algorithms: /** @type {const} */ (['RS256']),
		tokenType: 'JWT',
		claims: { issuer: 'https://smoke.example', audience: 'smoke' },
	};
	const resolved = await joseApi.verifyJwt(forged.token, {
		...policy,
		key: joseApi.createJwksKeyResolver(parsed.value),
	});
	if (resolved.ok || resolved.code !== 'key_unsuitable') {
		throw new Error('smoke: local JWKS accepted a public-material-only exponent-one forgery');
	}
	let key;
	try {
		key = await crypto.subtle.importKey(
			'jwk',
			forged.jwk,
			{
				name: 'RSASSA-PKCS1-v1_5',
				hash: 'SHA-256',
			},
			false,
			['verify'],
		);
	} catch (error) {
		// Some runtimes reject the invalid RSA key before JOSE receives a CryptoKey.
		if (
			error instanceof Error &&
			['DataError', 'OperationError', 'NotSupportedError'].includes(error.name)
		)
			return;
		throw error;
	}
	if (key.extractable) throw new Error('smoke: exponent-one key must be non-extractable');
	const direct = await joseApi.verifyJwt(forged.token, { ...policy, key });
	if (direct.ok || direct.code !== 'key_unsuitable') {
		throw new Error('smoke: CryptoKey accepted a public-material-only exponent-one forgery');
	}
}

/**
 * @param {typeof import('#micro509')} api
 * @param {typeof import('#micro509/jose')} jose
 */
async function runJweSmoke(api, jose) {
	const pair = await api.generateKeyPair({ kind: 'rsa', scheme: 'oaep', hash: 'SHA-512' });
	const plaintext = new TextEncoder().encode('café 🦊');
	const token = api.unwrap(
		await jose.encryptCompactJwe({
			publicKey: pair.publicKey,
			plaintext,
			algorithm: 'RSA-OAEP-512',
			encryption: 'A256GCM',
		}),
	);
	const options = {
		privateKey: pair.privateKey,
		keyManagementAlgorithms: /** @type {const} */ (['RSA-OAEP-512']),
		contentEncryptionAlgorithms: /** @type {const} */ (['A256GCM']),
	};
	const result = api.unwrap(await jose.decryptCompactJwe(token, options));
	if (new TextDecoder().decode(result.plaintext) !== 'café 🦊')
		throw new Error('smoke: compact JWE round trip failed');
	const parts = token.split('.');
	const tag = jose.base64UrlDecode(parts[4] ?? '');
	if (tag === undefined) throw new Error('smoke: invalid generated tag');
	tag[0] = (tag[0] ?? 0) ^ 1;
	parts[4] = jose.base64UrlEncode(tag);
	const badTag = await jose.decryptCompactJwe(parts.join('.'), options);
	parts[1] = '';
	const badKeyLength = await jose.decryptCompactJwe(parts.join('.'), options);
	if (
		badTag.ok ||
		badKeyLength.ok ||
		badTag.code !== 'decryption_failed' ||
		badKeyLength.code !== badTag.code ||
		badTag.message !== badKeyLength.message
	)
		throw new Error('smoke: JWE authentication failures differ');
}
