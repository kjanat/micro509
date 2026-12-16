import { expect, it } from 'bun:test';
import { createPfx, createSelfSignedCertificate, parsePfxDer, unwrap } from '#micro509';
import {
	concatBytes,
	implicitPrimitiveContext,
	integerFromNumber,
	readSequenceChildren,
	sequence,
} from '#micro509/internal/asn1/der';
import { decryptPasswordProtectedData } from '#micro509/internal/password/decrypt';
import { importJwkEntry, parseJwks, selectJwk } from '#micro509/jose';
import { jwkImportFailure } from '#micro509/jose/jwk-import';
import {
	decryptRsaOaep,
	decryptRsaOaepOrThrow,
	derivePublicKey,
	encryptRsaOaep,
	encryptRsaOaepOrThrow,
	exportEncryptedPkcs8Pem,
	exportEncryptedSec1Pem,
	exportSec1Pem,
	generateKeyPair,
	importEncryptedPkcs8Pem,
	importEncryptedSec1Pem,
	importPkcs8Der,
	importPrivateKeyPem,
	importPublicJwk,
	KEY_IMPORT_REASONS,
	rebindRsaHash,
	verifyKeyPair,
} from '#micro509/keys';
import { importBackendStage, importResult } from '#micro509/keys/import';
import { throwMicro509Error } from '#micro509/result/result';
import {
	exportOpenSshPrivateKey,
	exportSshPublicKey,
	importOpenSshPrivateKey,
	importOpenSshPrivateKeyOrThrow,
	importSshPublicKey,
	SSH_ERROR_CODES,
	sshFingerprintSha256,
} from '#micro509/ssh';
import {
	certificateMatchesPrivateKey,
	getSubjectPublicKey,
	matchCertificatePrivateKey,
	parseCertificateDerOrThrow,
} from '#micro509/x509';
import { expectRejectedErrorCode } from '#test/helpers/assertions';

it('protects the shared diagnostic collections from mutation by consumers', () => {
	expect(Object.isFrozen(KEY_IMPORT_REASONS)).toBe(true);
	for (const reasons of Object.values(KEY_IMPORT_REASONS)) {
		expect(Object.isFrozen(reasons)).toBe(true);
	}
	expect(Object.isFrozen(SSH_ERROR_CODES)).toBe(true);
	expect(new Set(SSH_ERROR_CODES).size).toBe(SSH_ERROR_CODES.length);
});

// Exercise the runtime's actual missing-WebCrypto path. No replacement
// provider or implementation is installed. Restore the original global even
// on assertion failure and only use this in serial tests.
async function withoutWebCrypto(run: () => Promise<void>): Promise<void> {
	const descriptor = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
	if (!descriptor || !Reflect.deleteProperty(globalThis, 'crypto')) {
		throw new Error('Cannot exercise this runtime without WebCrypto');
	}
	try {
		await run();
	} finally {
		Object.defineProperty(globalThis, 'crypto', descriptor);
	}
}

function expectProviderFailure(result: unknown): void {
	expect(result).toMatchObject({ ok: false, code: 'provider_failure' });
}

it.serial('reports provider loss during an SSH import and when reading public keys', async () => {
	const pair = await generateKeyPair({ kind: 'ed25519' });
	const pem = await exportOpenSshPrivateKey(pair.privateKey);
	const line = await exportSshPublicKey(pair.publicKey);
	expect((await importOpenSshPrivateKey(pem)).ok).toBe(true);

	// Begin the public import with WebCrypto available. Importing the
	// private half requires a second provider call after the first await.
	const pending = importOpenSshPrivateKey(pem);
	await withoutWebCrypto(async () => {
		expectProviderFailure(await pending);
		expectProviderFailure(await importSshPublicKey(line));
		expectProviderFailure(await importOpenSshPrivateKey(pem));
		await expectRejectedErrorCode(importOpenSshPrivateKeyOrThrow(pem), 'provider_failure');
		expectProviderFailure(await verifyKeyPair(pair.publicKey, pair.privateKey));
	});
});

it.serial('reports an unavailable provider during SSH fingerprinting and export', async () => {
	const pair = await generateKeyPair({ kind: 'ed25519' });
	// Start the JWK export while it can succeed, then lose the provider
	// before hashing the public blob or generating the check integers.
	const fingerprint = sshFingerprintSha256(pair.publicKey);
	const privateFile = exportOpenSshPrivateKey(pair.privateKey);
	await withoutWebCrypto(async () => {
		await Promise.all([
			expectRejectedErrorCode(fingerprint, 'provider_failure'),
			expectRejectedErrorCode(privateFile, 'provider_failure'),
			expectRejectedErrorCode(exportSshPublicKey(pair.publicKey), 'provider_failure'),
		]);
	});
});

it.serial('neither SPKI comparison API reports a mismatch when derivation fails', async () => {
	const { certificate, keyPair } = await createSelfSignedCertificate({
		subject: { commonName: 'compare.example' },
	});
	const parsed = parseCertificateDerOrThrow(certificate.der);
	const key = keyPair.privateKey;
	expect(await certificateMatchesPrivateKey(parsed, key)).toBe(true);
	await withoutWebCrypto(async () => {
		expectProviderFailure(await matchCertificatePrivateKey(parsed, key));
		await expectRejectedErrorCode(certificateMatchesPrivateKey(parsed, key), 'provider_failure');
		expectProviderFailure(await getSubjectPublicKey(parsed));
	});
});

it.serial(
	'preserves backend diagnostics through nested containers and JOSE resolution',
	async () => {
		const pair = await generateKeyPair({ kind: 'ecdsa', curve: 'P-256' });
		const pem = await exportSec1Pem(pair.privateKey);
		const jwk = await pair.exportPublicJwk();
		const jwks = unwrap(parseJwks(JSON.stringify({ keys: [jwk] })));
		const entry = unwrap(selectJwk(jwks, { algorithm: 'ES256' }));
		expect((await importJwkEntry(entry, 'ES256')).ok).toBe(true);

		await withoutWebCrypto(async () => {
			expect(await importPrivateKeyPem(pem)).toMatchObject({
				code: 'provider_failure',
				details: { container: 'sec1', stage: 'backend', reason: 'provider_failure' },
			});
			expectProviderFailure(await importPublicJwk(jwk));
			expect(await importJwkEntry(entry, 'ES256')).toMatchObject({ code: 'key_resolution_failed' });
		});
	},
);

it.serial(
	'does not report an embedded PKCS#8 public key mismatch if derivation fails',
	async () => {
		const pair = await generateKeyPair({ kind: 'ed25519' });
		// OneAsymmetricKey v2 appends the public key as an implicit BIT STRING.
		const pkcs8 = await pair.exportPkcs8Der();
		const [version] = readSequenceChildren(pkcs8);
		if (!version) throw new Error('Missing PKCS#8 version');
		const publicKey = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
		// An implicit BIT STRING starts with the number of unused bits.
		const bits = concatBytes([Uint8Array.of(0), publicKey]);
		const der = sequence([
			integerFromNumber(1),
			pkcs8.subarray(version.end),
			implicitPrimitiveContext(1, bits),
		]);
		expect((await importPkcs8Der(der)).ok).toBe(true);

		// The first import is already in flight. Public-key derivation needs
		// the provider again once the private handle is available.
		const pending = importPkcs8Der(der);
		await withoutWebCrypto(async () => {
			expect(await pending).toMatchObject({
				code: 'provider_failure',
				details: { container: 'pkcs8', stage: 'backend', reason: 'provider_failure' },
			});
		});
	},
);

it.serial('keeps an unavailable provider separate from wrong passwords', async () => {
	const { privateKey } = await generateKeyPair({ kind: 'ecdsa', curve: 'P-256' });
	const encryption = { password: 'fixture', iterations: 2 };
	const pkcs8 = await exportEncryptedPkcs8Pem(privateKey, encryption);
	const sec1 = await exportEncryptedSec1Pem(privateKey, encryption);
	const pfx = unwrap(await createPfx({ privateKeys: [{ privateKey }], encryption }));
	await withoutWebCrypto(async () => {
		expectProviderFailure(await importEncryptedPkcs8Pem(pkcs8, encryption.password));
		expectProviderFailure(await importEncryptedSec1Pem(sec1, encryption.password));
		expectProviderFailure(await parsePfxDer(pfx.der, encryption));
	});
});

it('preserves native AES-CBC access failures after key derivation', async () => {
	// Decrypting with an encrypt-only key yields a real InvalidAccessError.
	const decrypt = decryptPasswordProtectedData(
		() => crypto.subtle.importKey('raw', new Uint8Array(16), 'AES-CBC', false, ['encrypt']),
		new Uint8Array(16),
		new Uint8Array(16),
		'Invalid password',
	);
	await expectRejectedErrorCode(decrypt, 'provider_failure');
});

it('preserves an ambiguous native refusal during JOSE resolution', async () => {
	// Unwrapping an invalid AES-KW block gives a native OperationError.
	const wrappingKey = await crypto.subtle.generateKey({ name: 'AES-KW', length: 128 }, false, [
		'unwrapKey',
	]);
	const rejected = await importResult(() =>
		importBackendStage(undefined, (subtle) =>
			subtle.unwrapKey('raw', new Uint8Array(24), wrappingKey, 'AES-KW', 'AES-CBC', false, [
				'encrypt',
			]),
		),
	);
	expect(rejected).toMatchObject({
		code: 'backend_rejected',
		details: { stage: 'backend', reason: 'backend_rejected' },
	});
	if (rejected.ok) throw new Error('Expected the invalid wrapped key to be rejected');
	expect(jwkImportFailure(rejected.error, 'ES256')).toMatchObject({
		code: 'key_resolution_failed',
	});
});

it('distinguishes an unavailable algorithm from a malformed JWK during JOSE resolution', async () => {
	const unsupported = await importResult(() =>
		importBackendStage(undefined, (subtle) =>
			subtle.importKey('raw', new Uint8Array(16), 'unsupported-algorithm', false, ['encrypt']),
		),
	);
	expect(unsupported).toMatchObject({
		code: 'provider_failure',
		details: { stage: 'backend', reason: 'unsupported_algorithm' },
	});
	if (unsupported.ok) throw new Error('Unexpected support for an unknown algorithm');
	expect(jwkImportFailure(unsupported.error, 'ES256')).toMatchObject({
		code: 'unsupported_algorithm',
		details: { alg: 'ES256' },
	});

	const invalid = await importPublicJwk({ kty: 'EC', crv: 'P-256', x: 'AA', y: 'AA' });
	if (invalid.ok) throw new Error('Expected invalid EC coordinates to be rejected');
	expect(jwkImportFailure(invalid.error, 'ES256', 'bad-key')).toMatchObject({
		code: 'key_unsuitable',
		details: { kid: 'bad-key' },
	});
});

it('propagates unrelated ResultErrors and refuses misattributed import diagnostics', async () => {
	const pair = await generateKeyPair({ kind: 'ed25519' });
	await expectRejectedErrorCode(
		importResult(() => derivePublicKey(pair.publicKey)),
		'key_unsuitable',
	);
	const invalid = importResult(() =>
		throwMicro509Error('malformed', 'Unrelated error', {
			stage: 'asn1',
			reason: 'backend_rejected',
		}),
	);
	await expectRejectedErrorCode(invalid, 'malformed');
});

it.serial('keeps provider loss separate from OAEP size and ciphertext rejections', async () => {
	const { publicKey, privateKey } = await generateKeyPair({
		kind: 'rsa',
		scheme: 'oaep',
		modulusLength: 2048,
		hash: 'SHA-384',
	});
	const message = Uint8Array.of(42);
	const ciphertext = unwrap(await encryptRsaOaep(publicKey, message));
	expect(unwrap(await decryptRsaOaep(privateKey, ciphertext))).toEqual(message);

	// Begin a real export, then lose WebCrypto before the reimport.
	const rebind = rebindRsaHash(privateKey, 'SHA-256');
	await withoutWebCrypto(async () => {
		expectProviderFailure(await rebind);
		expectProviderFailure(await rebindRsaHash(privateKey, 'SHA-256'));
		expectProviderFailure(await encryptRsaOaep(publicKey, message));
		await expectRejectedErrorCode(encryptRsaOaepOrThrow(publicKey, message), 'provider_failure');
		expectProviderFailure(await decryptRsaOaep(privateKey, ciphertext));
		await expectRejectedErrorCode(
			decryptRsaOaepOrThrow(privateKey, ciphertext),
			'provider_failure',
		);

		// A 2048-bit key with SHA-384 holds 158 bytes. Refuse an oversized
		// message before asking the unavailable provider to encrypt it.
		const oversized = new Uint8Array(159);
		await expectRejectedErrorCode(encryptRsaOaepOrThrow(publicKey, oversized), 'message_too_long');
	});
});
