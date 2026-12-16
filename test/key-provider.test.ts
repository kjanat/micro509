import { expect, it } from 'bun:test';
import { createPfx, createSelfSignedCertificate, parsePfxDer, unwrap } from '#micro509';
import {
	concatBytes,
	implicitPrimitiveContext,
	integerFromNumber,
	readSequenceChildren,
	sequence,
} from '#micro509/internal/asn1/der';
import { importJwkEntry, parseJwks, selectJwk } from '#micro509/jose';
import {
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
	verifyKeyPair,
} from '#micro509/keys';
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

// Exercise the real key formats and operations up to the failing WebCrypto
// call. Only serial tests may inject a fault into the shared provider.
async function withProviderFault(
	operation: keyof SubtleCrypto,
	run: () => Promise<void>,
	options: { name?: string; skipCalls?: number } = {},
): Promise<void> {
	const subtle = crypto.subtle;
	const original = subtle[operation];
	const descriptor = Object.getOwnPropertyDescriptor(subtle, operation);
	let remaining = options.skipCalls ?? 0;
	Object.defineProperty(subtle, operation, {
		configurable: true,
		value(...args: unknown[]) {
			if (remaining-- > 0) return Reflect.apply(original, subtle, args);
			return Promise.reject(
				new DOMException('private-provider-marker', options.name ?? 'UnknownError'),
			);
		},
	});
	try {
		await run();
	} finally {
		if (descriptor) Object.defineProperty(subtle, operation, descriptor);
		else Reflect.deleteProperty(subtle, operation);
	}
}

function expectProviderFailure(result: unknown): void {
	expect(result).toMatchObject({ ok: false, code: 'provider_failure' });
	expect(JSON.stringify(result)).not.toContain('private-provider-marker');
}

it.serial(
	'keeps SSH provider failures distinct from invalid files and mismatched keys',
	async () => {
		const pair = await generateKeyPair({ kind: 'ed25519' });
		const pem = await exportOpenSshPrivateKey(pair.privateKey);
		const line = await exportSshPublicKey(pair.publicKey);
		expect((await importOpenSshPrivateKey(pem)).ok).toBe(true);

		for (const operation of ['importKey', 'digest'] as const) {
			await withProviderFault(operation, async () => {
				expectProviderFailure(await importSshPublicKey(line));
				expectProviderFailure(await importOpenSshPrivateKey(pem));
			});
		}

		// OpenSSH imports the public key first. Fail only the private import.
		await withProviderFault(
			'importKey',
			async () => {
				expectProviderFailure(await importOpenSshPrivateKey(pem));
			},
			{ skipCalls: 1 },
		);
		await withProviderFault(
			'importKey',
			async () => {
				expect(await importOpenSshPrivateKey(pem)).toMatchObject({ code: 'backend_rejected' });
			},
			{ skipCalls: 1, name: 'OperationError' },
		);

		for (const operation of ['sign', 'verify'] as const) {
			await withProviderFault(operation, async () => {
				expectProviderFailure(await verifyKeyPair(pair.publicKey, pair.privateKey));
				expectProviderFailure(await importOpenSshPrivateKey(pem));
				await expectRejectedErrorCode(importOpenSshPrivateKeyOrThrow(pem), 'provider_failure');
			});
		}
	},
);

it.serial(
	'reports provider failures from SSH fingerprinting and export as ResultErrors',
	async () => {
		const pair = await generateKeyPair({ kind: 'ed25519' });
		await withProviderFault('digest', async () => {
			await expectRejectedErrorCode(sshFingerprintSha256(pair.publicKey), 'provider_failure');
		});
		await withProviderFault('exportKey', async () => {
			await expectRejectedErrorCode(exportSshPublicKey(pair.publicKey), 'provider_failure');
			await expectRejectedErrorCode(exportOpenSshPrivateKey(pair.privateKey), 'provider_failure');
		});
	},
);

it.serial('neither SPKI comparison API reports a mismatch when derivation fails', async () => {
	const { certificate, keyPair } = await createSelfSignedCertificate({
		subject: { commonName: 'compare.example' },
	});
	const parsed = parseCertificateDerOrThrow(certificate.der);
	const key = keyPair.privateKey;
	expect(await certificateMatchesPrivateKey(parsed, key)).toBe(true);

	// Derivation exports a private JWK, imports the public half and exports its SPKI.
	for (const operation of ['exportKey', 'importKey'] as const) {
		await withProviderFault(operation, async () => {
			expectProviderFailure(await matchCertificatePrivateKey(parsed, key));
			await expectRejectedErrorCode(certificateMatchesPrivateKey(parsed, key), 'provider_failure');
		});
	}
	await withProviderFault(
		'exportKey',
		async () => {
			expectProviderFailure(await matchCertificatePrivateKey(parsed, key));
		},
		{ skipCalls: 1 },
	);
	await withProviderFault('importKey', async () => {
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

		await withProviderFault('importKey', async () => {
			const result = await importPrivateKeyPem(pem);
			expectProviderFailure(result);
			expect(result).toMatchObject({
				details: { container: 'sec1', stage: 'backend', reason: 'provider_failure' },
			});
			expect(await importJwkEntry(entry, 'ES256')).toMatchObject({ code: 'key_resolution_failed' });
		});
		await withProviderFault(
			'importKey',
			async () => {
				expect(await importPublicJwk(jwk)).toMatchObject({
					code: 'backend_rejected',
					details: { stage: 'backend', reason: 'backend_rejected' },
				});
			},
			{ name: 'OperationError' },
		);
		await withProviderFault(
			'importKey',
			async () => {
				expect(await importJwkEntry(entry, 'ES256')).toMatchObject({ code: 'key_unsuitable' });
			},
			{ name: 'DataError' },
		);
		await withProviderFault(
			'importKey',
			async () => {
				expect(await importJwkEntry(entry, 'ES256')).toMatchObject({
					code: 'unsupported_algorithm',
				});
			},
			{ name: 'NotSupportedError' },
		);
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
		await withProviderFault('exportKey', async () => {
			const result = await importPkcs8Der(der);
			expectProviderFailure(result);
			expect(result).toMatchObject({
				details: { container: 'pkcs8', stage: 'backend', reason: 'provider_failure' },
			});
		});
	},
);

it.serial('keeps decryption provider faults separate from wrong passwords', async () => {
	const { privateKey } = await generateKeyPair({ kind: 'ecdsa', curve: 'P-256' });
	const encryption = { password: 'fixture', iterations: 2 };
	const pkcs8 = await exportEncryptedPkcs8Pem(privateKey, encryption);
	const sec1 = await exportEncryptedSec1Pem(privateKey, encryption);
	const pfx = unwrap(await createPfx({ privateKeys: [{ privateKey }], encryption }));

	for (const operation of ['importKey', 'decrypt'] as const) {
		await withProviderFault(operation, async () => {
			expectProviderFailure(await importEncryptedPkcs8Pem(pkcs8, encryption.password));
			expectProviderFailure(await importEncryptedSec1Pem(sec1, encryption.password));
			expectProviderFailure(await parsePfxDer(pfx.der, encryption));
		});
	}

	// After successful password processing, the final PKCS#8 import can still fail.
	await withProviderFault(
		'importKey',
		async () => {
			expectProviderFailure(await importEncryptedPkcs8Pem(pkcs8, encryption.password));
		},
		{ skipCalls: 1 },
	);
});
