import { describe, expect, it } from 'bun:test';
import { OIDS } from '#micro509/internal/asn1/oids';
import { aesCbcByName, aesCbcByOid } from '#micro509/internal/crypto/aes-cbc';
import {
	describePublicKeyAlgorithm,
	describeSignatureAlgorithm,
} from '#micro509/internal/crypto/algorithm-names';
import { ecdsaSignatureBytes } from '#micro509/internal/crypto/curve-parameters';
import {
	DIGESTS,
	digestByOid,
	hmacByName,
	hmacByOid,
	sha2ByName,
	sha2SignatureByOid,
} from '#micro509/internal/crypto/digests';
import { primeEcByName, primeEcByOid } from '#micro509/internal/crypto/prime-ec';
import {
	rsaOaepCapacity,
	rsaPkcs1DigestFits,
	rsaPssMaxSaltLength,
} from '#micro509/internal/crypto/rsa';
import { rsaPssParametersForHash } from '#micro509/internal/crypto/rsa-pss';
import {
	getVerifySignatureConfigResult,
	resolveSignatureVerifiers,
} from '#micro509/internal/crypto/sig-verify';
import { signatureOperation } from '#micro509/internal/crypto/signature-operation';
import { keyHashName } from '#micro509/internal/crypto/webcrypto';
import { encodePbes2AlgorithmIdentifier } from '#micro509/internal/password/pbes2';
import { JWS_ALGORITHMS } from '#micro509/jose';
import { isRsaJwkAlgorithm } from '#micro509/jose/jwa';
import { exportEncryptedPkcs8Der, exportEncryptedSec1Pem, generateKeyPair } from '#micro509/keys';
import { callUntyped, expectRejectedWith } from '#test/helpers/assertions';

describe('primitive metadata and protocol boundaries', () => {
	it.each([
		['missing ECDSA curve', { name: 'ECDSA' }],
		['unknown ECDSA curve', { name: 'ECDSA', namedCurve: 'P-123' }],
		['key agreement algorithm', { name: 'X25519' }],
	] as const)('rejects a %s before selecting signature parameters', (_label, algorithm) => {
		expect(signatureOperation(algorithm).kind).toBe('unsupported');
	});

	it('uses the encoded bit length for PSS and the modulus byte length for OAEP', () => {
		const rsa = { modulusLength: 1025, hash: { name: 'SHA-384' } };
		expect(rsaPssMaxSaltLength({ ...rsa, name: 'RSA-PSS' }, 'SHA-384')).toBe(78);
		expect(rsaOaepCapacity({ ...rsa, name: 'RSA-OAEP' })).toBe(31);
	});

	// RFC 8017 §9.2, Note 1 gives DER DigestInfo lengths of 51, 67 and 83 octets.
	it.each([
		['SHA-256', 62],
		['SHA-384', 78],
		['SHA-512', 94],
	] as const)('checks the PKCS#1 v1.5 %s minimum of %i bytes', (hash, minBytes) => {
		const rsa = { name: 'RSASSA-PKCS1-v1_5', modulusLength: (minBytes - 1) * 8 };
		expect(rsaPkcs1DigestFits(rsa, hash)).toBe(false);
		const exact = { ...rsa, modulusLength: rsa.modulusLength + 1 };
		expect(rsaPkcs1DigestFits(exact, hash)).toBe(true);
	});

	it('allows an empty PSS salt exactly when emBits can fit the hash and 9 fixed bits', () => {
		const rsa = { name: 'RSA-PSS', modulusLength: 521 };
		expect(rsaPssMaxSaltLength(rsa, 'SHA-512')).toBe(-1);
		const exact = { ...rsa, modulusLength: 522 };
		expect(rsaPssMaxSaltLength(exact, 'SHA-512')).toBe(0);
	});

	it('does not assume capacity for an OAEP key missing modulus or hash metadata', () => {
		const withoutModulus = { name: 'RSA-OAEP', hash: { name: 'SHA-256' } };
		const withoutHash = { name: 'RSA-OAEP', modulusLength: 2048 };
		expect(rsaOaepCapacity(withoutModulus)).toBeLessThanOrEqual(0);
		expect(rsaOaepCapacity(withoutHash)).toBeLessThanOrEqual(0);
	});

	it('keeps signing and OID registries out of pair checks and digest normalization', async () => {
		const entrypoints = ['keys/pair', 'internal/crypto/digest-names'].map(
			(file) => new URL(`../src/${file}.ts`, import.meta.url).pathname,
		);
		const bundle = await Bun.build({
			entrypoints,
			target: 'browser',
			metafile: true,
			minify: true,
		});
		expect(bundle.success).toBe(true);
		if (!bundle.metafile) throw new Error('Missing build metadata');
		const outputs = Object.values(bundle.metafile.outputs);
		expect(outputs).toHaveLength(entrypoints.length);
		for (const { inputs } of outputs) {
			expect(
				Object.keys(inputs).filter((path) => /\/(?:oid-tree|oids|signing)\.ts$/.test(path)),
			).toEqual([]);
		}
	});

	it('loads the RSA wrapper and OID registry only through the hash-bound export fallback', async () => {
		const bundle = await Bun.build({
			entrypoints: [new URL('../src/keys/rsa-hash.ts', import.meta.url).pathname],
			target: 'browser',
			metafile: true,
			minify: true,
			splitting: true,
		});
		expect(bundle.success).toBe(true);
		if (!bundle.metafile) throw new Error('Missing build metadata');
		const { outputs } = bundle.metafile;
		const entry = Object.values(outputs).find((output) =>
			output.entryPoint?.endsWith('/rsa-hash.ts'),
		);
		const lazy = entry?.imports.find((dependency) => dependency.kind === 'dynamic-import');
		if (!lazy) throw new Error('Expected a separate RSA import fallback');
		expect(outputs[lazy.path]?.entryPoint).toEndWith('/rsa-der.ts');
		for (const [file, output] of Object.entries(outputs)) {
			const inputs = Object.keys(output.inputs);
			expect(inputs.some((path) => path.endsWith('/signing.ts'))).toBe(false);
			expect(inputs.some((path) => path.endsWith('/oid-tree.ts'))).toBe(file === lazy.path);
			expect(inputs.some((path) => path.endsWith('/oids.ts'))).toBe(file === lazy.path);
			expect(
				output.imports.filter((edge) => edge.path === lazy.path && edge.kind !== 'dynamic-import'),
			).toEqual([]);
		}
	});

	for (const [name, oid, hmacOid, bytes, blockBytes] of [
		['SHA-1', OIDS.sha1, OIDS.hmacWithSHA1, 20, 64],
		['SHA-256', OIDS.sha256, OIDS.hmacWithSHA256, 32, 64],
		['SHA-384', OIDS.sha384, OIDS.hmacWithSHA384, 48, 128],
		['SHA-512', OIDS.sha512, OIDS.hmacWithSHA512, 64, 128],
	] as const) {
		it(`resolves ${name} and its HMAC in both directions`, () => {
			const digest = DIGESTS[name];
			expect(digest).toMatchObject({ name, oid, bytes, blockBytes, hmac: `HMAC-${name}`, hmacOid });
			expect(digestByOid(oid)).toBe(digest);
			expect(hmacByName(`HMAC-${name}`)).toBe(digest);
			expect(hmacByOid(hmacOid)).toBe(digest);
			expect(hmacByOid(oid)).toBeUndefined();
			expect(digestByOid(hmacOid)).toBeUndefined();
			if (name === 'SHA-1') {
				expect(sha2ByName(name)).toBeUndefined();
				return;
			}
			const profile = rsaPssParametersForHash(name);
			expect(profile.hash).toBe(name);
			expect(profile.mgfHash).toBe(name);
			expect(profile.saltLength).toBe(bytes);
			expect(profile.trailerField).toBe(1);
			expect(rsaPssParametersForHash(name)).not.toBe(profile);
		});
	}

	for (const [name, oid, size, hash] of [
		['P-256', OIDS.prime256v1, 32, 'SHA-256'],
		['P-384', OIDS.secp384r1, 48, 'SHA-384'],
		['P-521', OIDS.secp521r1, 66, 'SHA-512'],
	] as const) {
		it(`keeps the ${name} signing default and coordinate width together`, () => {
			const curve = primeEcByName(name);
			if (curve === undefined) throw new Error(name);
			expect(primeEcByOid(oid)).toBe(curve);
			expect(curve.size).toBe(size);
			expect(ecdsaSignatureBytes(curve)).toBe(2 * size);
			expect(curve.hash).toBe(hash);
			expect(describePublicKeyAlgorithm(OIDS.ecPublicKey, oid)).toBe(`EC ${name}`);
		});
	}

	it('reserves exactly the native fixed-hash signature OIDs for WebCrypto', () => {
		for (const [hash, rsa, ec] of [
			['SHA-256', OIDS.sha256WithRSAEncryption, OIDS.ecdsaWithSHA256],
			['SHA-384', OIDS.sha384WithRSAEncryption, OIDS.ecdsaWithSHA384],
			['SHA-512', OIDS.sha512WithRSAEncryption, OIDS.ecdsaWithSHA512],
		] as const) {
			expect(sha2SignatureByOid(rsa)).toEqual({ kind: 'rsa', hash });
			expect(sha2SignatureByOid(ec)).toEqual({ kind: 'ecdsa', hash });
			for (const oid of [rsa, ec]) {
				expect(() => resolveSignatureVerifiers({ [oid]: async () => true })).toThrow(RangeError);
			}
		}
	});

	it('keeps display-only signature identifiers available to caller verifiers', () => {
		for (const oid of [
			OIDS.sha1WithRSAEncryption,
			OIDS.ecdsaWithSHA1,
			OIDS.ecdsaWithSHA224,
			OIDS.ed448,
		]) {
			expect(describeSignatureAlgorithm(oid, undefined)).not.toContain('Unknown');
			expect(
				getVerifySignatureConfigResult(oid, undefined, OIDS.ecPublicKey, OIDS.prime256v1),
			).toMatchObject({
				ok: false,
				code: 'unsupported_signature_algorithm_parameters',
			});
			expect(resolveSignatureVerifiers({ [oid]: async () => true }).has(oid)).toBe(true);
		}
		expect(describeSignatureAlgorithm(OIDS.x25519, undefined)).toBe(`Unknown (${OIDS.x25519})`);
	});

	it('keeps JWS admission independent of JWK and curve support', () => {
		expect(isRsaJwkAlgorithm('PS256')).toBe(true);
		expect(isRsaJwkAlgorithm('RSA-OAEP-512')).toBe(true);
		expect(isRsaJwkAlgorithm('RSA-OAEP')).toBe(false);
		expect(JWS_ALGORITHMS).toEqual([
			'RS256',
			'RS384',
			'RS512',
			'ES256',
			'ES384',
			'ML-DSA-44',
			'ML-DSA-65',
			'ML-DSA-87',
		]);
	});

	it('resolves the same AES-CBC widths by PEM name and PBES2 OID', () => {
		for (const [bits, oid] of [
			[128, OIDS.aes128Cbc],
			[192, OIDS.aes192Cbc],
			[256, OIDS.aes256Cbc],
		] as const) {
			const cipher = aesCbcByName(`AES-${bits}-CBC`);
			expect(cipher).toMatchObject({ keyLengthBits: bits, keyLengthBytes: bits / 8 });
			expect(aesCbcByOid(oid)).toBe(cipher);
		}
	});

	it('rejects unknown ciphers at both encrypted key export boundaries', async () => {
		const { privateKey } = await generateKeyPair({ kind: 'ecdsa', curve: 'P-256' });
		expect(keyHashName(privateKey.algorithm)).toBeUndefined();
		const options = { password: 'example', cipher: 'AES-256-GCM', iterations: 1 };
		await expectRejectedWith(callUntyped(exportEncryptedPkcs8Der, privateKey, options), Error);
		await expectRejectedWith(callUntyped(exportEncryptedSec1Pem, privateKey, options), Error);
	});

	it('rejects unrecognized names and foreign PBES2 profiles', () => {
		const parameters = {
			cipher: 'AES-256-CBC',
			prf: 'HMAC-SHA-256',
			salt: new Uint8Array(8),
			iv: new Uint8Array(16),
			iterations: 1,
		};
		for (const name of ['toString', 'constructor', '__proto__', 'sha-256', 'AES-256-GCM']) {
			expect(isRsaJwkAlgorithm(name)).toBe(false);
			expect(sha2ByName(name)).toBeUndefined();
			expect(primeEcByName(name)).toBeUndefined();
			expect(aesCbcByName(name)).toBeUndefined();
			expect(() =>
				callUntyped(encodePbes2AlgorithmIdentifier, { ...parameters, cipher: name }),
			).toThrow('Unsupported content encryption scheme');
		}
		expect(() =>
			callUntyped(encodePbes2AlgorithmIdentifier, { ...parameters, prf: 'HMAC-SHA-384' }),
		).toThrow('Unhandled Pbes2Prf');
	});
});
