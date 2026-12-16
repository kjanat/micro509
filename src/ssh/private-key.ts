/** Unencrypted openssh-key-v1 private key records. @module */

import { concatBytes } from '#micro509/internal/asn1/der';
import { PRIME_EC_CURVES } from '#micro509/internal/crypto/prime-ec';
import { ED25519 } from '#micro509/internal/crypto/safe-curves';
import { getCrypto, runProviderOperation } from '#micro509/internal/crypto/webcrypto';
import { bytesEqual } from '#micro509/internal/shared/bytes';
import { verifyKeyPair } from '#micro509/keys/pair';
import { pemDecodeOrThrow, pemEncode } from '#micro509/pem/pem';
import { unwrap } from '#micro509/result/result';
import {
	exportSshJwk,
	importPrivateMaterial,
	importPublicMaterial,
	jwkBytes,
	publicMaterialFromJwk,
} from '#micro509/ssh/jwk';
import type {
	ImportedOpenSshPrivateKey,
	ResolvedImportOptions,
	SshExportOptions,
	SshImportOptions,
	SshKeyType,
	SshPrivateMaterial,
	SshPublicMaterial,
	SshResult,
} from '#micro509/ssh/model';
import {
	assertComment,
	assertExportable,
	assertImportedComment,
	decodeSshBytes,
	MAX_MPINT_BYTES,
	MAX_STRING_BYTES,
	resolveImportOptions,
	textOf,
	toSshResult,
} from '#micro509/ssh/options';
import {
	algorithmOf,
	decodePublicBlob,
	ecPoint,
	encodePublicBlob,
	keyTypeOf,
	readEcdsaPublic,
	readEd25519Public,
	readRsaPublic,
	samePublicMaterial,
	sha256Fingerprint,
	sshCurveIdentifier,
	unhandledKey,
} from '#micro509/ssh/public-blob';
import type { SshReader } from '#micro509/ssh/wire';
import {
	bytesToBigint,
	createSshReader,
	sshFail,
	sshMpint,
	sshString,
	sshTextString,
	sshUint32,
} from '#micro509/ssh/wire';

const MAX_PRIVATE_KEY_FILE_BYTES = 32 * 1024;

const PRIVATE_KEY_LABEL = 'OPENSSH PRIVATE KEY';

const AUTH_MAGIC = Uint8Array.from('openssh-key-v1', (character) => character.charCodeAt(0));

const NO_CIPHER_BLOCK_SIZE = 8;

function readPrivateMaterial(
	reader: SshReader,
	envelopeType: SshKeyType,
	options: ResolvedImportOptions,
): SshPrivateMaterial {
	const declared = reader.name();
	if (declared !== envelopeType) {
		return sshFail('key_mismatch', 'Private section key type disagrees with the public key');
	}
	switch (envelopeType) {
		case 'ssh-rsa': {
			const pub = readRsaPublic(reader, 'n-e', options);
			const d = reader.mpint(MAX_MPINT_BYTES);
			const iqmp = reader.mpint(MAX_MPINT_BYTES);
			const p = reader.mpint(MAX_MPINT_BYTES);
			const q = reader.mpint(MAX_MPINT_BYTES);
			return { kind: 'rsa', pub, d, iqmp, p, q };
		}
		case 'ssh-ed25519': {
			const pub = readEd25519Public(reader);
			const secret = reader.string(MAX_STRING_BYTES);
			if (secret.length !== 2 * ED25519.keyBytes) {
				return sshFail('malformed', `Ed25519 private key is not ${2 * ED25519.keyBytes} bytes`);
			}
			if (!bytesEqual(secret.subarray(ED25519.keyBytes), pub.x)) {
				return sshFail('key_mismatch', 'Ed25519 private key suffix differs from the public key');
			}
			return { kind: 'ed25519', pub, seed: secret.subarray(0, ED25519.keyBytes) };
		}
		default: {
			const pub = readEcdsaPublic(reader, envelopeType, options);
			const d = reader.mpint(MAX_MPINT_BYTES);
			if (d.length > PRIME_EC_CURVES[pub.curve].size) {
				return sshFail('malformed', 'ECDSA private scalar is larger than the curve order');
			}
			return { kind: 'ecdsa', pub, d };
		}
	}
}

function assertRsaConsistent(material: Extract<SshPrivateMaterial, { kind: 'rsa' }>): void {
	const n = bytesToBigint(material.pub.n);
	const e = bytesToBigint(material.pub.e);
	const d = bytesToBigint(material.d);
	const p = bytesToBigint(material.p);
	const q = bytesToBigint(material.q);
	const iqmp = bytesToBigint(material.iqmp);
	if (p < 3n || q < 3n || p * q !== n) {
		sshFail('key_mismatch', 'RSA primes do not multiply to the modulus');
	}
	if (d >= n || (d * e) % (p - 1n) !== 1n || (d * e) % (q - 1n) !== 1n) {
		sshFail('key_mismatch', 'RSA private exponent does not match the public exponent');
	}
	if (iqmp >= p || (iqmp * q) % p !== 1n) {
		sshFail('key_mismatch', 'RSA coefficient is not the inverse of q modulo p');
	}
}

function assertPadding(reader: SshReader): void {
	const padding = reader.raw(reader.remaining());
	if (padding.length >= NO_CIPHER_BLOCK_SIZE) {
		sshFail('malformed', 'OpenSSH private key padding is too long');
	}
	padding.forEach((byte, index) => {
		if (byte !== index + 1) {
			sshFail('malformed', 'OpenSSH private key padding is invalid');
		}
	});
}

async function decodePrivateKey(
	input: string | Uint8Array,
	options: ResolvedImportOptions,
): Promise<ImportedOpenSshPrivateKey> {
	const text = textOf(input, MAX_PRIVATE_KEY_FILE_BYTES);
	const binary = decodeSshBytes(() => pemDecodeOrThrow(PRIVATE_KEY_LABEL, text));
	try {
		return await decodePrivateBinary(binary, options);
	} finally {
		binary.fill(0);
	}
}

async function decodePrivateBinary(
	binary: Uint8Array,
	options: ResolvedImportOptions,
): Promise<ImportedOpenSshPrivateKey> {
	const reader = createSshReader(binary);
	const magic = reader.raw(AUTH_MAGIC.length + 1);
	if (
		!bytesEqual(magic.subarray(0, AUTH_MAGIC.length), AUTH_MAGIC) ||
		magic[AUTH_MAGIC.length] !== 0
	) {
		return sshFail('malformed', 'Missing openssh-key-v1 magic');
	}
	const cipher = reader.name();
	const kdf = reader.name();
	if (cipher !== 'none' || kdf !== 'none') {
		return sshFail('unsupported', 'Encrypted OpenSSH private keys are not supported');
	}
	if (reader.string(MAX_STRING_BYTES).length !== 0) {
		return sshFail('malformed', 'KDF options must be empty for kdf none');
	}
	const keyCount = reader.uint32();
	if (keyCount === 0) {
		return sshFail('malformed', 'OpenSSH private key file holds no keys');
	}
	if (keyCount > 1) {
		return sshFail('unsupported', 'OpenSSH private key files with several keys are not supported');
	}
	const publicBlob = reader.string(MAX_STRING_BYTES);
	const envelope = decodePublicBlob(publicBlob, options);
	const section = reader.string(MAX_PRIVATE_KEY_FILE_BYTES);
	if (reader.remaining() !== 0) {
		return sshFail('malformed', 'OpenSSH private key file has trailing data');
	}
	if (section.length === 0 || section.length % NO_CIPHER_BLOCK_SIZE !== 0) {
		return sshFail('malformed', 'OpenSSH private section is not a multiple of the block size');
	}
	const inner = createSshReader(section);
	const firstCheck = inner.uint32();
	const secondCheck = inner.uint32();
	if (firstCheck !== secondCheck) {
		return sshFail('malformed', 'OpenSSH check integers differ');
	}
	const privateMaterial = readPrivateMaterial(inner, keyTypeOf(envelope), options);
	const comment = inner.text(MAX_STRING_BYTES);
	assertImportedComment(comment);
	assertPadding(inner);
	if (!samePublicMaterial(envelope, privateMaterial.pub)) {
		return sshFail('key_mismatch', 'Private section public key differs from the file public key');
	}
	if (privateMaterial.kind === 'rsa') {
		assertRsaConsistent(privateMaterial);
	}
	const publicKey = await importPublicMaterial(envelope, options);
	const privateKey = await importPrivateMaterial(privateMaterial, envelope, options);
	unwrap(await verifyKeyPair(publicKey, privateKey));
	return {
		keyType: keyTypeOf(envelope),
		algorithm: algorithmOf(envelope),
		publicKey,
		privateKey,
		comment,
		fingerprint: await sha256Fingerprint(encodePublicBlob(envelope)),
	};
}

/**
 * Import an unencrypted single-key `openssh-key-v1` private key file.
 *
 * Accepts the `-----BEGIN OPENSSH PRIVATE KEY-----` PEM that `ssh-keygen`
 * writes for RSA, Ed25519 and ECDSA P-256/P-384/P-521 keys. The cipher and
 * KDF must both be `none` with empty KDF options; any other value returns
 * `unsupported`, as does a file holding several keys. The check integers,
 * the `1, 2, 3, ...` padding, the block alignment, and the absence of trailing
 * bytes are verified, and RSA integers must be canonical positive `mpint`s.
 *
 * The public key embedded in the file must equal the public half of the
 * private section and its key type, or the result is `key_mismatch`.
 * For every key type, a signature made with the private key must verify
 * under the embedded public key. For RSA, the importer also checks
 * `p × q = n`, `d × e ≡ 1` modulo both `p-1` and `q-1`, and
 * `iqmp × q ≡ 1 (mod p)`. For Ed25519 the 32-byte suffix of the private
 * field must equal the public key. If WebCrypto rejects the private JWK
 * before the challenge, `backend_rejected` leaves the relationship unknown.
 *
 * Both keys are returned extractable. The decoded binary copy of the file is
 * zeroed before returning. JavaScript strings, including the PEM text and the
 * JWK members used for the import, cannot be zeroed, and `input` is never
 * modified.
 *
 * @param input - The PEM file as text or UTF-8 bytes, at most 32 KiB
 * @param options - Policy options; see {@linkcode SshImportOptions}
 *
 * @see {@linkcode importOpenSshPrivateKeyOrThrow} for the throwing variant
 * @see {@linkcode exportOpenSshPrivateKey} for the inverse operation
 */
export function importOpenSshPrivateKey(
	input: string | Uint8Array,
	options: SshImportOptions = {},
): Promise<SshResult<ImportedOpenSshPrivateKey>> {
	return toSshResult(() => decodePrivateKey(input, resolveImportOptions(options)));
}

/**
 * Throwing variant of {@linkcode importOpenSshPrivateKey}.
 *
 * @throws {ResultError} Carrying an {@linkcode SshErrorCode} as `code`
 */
export async function importOpenSshPrivateKeyOrThrow(
	input: string | Uint8Array,
	options: SshImportOptions = {},
): Promise<ImportedOpenSshPrivateKey> {
	return unwrap(await importOpenSshPrivateKey(input, options));
}

/**
 * Export a private key as an unencrypted `openssh-key-v1` PEM file.
 *
 * The file holds one key, cipher `none` and KDF `none`, with the check
 * integers drawn from the WebCrypto random source and the public key derived
 * from the private key. `ssh-keygen` reads it directly. Check integers are
 * random, so compare keys, not file bytes, between two exports.
 *
 * The private `CryptoKey` must be extractable. The binary encoding is zeroed
 * after the PEM text is built; the returned string and the JWK used for the
 * export cannot be zeroed.
 *
 * @throws {ResultError} Carrying an {@linkcode SshExportErrorCode} as `code`
 *
 * @see {@linkcode importOpenSshPrivateKey} for the inverse operation
 */
export async function exportOpenSshPrivateKey(
	privateKey: CryptoKey,
	options: SshExportOptions = {},
): Promise<string> {
	const comment = options.comment === undefined ? '' : options.comment;
	assertComment(comment);
	assertExportable(privateKey, 'private');
	const jwk = await exportSshJwk(privateKey);
	const material = publicMaterialFromJwk(jwk, privateKey.algorithm.name);
	const fields = privateFields(material, jwk);
	const checkInt = await runProviderOperation(
		'WebCrypto could not generate the SSH check integer',
		() => getCrypto().getRandomValues(new Uint32Array(1))[0] ?? 0,
	);
	const unpadded = concatBytes([
		sshUint32(checkInt),
		sshUint32(checkInt),
		sshTextString(keyTypeOf(material)),
		fields,
		sshTextString(comment),
	]);
	const paddingLength =
		(NO_CIPHER_BLOCK_SIZE - (unpadded.length % NO_CIPHER_BLOCK_SIZE)) % NO_CIPHER_BLOCK_SIZE;
	const section = concatBytes([
		unpadded,
		Uint8Array.from({ length: paddingLength }, (_, index) => index + 1),
	]);
	const file = concatBytes([
		AUTH_MAGIC,
		Uint8Array.of(0),
		sshTextString('none'),
		sshTextString('none'),
		sshUint32(0),
		sshUint32(1),
		sshString(encodePublicBlob(material)),
		sshString(section),
	]);
	try {
		return pemEncode(PRIVATE_KEY_LABEL, file);
	} finally {
		unpadded.fill(0);
		section.fill(0);
		file.fill(0);
		fields.fill(0);
	}
}

function privateFields(material: SshPublicMaterial, jwk: JsonWebKey): Uint8Array {
	switch (material.kind) {
		case 'rsa':
			return concatBytes([
				sshMpint(material.n),
				sshMpint(material.e),
				sshMpint(jwkBytes(jwk, 'd')),
				sshMpint(jwkBytes(jwk, 'qi')),
				sshMpint(jwkBytes(jwk, 'p')),
				sshMpint(jwkBytes(jwk, 'q')),
			]);
		case 'ecdsa':
			return concatBytes([
				sshTextString(sshCurveIdentifier(material.curve)),
				sshString(ecPoint(material)),
				sshMpint(jwkBytes(jwk, 'd')),
			]);
		case 'ed25519':
			return concatBytes([
				sshString(material.x),
				sshString(concatBytes([jwkBytes(jwk, 'd'), material.x])),
			]);
		default:
			return unhandledKey(material);
	}
}
