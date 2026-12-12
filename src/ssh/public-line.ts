/**
 * OpenSSH public-key lines, unencrypted `openssh-key-v1` private keys, and
 * `SHA256:` fingerprints for RSA, Ed25519, and ECDSA on P-256, P-384 and P-521.
 *
 * Keys move through the existing WebCrypto, JWK and PKCS#8/SPKI APIs of
 * `micro509/keys`. Nothing here opens a connection, speaks the SSH transport,
 * reads SSH certificates, evaluates `authorized_keys` options, or decrypts a
 * private key.
 *
 * The `ssh-rsa` key type names the RSA public-key encoding (RFC 4253 §6.6). It
 * does not select a signature hash: RFC 8332 §3 keeps the `ssh-rsa` key format
 * for the `rsa-sha2-256` and `rsa-sha2-512` signature algorithms. Importing an
 * `ssh-rsa` key enables no SHA-1 signature.
 *
 * @example
 * ```ts
 * import { generateKeyPair, unwrap } from 'micro509';
 * import {
 * 	exportOpenSshPrivateKey,
 * 	exportSshPublicKey,
 * 	importOpenSshPrivateKey,
 * } from 'micro509/ssh';
 *
 * const keys = await generateKeyPair({ kind: 'ed25519' });
 * const line = await exportSshPublicKey(keys.publicKey, { comment: 'me@host' });
 * const pem = await exportOpenSshPrivateKey(keys.privateKey, { comment: 'me@host' });
 * const imported = unwrap(await importOpenSshPrivateKey(pem));
 * console.log(line, imported.fingerprint);
 * ```
 *
 * @module
 */

import { base64Decode, base64Encode } from '#micro509/internal/shared/base64';
import { exportPrivateJwk, exportPublicJwk } from '#micro509/keys/jwk';
import { unwrap } from '#micro509/result/result';
import { importPublicMaterial, publicMaterialFromJwk } from '#micro509/ssh/jwk';
import type {
	ImportedSshPublicKey,
	ResolvedImportOptions,
	SshExportOptions,
	SshImportOptions,
	SshResult,
} from '#micro509/ssh/model';
import {
	assertComment,
	assertExportable,
	assertImportedComment,
	exportFail,
	resolveImportOptions,
	textOf,
	toSshResult,
} from '#micro509/ssh/options';
import {
	algorithmOf,
	asSshKeyType,
	decodePublicBlob,
	encodePublicBlob,
	keyTypeOf,
	sha256Fingerprint,
} from '#micro509/ssh/public-blob';
import { sshFail } from '#micro509/ssh/wire';

const MAX_PUBLIC_KEY_LINE_BYTES = 16 * 1024;

const PUBLIC_KEY_LINE = /^([^ \t]+)[ \t]+([A-Za-z0-9+/]+={0,2})(?:[ \t]+(.*))?$/s;

async function decodePublicKeyLine(
	input: string | Uint8Array,
	options: ResolvedImportOptions,
): Promise<ImportedSshPublicKey> {
	const text = textOf(input, MAX_PUBLIC_KEY_LINE_BYTES).replace(/\r?\n$/, '');
	if (/[\r\n]/.test(text)) {
		return sshFail('malformed', 'SSH public key must be a single line');
	}
	const match = PUBLIC_KEY_LINE.exec(text);
	if (match === null) {
		return sshFail('malformed', 'SSH public key line is not "<type> <base64> [comment]"');
	}
	const [, typeToken = '', encoded = '', comment = ''] = match;
	assertImportedComment(comment);
	const keyType = asSshKeyType(typeToken);
	if (keyType === undefined) {
		return sshFail('unsupported', 'Unsupported SSH key type');
	}
	const blob = base64Decode(encoded);
	const material = decodePublicBlob(blob, options);
	if (keyTypeOf(material) !== keyType) {
		return sshFail('key_mismatch', 'Line key type disagrees with the key blob');
	}
	return {
		keyType,
		algorithm: algorithmOf(material),
		publicKey: await importPublicMaterial(material, options),
		comment,
		fingerprint: await sha256Fingerprint(encodePublicBlob(material)),
	};
}

/**
 * Import an OpenSSH public-key line (`<type> <base64> [comment]`).
 *
 * Reads `ssh-rsa`, `ssh-ed25519`, and `ecdsa-sha2-nistp256/384/521` keys as
 * written by `ssh-keygen` into `.pub` files. The line key type must equal the
 * type inside the blob (RFC 4253 §6.6), an ECDSA curve identifier must equal
 * its key type suffix (RFC 5656 §3.1), and trailing data after the blob is
 * rejected. Fields are separated by spaces or tabs, one trailing line break
 * is allowed, and everything after the base64 field is the comment.
 * `authorized_keys` options and SSH certificate types are not read.
 *
 * Input is capped at 16 KiB and RSA moduli at 16384 bits. `input` is never
 * modified.
 *
 * @param input - The line as text or UTF-8 bytes
 * @param options - Policy options; see {@linkcode SshImportOptions}
 * @returns The WebCrypto verification key, its comment and its SHA-256 fingerprint
 *
 * @see {@linkcode importSshPublicKeyOrThrow} for the throwing variant
 * @see {@linkcode exportSshPublicKey} for the inverse operation
 */
export function importSshPublicKey(
	input: string | Uint8Array,
	options: SshImportOptions = {},
): Promise<SshResult<ImportedSshPublicKey>> {
	return toSshResult(() => decodePublicKeyLine(input, resolveImportOptions(options)));
}

/**
 * Throwing variant of {@linkcode importSshPublicKey}.
 *
 * @throws {ResultError} Carrying an {@linkcode SshErrorCode} as `code`
 */
export async function importSshPublicKeyOrThrow(
	input: string | Uint8Array,
	options: SshImportOptions = {},
): Promise<ImportedSshPublicKey> {
	return unwrap(await importSshPublicKey(input, options));
}

/**
 * Export a public key as an OpenSSH public-key line.
 *
 * Writes `<type> <base64> [comment]` with padded base64 and no trailing line
 * break, the form `ssh-keygen` puts in `.pub` files. ECDSA points are written
 * uncompressed. The key must be an extractable RSA, ECDSA (P-256, P-384,
 * P-521) or Ed25519 public `CryptoKey`.
 *
 * @throws {ResultError} Carrying an {@linkcode SshExportErrorCode} as `code`
 *
 * @see {@linkcode importSshPublicKey} for the inverse operation
 */
export async function exportSshPublicKey(
	publicKey: CryptoKey,
	options: SshExportOptions = {},
): Promise<string> {
	const comment = options.comment === undefined ? '' : options.comment;
	assertComment(comment);
	assertExportable(publicKey, 'public');
	const material = publicMaterialFromJwk(
		await exportPublicJwk(publicKey),
		publicKey.algorithm.name,
	);
	const line = `${keyTypeOf(material)} ${base64Encode(encodePublicBlob(material))}`;
	return comment === '' ? line : `${line} ${comment}`;
}

/**
 * The `SHA256:` fingerprint `ssh-keygen -l -E sha256` prints for a key.
 *
 * It is the SHA-256 digest of the SSH public-key blob (RFC 4253 §6.6 layout),
 * base64-encoded without padding and prefixed with `SHA256:`. It differs from a
 * certificate fingerprint and from a digest of the SPKI encoding. Pass a
 * public or private `CryptoKey`, or the raw blob bytes (the decoded base64
 * field of a public-key line). A private key must be extractable.
 *
 * @throws {ResultError} Carrying an {@linkcode SshExportErrorCode} when a `CryptoKey` cannot be encoded
 */
export async function sshFingerprintSha256(key: CryptoKey | Uint8Array): Promise<string> {
	if (key instanceof Uint8Array) {
		return await sha256Fingerprint(key);
	}
	if (key.type === 'secret') {
		exportFail('invalid_key', 'Expected a public or private key');
	}
	assertExportable(key, key.type);
	const jwk = key.type === 'private' ? await exportPrivateJwk(key) : await exportPublicJwk(key);
	const material = publicMaterialFromJwk(jwk, key.algorithm.name);
	return await sha256Fingerprint(encodePublicBlob(material));
}
