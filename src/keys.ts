/**
 * Generate keys and move them between WebCrypto, PEM, DER, and JWK formats.
 *
 * Start with {@linkcode generateKeyPair}. Load a private key with
 * {@linkcode importPkcs8Pem}, or protect an exported key with
 * {@linkcode exportEncryptedPkcs8Pem}.
 *
 * Supports RSA (PKCS#1v1.5, PSS, and OAEP), ECDSA (P-256, P-384, P-521), and Ed25519 keys.
 * Generated and imported WebCrypto keys are extractable by default. To import a
 * non-extractable private key, pass `{ extractable: false }` to
 * {@linkcode importPrivateKeyPem} or {@linkcode importPrivateKeyPemOrThrow}.
 *
 * @example
 * ```ts
 * import { unwrap } from 'micro509';
 * import { generateKeyPair, exportSpkiPem, importSpkiPem } from 'micro509/keys';
 *
 * // Generate and export
 * const keys = await generateKeyPair({ kind: 'ecdsa', curve: 'P-256' });
 * const publicPem = await exportSpkiPem(keys.publicKey);
 *
 * // Import — Result-returning; unwrap() throws on failure
 * const publicKey = unwrap(await importSpkiPem(publicPem, { kind: 'ecdsa', curve: 'P-256' }));
 * ```
 *
 * @module micro509/keys
 */

export type { EcNamedCurve } from '#micro509/internal/crypto/curve-parameters';
export type { KdfLimitOptions } from '#micro509/internal/password/budget';
export type {
	Pbes2EncryptionOptions,
	Pbes2EncryptionScheme,
	Pbes2Parameters,
	Pbes2Prf,
} from '#micro509/internal/password/pbes2';
export { parsePbes2AlgorithmIdentifier } from '#micro509/internal/password/pbes2';
export type {
	EcKeyAlgorithmInput,
	Ed25519KeyAlgorithmInput,
	ImportEcKeyInput,
	ImportEd25519KeyInput,
	ImportRsaKeyInput,
	KeyAlgorithmInput,
	PrivateKeyImportInput,
	PublicKeyImportInput,
	RsaHash,
	RsaKeyAlgorithmInput,
	RsaScheme,
	RsaSignatureScheme,
} from '#micro509/keys/algorithms';
export { derivePublicKey } from '#micro509/keys/derive';
export type { KeyPairMaterial } from '#micro509/keys/generate';
export { exportBinaryBase64, generateKeyPair, wrapKeyPair } from '#micro509/keys/generate';
export type {
	ImportKeyErrorCode,
	ImportKeyErrorDetails,
	ImportKeyFailure,
	ImportKeyReason,
	ImportKeyResult,
	ImportKeyStage,
} from '#micro509/keys/import';
export { KEY_IMPORT_REASONS } from '#micro509/keys/import';
export {
	exportPrivateJwk,
	exportPublicJwk,
	importPrivateJwk,
	importPrivateJwkOrThrow,
	importPublicJwk,
	importPublicJwkOrThrow,
} from '#micro509/keys/jwk';
export type {
	DecryptRsaOaepErrorCode,
	DecryptRsaOaepFailure,
	DecryptRsaOaepResult,
	EncryptRsaOaepErrorCode,
	EncryptRsaOaepFailure,
	EncryptRsaOaepResult,
	RsaOaepOptions,
} from '#micro509/keys/oaep';
export {
	decryptRsaOaep,
	decryptRsaOaepOrThrow,
	encryptRsaOaep,
	encryptRsaOaepOrThrow,
} from '#micro509/keys/oaep';
export type { KeyOperationErrorCode } from '#micro509/keys/operation';
export type { VerifyKeyPairErrorCode, VerifyKeyPairResult } from '#micro509/keys/pair';
export { verifyKeyPair } from '#micro509/keys/pair';
export type {
	ImportEncryptedKeyErrorCode,
	ImportEncryptedKeyFailure,
	ImportEncryptedKeyOptions,
	ImportEncryptedKeyResult,
} from '#micro509/keys/private/encrypted';
export type { EncryptedPkcs8Options } from '#micro509/keys/private/encrypted-pkcs8';
export {
	exportEncryptedPkcs8Der,
	exportEncryptedPkcs8Pem,
	importEncryptedPkcs8Der,
	importEncryptedPkcs8DerOrThrow,
	importEncryptedPkcs8Pem,
	importEncryptedPkcs8PemOrThrow,
	inspectEncryptedPkcs8Der,
} from '#micro509/keys/private/encrypted-pkcs8';
export type { PrivateKeyPemImportOptions } from '#micro509/keys/private/pem';
export { importPrivateKeyPem, importPrivateKeyPemOrThrow } from '#micro509/keys/private/pem';
export {
	exportPkcs1Der,
	exportPkcs1Pem,
	importPkcs1Der,
	importPkcs1DerOrThrow,
	importPkcs1Pem,
	importPkcs1PemOrThrow,
} from '#micro509/keys/private/pkcs1';
export {
	exportPkcs8Der,
	exportPkcs8Pem,
	importPkcs8Base64,
	importPkcs8Base64OrThrow,
	importPkcs8Der,
	importPkcs8DerOrThrow,
	importPkcs8Pem,
	importPkcs8PemOrThrow,
} from '#micro509/keys/private/pkcs8';
export {
	exportSec1Der,
	exportSec1Pem,
	importSec1Der,
	importSec1DerOrThrow,
	importSec1Pem,
	importSec1PemOrThrow,
} from '#micro509/keys/private/sec1';
export type { LegacyPemEncryptionOptions } from '#micro509/keys/private/traditional-pem';
export {
	exportEncryptedPkcs1Pem,
	exportEncryptedSec1Pem,
	importEncryptedPkcs1Pem,
	importEncryptedPkcs1PemOrThrow,
	importEncryptedSec1Pem,
	importEncryptedSec1PemOrThrow,
} from '#micro509/keys/private/traditional-pem';
export type { RebindRsaHashErrorCode, RebindRsaHashResult } from '#micro509/keys/rsa-hash';
export { rebindRsaHash } from '#micro509/keys/rsa-hash';
export { exportSpkiDer, importSpkiDer, importSpkiDerOrThrow } from '#micro509/keys/spki';
export {
	exportSpkiPem,
	importSpkiBase64,
	importSpkiBase64OrThrow,
	importSpkiPem,
	importSpkiPemOrThrow,
} from '#micro509/keys/spki-text';
