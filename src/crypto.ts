/**
 * Byte digests, secure randomness, message authentication, detached signatures
 * and ECDSA signature encoding conversion.
 *
 * @module micro509/crypto
 */

export type { RandomBytesErrorCode } from '#micro509/crypto/bytes';
export { randomBytes, sha2Digest, sha256 } from '#micro509/crypto/bytes';
export type {
	SignatureProfileInput,
	SignatureVerifier,
	SignatureVerifierInput,
	SignatureVerifiers,
	SignDataResult,
	VerifySignatureConfigFailure,
	VerifySignatureInput,
	VerifySignatureLimitFailure,
	VerifySignatureResult,
	VerifySignatureWithKeyInput,
	VerifySignedDataFailure,
	VerifySignedDataResult,
	VerifySignedDataSuccess,
} from '#micro509/crypto/crypto';
export {
	ecdsaSignatureDerToRaw,
	ecdsaSignatureRawToDer,
	signData,
	verifySignatureWithKey,
} from '#micro509/crypto/crypto';
export type { HmacSha256ErrorCode, HmacSha256Result } from '#micro509/crypto/hmac';
export { importHmacSha256Key, signHmacSha256, verifyHmacSha256 } from '#micro509/crypto/hmac';
export type { S256Pkce } from '#micro509/crypto/pkce';
export { createS256Pkce, s256PkceChallenge } from '#micro509/crypto/pkce';
export { verifySignature } from '#micro509/crypto/verify';
export type { Sha2DigestName } from '#micro509/internal/crypto/digest-names';
export { normalizeSha2Digest } from '#micro509/internal/crypto/digest-names';
