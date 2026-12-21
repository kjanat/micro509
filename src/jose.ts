/**
 * Optional JOSE surface: compact JWE plus signed compact JWS and JWT (RS256/384/512, ES256/384,
 * and native ML-DSA-44/65/87), JWK Sets, and opt-in remote JWKS
 * resolution. Importing this entrypoint performs no network access.
 *
 * Start with {@linkcode verifyJwt} for tokens, {@linkcode createJwksKeyResolver} for a local
 * JWK Set, and {@linkcode createRemoteJwksKeyResolver} to read keys from a trusted URL.
 *
 * @module micro509/jose
 */

export { base64UrlDecode, base64UrlEncode } from '#micro509/jose/codecs/base64url';
export type { JsonObject, JsonValue } from '#micro509/jose/codecs/strict-json';
export type { JoseLimits } from '#micro509/jose/compact';
export { DEFAULT_JOSE_LIMITS } from '#micro509/jose/compact';
export type {
	JoseErrorCode,
	JoseErrorDetails,
	JoseErrorResult,
	JoseFailure,
	JoseResult,
	JweErrorCode,
	JwsParseErrorCode,
	JwsPolicyErrorCode,
	JwtClaimsErrorCode,
	JwtIssuerErrorCode,
	KeyResolutionErrorCode,
	VerifyJwsErrorCode,
	VerifyJwtErrorCode,
} from '#micro509/jose/errors';
export type {
	DecryptedJwe,
	DecryptJweOptions,
	EncryptJweInput,
	JweAlgorithm,
	JweEncryption,
	JweHeader,
} from '#micro509/jose/jwe';
export { decryptCompactJwe, encryptCompactJwe } from '#micro509/jose/jwe';
export { createJwksKeyResolver, importJwkEntry } from '#micro509/jose/jwk-import';
export type {
	AkpJwkEntry,
	EcJwkEntry,
	JwkEntry,
	JwkEntryBase,
	JwkMetadata,
	JwkSelector,
	Jwks,
	JwksLimits,
	ParseJwksErrorCode,
	RsaJwkEntry,
	SupportedJwkEntry,
	UnsupportedJwkEntry,
} from '#micro509/jose/jwks';
export { DEFAULT_JWKS_LIMITS, parseJwks, selectJwk, validateJwks } from '#micro509/jose/jwks';
export type {
	JwsHeader,
	JwsHeaderInput,
	JwsKeyRequest,
	JwsKeyResolver,
	ProtectedHeaderPolicy,
	SignJoseErrorCode,
	SignJwsInput,
	TokenTypePolicy,
	Unchecked,
	UnverifiedJws,
	VerifiedJws,
	VerifyJwsOptions,
} from '#micro509/jose/jws';
export { parseCompactJws, signCompactJws, verifyCompactJws } from '#micro509/jose/jws';
export type { JwsAlgorithm, MlDsaAlgorithm } from '#micro509/jose/jws-profile';
export {
	JWS_ALGORITHMS,
	MIN_JWS_RSA_MODULUS_BITS,
	MIN_RS256_MODULUS_BITS,
} from '#micro509/jose/jws-profile';
export type {
	FutureIssuedAtPolicy,
	JwtClaimsPolicy,
	JwtIssuerPolicy,
	JwtIssuerVerifierOptions,
	RegisteredClaims,
	SignJwtInput,
	UnverifiedJwt,
	VerifiedIssuerJwt,
	VerifiedJwt,
	VerifyJwtOptions,
} from '#micro509/jose/jwt';
export {
	createJwtIssuerVerifier,
	decodeJwtUnverified,
	MAX_CLOCK_TOLERANCE_SECONDS,
	signJwt,
	verifyJwt,
} from '#micro509/jose/jwt';
export type {
	JwksRequestInit,
	JwksTransport,
	RemoteJwksConfig,
	RemoteJwksConfigErrorCode,
	RemoteJwksRedirectPolicy,
} from '#micro509/jose/remote-jwks';
export { createRemoteJwksKeyResolver } from '#micro509/jose/remote-jwks';
