/**
 * Compact JWS (RFC 7515) parsing, signing and verification with an explicit algorithm and token
 * type policy. Parsing yields an {@linkcode UnverifiedJws}; only {@linkcode verifyCompactJws}
 * yields a {@linkcode VerifiedJws}.
 *
 * @module
 */

import { ecdsaSignatureDerToRaw, signData, verifySignatureWithKey } from '#micro509/crypto/crypto';
import { toArrayBuffer } from '#micro509/internal/asn1/asn1';
import { ECDSA_CURVES, ecdsaSignatureBytes } from '#micro509/internal/crypto/curve-parameters';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import { base64UrlDecode, base64UrlEncode } from '#micro509/jose/codecs/base64url';
import type { JsonObject, JsonValue } from '#micro509/jose/codecs/strict-json';
import { isJsonArray } from '#micro509/jose/codecs/strict-json';
import type { JoseLimits, ResolvedJoseLimits } from '#micro509/jose/compact';
import { decodeJsonObject, resolveJoseLimits } from '#micro509/jose/compact';
import type {
	JoseErrorDetails,
	JoseErrorResult,
	JoseResult,
	JwsParseErrorCode,
	KeyResolutionErrorCode,
	VerifyJwsErrorCode,
} from '#micro509/jose/errors';
import { joseFailure } from '#micro509/jose/errors';
import type { JwsAlgorithm, JwsAlgorithmProfile, MlDsaAlgorithm } from '#micro509/jose/jws-profile';
import {
	checkJwsKey,
	checkJwsVerificationKey,
	isMlDsaAlgorithm,
	JWS_ALGORITHMS,
	jwsAlgorithmProfile,
} from '#micro509/jose/jws-profile';
import { successResult, throwMicro509Error } from '#micro509/result/result';

/** A protected header. Every member the token carried stays reachable through `members`. */
export interface JwsHeader<TAlgorithm extends string = string> {
	/** The `alg` member. */
	readonly alg: TAlgorithm;
	/** The `typ` member, when present. */
	readonly typ?: string;
	/** The `kid` member, when present. */
	readonly kid?: string;
	/** The `cty` member, when present. */
	readonly cty?: string;
	/** Every header member as the token carried it. */
	readonly members: JsonObject;
}

/**
 * A parsed token whose signature has not been checked. Nothing in it is trustworthy until
 * {@linkcode verifyCompactJws} succeeds.
 */
export interface UnverifiedJws {
	/** Always `false`. */
	readonly verified: false;
	/** The header, unauthenticated. */
	readonly header: JwsHeader;
	/** The payload bytes, unauthenticated. */
	readonly payload: Uint8Array;
	/** ASCII bytes of `BASE64URL(header) || '.' || BASE64URL(payload)`. */
	readonly signingInput: Uint8Array;
	/** The decoded signature bytes. */
	readonly signature: Uint8Array;
}

/** A token whose signature verified under the caller's algorithm and key policy. */
export interface VerifiedJws {
	/** Always `true`. */
	readonly verified: true;
	/** The authenticated protected header. */
	readonly header: JwsHeader<JwsAlgorithm>;
	/** The authenticated payload bytes. */
	readonly payload: Uint8Array;
}

/** What a key resolver is asked for. The header is unauthenticated. */
export interface JwsKeyRequest {
	/** The unauthenticated header of the token being verified. */
	readonly header: JwsHeader<JwsAlgorithm>;
	/** The algorithm the policy admitted for this token. */
	readonly algorithm: JwsAlgorithm;
	/** The `kid` header, when present. */
	readonly kid?: string;
	/** Cancellation from {@linkcode VerifyJwsOptions.signal}. */
	readonly signal?: AbortSignal;
}

/** Supplies the verification key for a token. */
export type JwsKeyResolver = (
	request: JwsKeyRequest,
) => Promise<JoseResult<CryptoKey, KeyResolutionErrorCode>>;

/** Marks a policy dimension as deliberately not checked. */
export interface Unchecked {
	/** Always `true`. */
	readonly unchecked: true;
}

/**
 * Expectation for the `typ` header (RFC 7515 §4.1.9, RFC 8725 §3.11).
 *
 * A string requires that media type, compared case-insensitively with an omitted `application/`
 * prefix restored. `{ absent: true }` requires the header to be missing. `{ unchecked: true }`
 * skips the comparison. When omission is allowed, use `{ ifPresent: 'JWT', match: 'exact' }`
 * for a case-sensitive literal or `match: 'media'` for the same normalization as a string.
 * A present non-string header is always invalid.
 */
export type TokenTypePolicy =
	| string
	| { readonly absent: true }
	| { readonly ifPresent: string; readonly match: 'exact' | 'media' }
	| Unchecked;

/** Additional constraints on the protected header, checked before resolving a key. */
export interface ProtectedHeaderPolicy {
	/** Each named member must be present as a nonempty string, for example `kid`. */
	readonly requiredNonEmptyStrings?: readonly string[];
	/** Each named member must be absent, for example `b64` even when its value is true. */
	readonly forbidden?: readonly string[];
}

/** Options for {@linkcode verifyCompactJws}. */
export interface VerifyJwsOptions {
	/** Algorithms admitted for this token use. Never derived from the token. */
	readonly algorithms: readonly [JwsAlgorithm, ...JwsAlgorithm[]];
	/** A fixed verification key, or a resolver chosen by the caller. */
	readonly key: CryptoKey | JwsKeyResolver;
	/** The token type this verification accepts. */
	readonly tokenType: TokenTypePolicy;
	/** Optional profile-specific constraints in addition to the token type and parser checks. */
	readonly protectedHeader?: ProtectedHeaderPolicy;
	/** Overrides for {@linkcode DEFAULT_JOSE_LIMITS}. */
	readonly limits?: Partial<JoseLimits>;
	/** Cancels key resolution. */
	readonly signal?: AbortSignal;
}

/** Header members {@linkcode signCompactJws} sets beside `alg`. */
export interface JwsHeaderInput {
	/** Token type. */
	readonly typ?: string;
	/** Key identifier. */
	readonly kid?: string;
	/** Content type. */
	readonly cty?: string;
}

/** Input for {@linkcode signCompactJws}. */
export interface SignJwsInput {
	/** A signing key matching the RSA hash, ECDSA curve or ML-DSA parameter set. RSA needs at least 2048 bits. */
	readonly privateKey: CryptoKey;
	/** The signature algorithm. */
	readonly algorithm: JwsAlgorithm;
	/** The payload bytes. */
	readonly payload: Uint8Array;
	/** Header members beside `alg`. */
	readonly header?: JwsHeaderInput;
}

/** Codes {@linkcode signCompactJws} and {@linkcode signJwt} throw. */
export type SignJoseErrorCode =
	| 'unsupported_algorithm'
	| 'signing_failed'
	| 'incompatible_key'
	| 'invalid_header'
	| 'invalid_claims';

const textEncoder = new TextEncoder();

function maxEncodedLength(decodedBytes: number): number {
	return Math.ceil((decodedBytes * 4) / 3);
}

function decodeSegment(
	segment: string,
	maxBytes: number,
	name: string,
): JoseResult<Uint8Array, JwsParseErrorCode> {
	if (segment.length > maxEncodedLength(maxBytes)) {
		return joseFailure('limit_exceeded', `JWS ${name} exceeds ${maxBytes} bytes`);
	}
	const bytes = base64UrlDecode(segment);
	if (bytes === undefined) {
		return joseFailure('invalid_encoding', `JWS ${name} is not canonical base64url`);
	}
	return successResult(bytes);
}

function optionalString(
	members: JsonObject,
	name: string,
): JoseResult<string | undefined, JwsParseErrorCode> {
	if (!Object.hasOwn(members, name)) return successResult(undefined);
	const value = members[name];
	if (typeof value !== 'string') {
		return joseFailure('invalid_header', `JWS header "${name}" is not a string`);
	}
	return successResult(value);
}

function criticalNames(members: JsonObject): JoseResult<readonly string[], JwsParseErrorCode> {
	if (!Object.hasOwn(members, 'crit')) return successResult([]);
	const crit: JsonValue | undefined = members.crit;
	if (!isJsonArray(crit) || crit.length === 0) {
		return joseFailure('invalid_header', 'JWS header "crit" is not a non-empty array');
	}
	const names: string[] = [];
	for (const entry of crit) {
		if (typeof entry !== 'string' || names.includes(entry)) {
			return joseFailure('invalid_header', 'JWS header "crit" holds a non-string or repeated name');
		}
		names.push(entry);
	}
	return successResult(names);
}

function parseHeader(
	bytes: Uint8Array,
	limits: JoseLimits,
): JoseResult<JwsHeader, JwsParseErrorCode> {
	const object = decodeJsonObject(bytes, limits, 'header', 'invalid_header');
	if (!object.ok) return object;
	const members = object.value;
	const alg = members.alg;
	if (typeof alg !== 'string' || alg.length === 0) {
		return joseFailure('invalid_header', 'JWS header "alg" is missing or not a string');
	}
	const typ = optionalString(members, 'typ');
	if (!typ.ok) return typ;
	const kid = optionalString(members, 'kid');
	if (!kid.ok) return kid;
	const cty = optionalString(members, 'cty');
	if (!cty.ok) return cty;
	const crit = criticalNames(members);
	if (!crit.ok) return crit;
	if (members.b64 === false || crit.value.includes('b64')) {
		return joseFailure(
			'unsupported_unencoded_payload',
			'Unencoded and detached payloads (RFC 7797) are not supported',
		);
	}
	if (Object.hasOwn(members, 'b64') && typeof members.b64 !== 'boolean') {
		return joseFailure('invalid_header', 'JWS header "b64" is not a boolean');
	}
	if (crit.value.length > 0) {
		return joseFailure('unsupported_critical_header', 'JWS header lists critical extensions', {
			alg,
			crit: crit.value,
		});
	}
	return successResult({
		alg,
		...(typ.value === undefined ? {} : { typ: typ.value }),
		...(kid.value === undefined ? {} : { kid: kid.value }),
		...(cty.value === undefined ? {} : { cty: cty.value }),
		members,
	});
}

/**
 * Parses a compact JWS without checking its signature.
 *
 * Refuses tokens that are oversized, do not have exactly three segments, carry non-canonical
 * base64url, invalid UTF-8, a header that is not a duplicate-free JSON object with a string `alg`,
 * a `crit` list, or an unencoded payload (`b64: false`). The result is {@linkcode UnverifiedJws};
 * pass the token to {@linkcode verifyCompactJws} before trusting any of it.
 */
export function parseCompactJws(
	token: string,
	limits?: Partial<JoseLimits>,
): JoseResult<UnverifiedJws, JwsParseErrorCode | 'invalid_options'> {
	const resolved = resolveJoseLimits(limits);
	if (!resolved.ok) return resolved;
	return parseJwsWithLimits(token, resolved.value);
}

/** Parses a JWS with previously validated limits, shared with JWT decoding and verification. */
export function parseJwsWithLimits(
	token: string,
	bounds: ResolvedJoseLimits,
): JoseResult<UnverifiedJws, JwsParseErrorCode> {
	if (typeof token !== 'string') {
		return joseFailure('malformed_token', 'JWS token is not a string');
	}
	if (token.length > bounds.maxTokenLength) {
		return joseFailure('token_too_large', `JWS token exceeds ${bounds.maxTokenLength} characters`);
	}
	const segments = token.split('.');
	const [headerSegment, payloadSegment, signatureSegment] = segments;
	if (
		segments.length !== 3 ||
		headerSegment === undefined ||
		payloadSegment === undefined ||
		signatureSegment === undefined ||
		headerSegment.length === 0
	) {
		return joseFailure('malformed_token', 'JWS compact serialization needs three segments');
	}
	const headerBytes = decodeSegment(headerSegment, bounds.maxHeaderBytes, 'header');
	if (!headerBytes.ok) return headerBytes;
	const header = parseHeader(headerBytes.value, bounds);
	if (!header.ok) return header;
	const payload = decodeSegment(payloadSegment, bounds.maxPayloadBytes, 'payload');
	if (!payload.ok) return payload;
	const signatureLimit = isMlDsaAlgorithm(header.value.alg)
		? bounds.maxMlDsaSignatureBytes
		: bounds.maxSignatureBytes;
	const signature = decodeSegment(signatureSegment, signatureLimit, 'signature');
	if (!signature.ok) return signature;
	return successResult({
		verified: false,
		header: header.value,
		payload: payload.value,
		signingInput: textEncoder.encode(`${headerSegment}.${payloadSegment}`),
		signature: signature.value,
	});
}

/**
 * Comparison key for a media type per RFC 7515 §4.1.9: type, subtype and parameter names fold to
 * lower case, an omitted `application/` is restored, and parameter values stay exact.
 */
export function mediaTypeKey(value: string): string {
	const [essence = '', ...parameters] = value.split(';');
	const type = essence.trim().toLowerCase();
	const normalized = parameters.map((parameter) => {
		const separator = parameter.indexOf('=');
		return separator < 0
			? parameter.trim().toLowerCase()
			: `${parameter.slice(0, separator).trim().toLowerCase()}=${parameter.slice(separator + 1).trim()}`;
	});
	return [type.includes('/') ? type : `application/${type}`, ...normalized].join(';');
}

/** A token type policy reduced to the one form verification compares against. */
export type TypeRule =
	| { readonly kind: 'media'; readonly key: string; readonly optional: boolean }
	| { readonly kind: 'optional-exact'; readonly value: string }
	| { readonly kind: 'absent' }
	| { readonly kind: 'unchecked' };

/** Whether `value` is exactly `{ unchecked: true }`. */
export function isUncheckedPolicy(value: unknown): boolean {
	return soleTrueMember(value) === 'unchecked';
}

function soleTrueMember(value: unknown): string | undefined {
	if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined;
	const names = Object.keys(value);
	const [name] = names;
	if (names.length !== 1 || name === undefined) return undefined;
	return Reflect.get(value, name) === true ? name : undefined;
}

function normalizeTokenType(policy: unknown): TypeRule | undefined {
	if (typeof policy === 'string')
		return { kind: 'media', key: mediaTypeKey(policy), optional: false };
	if (typeof policy === 'object' && policy !== null && !Array.isArray(policy)) {
		const names = Object.keys(policy);
		if (names.length === 2 && names.includes('ifPresent') && names.includes('match')) {
			const value: unknown = Reflect.get(policy, 'ifPresent');
			const match: unknown = Reflect.get(policy, 'match');
			if (typeof value !== 'string' || value.trim() === '') return undefined;
			if (match === 'exact') return { kind: 'optional-exact', value };
			if (match === 'media') return { kind: 'media', key: mediaTypeKey(value), optional: true };
			return undefined;
		}
	}
	const member = soleTrueMember(policy);
	if (member === 'absent') return { kind: 'absent' };
	if (member === 'unchecked') return { kind: 'unchecked' };
	return undefined;
}

function matchesTokenType(header: JwsHeader, rule: TypeRule): boolean {
	switch (rule.kind) {
		case 'media':
			return header.typ === undefined ? rule.optional : mediaTypeKey(header.typ) === rule.key;
		case 'optional-exact':
			return header.typ === undefined || header.typ === rule.value;
		case 'unchecked':
			return true;
		case 'absent':
			return header.typ === undefined;
		default: {
			const _exhaustive: never = rule;
			return _exhaustive;
		}
	}
}

function isAlgorithmAdmitted(
	algorithm: string,
	admitted: readonly string[],
): algorithm is JwsAlgorithm {
	return (
		admitted.includes(algorithm) && JWS_ALGORITHMS.some((supported) => supported === algorithm)
	);
}

interface PreparedHeaderPolicy {
	readonly requiredNonEmptyStrings: readonly string[];
	readonly forbidden: readonly string[];
}

function headerNames(names: unknown): readonly string[] | undefined {
	if (names === undefined) return [];
	if (!Array.isArray(names)) return undefined;
	const copied: string[] = [];
	for (const name of names) {
		if (typeof name !== 'string' || name.length === 0) return undefined;
		copied.push(name);
	}
	return copied;
}

function prepareHeaderPolicy(
	policy: unknown,
): JoseResult<PreparedHeaderPolicy | undefined, 'invalid_options'> {
	if (policy === undefined) return successResult(undefined);
	if (
		typeof policy !== 'object' ||
		policy === null ||
		Array.isArray(policy) ||
		Reflect.ownKeys(policy).some(
			(name) => name !== 'requiredNonEmptyStrings' && name !== 'forbidden',
		)
	) {
		return joseFailure('invalid_options', 'Invalid protected header policy');
	}
	const required = headerNames(Reflect.get(policy, 'requiredNonEmptyStrings'));
	const forbidden = headerNames(Reflect.get(policy, 'forbidden'));
	if (
		required === undefined ||
		forbidden === undefined ||
		required.some((name) => forbidden.includes(name))
	) {
		return joseFailure('invalid_options', 'Invalid or conflicting protected header constraints');
	}
	return successResult({ requiredNonEmptyStrings: required, forbidden });
}

function checkProtectedHeader(
	header: JwsHeader,
	policy: PreparedHeaderPolicy | undefined,
): JoseErrorResult<'header_policy_rejected'> | undefined {
	if (policy === undefined) return undefined;
	const { members } = header;
	for (const name of policy.forbidden) {
		if (Object.hasOwn(members, name)) {
			return joseFailure(
				'header_policy_rejected',
				'A forbidden protected header member is present',
				{ header: name },
			);
		}
	}
	for (const name of policy.requiredNonEmptyStrings) {
		const value = Object.hasOwn(members, name) ? members[name] : undefined;
		if (typeof value !== 'string' || value.length === 0) {
			return joseFailure(
				'header_policy_rejected',
				'A required protected header member is not a nonempty string',
				{ header: name },
			);
		}
	}
	return undefined;
}

/** Verification options validated once and copied, so later changes by the caller cannot alter a run. */
export interface PreparedVerify {
	/** The admitted algorithms. */
	readonly algorithms: readonly JwsAlgorithm[];
	/** The fixed key or the resolver. */
	readonly key: CryptoKey | JwsKeyResolver;
	/** The token type rule. */
	readonly typeRule: TypeRule;
	/** The extra protected-header rules, if supplied. */
	readonly headerPolicy: PreparedHeaderPolicy | undefined;
	/** The resolved limits. */
	readonly limits: ResolvedJoseLimits;
	/** Cancellation for key resolution. */
	readonly signal: AbortSignal | undefined;
}

function isCryptoKey(value: unknown): value is CryptoKey {
	return value instanceof CryptoKey;
}

/** Validates and copies verification options. Everything the run reads is captured here. */
export function prepareVerify(
	options: VerifyJwsOptions,
): JoseResult<PreparedVerify, 'invalid_options'> {
	if (typeof options !== 'object' || options === null) {
		return joseFailure('invalid_options', 'Verification options are required');
	}
	const { algorithms, key, tokenType, protectedHeader, limits, signal } = options;
	if (!Array.isArray(algorithms) || algorithms.length === 0) {
		return joseFailure('invalid_options', 'An explicit, non-empty algorithm list is required');
	}
	const admitted: JwsAlgorithm[] = [];
	for (const algorithm of algorithms) {
		const supported = JWS_ALGORITHMS.find((candidate) => candidate === algorithm);
		if (supported === undefined) {
			return joseFailure('invalid_options', 'The algorithm list names an unsupported algorithm');
		}
		admitted.push(supported);
	}
	if (typeof key !== 'function' && !isCryptoKey(key)) {
		return joseFailure('invalid_options', 'A key or key resolver is required');
	}
	const typeRule = normalizeTokenType(tokenType);
	if (typeRule === undefined) {
		return joseFailure('invalid_options', 'A token type policy is required');
	}
	const headerPolicy = prepareHeaderPolicy(protectedHeader);
	if (!headerPolicy.ok) return headerPolicy;
	if (signal !== undefined && !(signal instanceof AbortSignal)) {
		return joseFailure('invalid_options', 'signal must be an AbortSignal');
	}
	const bounds = resolveJoseLimits(limits);
	if (!bounds.ok) return bounds;
	return successResult({
		algorithms: admitted,
		key,
		typeRule,
		headerPolicy: headerPolicy.value,
		limits: bounds.value,
		signal,
	});
}

async function resolveKey(
	prepared: PreparedVerify,
	header: JwsHeader<JwsAlgorithm>,
): Promise<JoseResult<CryptoKey, KeyResolutionErrorCode>> {
	const { key, signal } = prepared;
	if (typeof key !== 'function') return successResult(key);
	let resolved: unknown;
	try {
		resolved = await key({
			header,
			algorithm: header.alg,
			...(header.kid === undefined ? {} : { kid: header.kid }),
			...(signal === undefined ? {} : { signal }),
		});
	} catch {
		return signal?.aborted === true
			? joseFailure('aborted', 'Key resolution was cancelled')
			: joseFailure('key_resolution_failed', 'The key resolver failed');
	}
	if (typeof resolved !== 'object' || resolved === null) {
		return joseFailure('key_resolution_failed', 'The key resolver returned no result');
	}
	if (Reflect.get(resolved, 'ok') === true) {
		const value: unknown = Reflect.get(resolved, 'value');
		return isCryptoKey(value)
			? successResult(value)
			: joseFailure('key_resolution_failed', 'The key resolver returned no key');
	}
	const code: unknown = Reflect.get(resolved, 'code');
	switch (code) {
		case 'key_not_found':
		case 'ambiguous_key':
		case 'key_unsuitable':
		case 'unsupported_algorithm':
		case 'key_resolution_failed':
		case 'jwks_unavailable':
		case 'jwks_malformed':
		case 'aborted':
			return joseFailure(code, `Key resolution failed: ${code}`, resolverDetails(resolved));
		default:
			return joseFailure('key_resolution_failed', 'The key resolver returned an unknown failure');
	}
}

function resolverDetails(resolved: object): JoseErrorDetails | undefined {
	const details: unknown = Reflect.get(resolved, 'details');
	if (typeof details !== 'object' || details === null) return undefined;
	const kid: unknown = Reflect.get(details, 'kid');
	const status: unknown = Reflect.get(details, 'status');
	const maxResponseBytes: unknown = Reflect.get(details, 'maxResponseBytes');
	return {
		...(typeof kid === 'string' ? { kid } : {}),
		...(typeof status === 'number' && Number.isSafeInteger(status) ? { status } : {}),
		...(typeof maxResponseBytes === 'number' &&
		Number.isSafeInteger(maxResponseBytes) &&
		maxResponseBytes > 0
			? { maxResponseBytes }
			: {}),
	};
}

/**
 * Verifies a compact JWS.
 *
 * The caller's `algorithms` list decides what is accepted; the token's `alg` only selects among
 * them, and `none` is always refused as `unsigned_token`. The `tokenType` and `protectedHeader` policies apply before
 * any key is resolved. A wrong ML-DSA or ECDSA signature width then yields `invalid_signature`
 * before key resolution, even if the key would be unavailable or unsuitable. RSA width depends
 * on the resolved modulus. The key must match the admitted algorithm's RSA hash (at least 2048 bits),
 * ECDSA curve or ML-DSA parameter set. ECDSA signatures must be fixed-width raw R || S, with no DER retry.
 * ML-DSA requires native WebCrypto support and has no fallback.
 * Header members such as `jku`, `jwk`, `x5u` and
 * `x5c` are never used to find a key. A resolver that throws or returns something other than a
 * result is reported as `key_resolution_failed` without its message.
 *
 * Returns a {@linkcode VerifiedJws} on success. Failures carry a stable code and never echo the
 * token.
 */
export async function verifyCompactJws(
	token: string,
	options: VerifyJwsOptions,
): Promise<JoseResult<VerifiedJws, VerifyJwsErrorCode>> {
	const prepared = prepareVerify(options);
	if (!prepared.ok) return prepared;
	return await verifyPrepared(token, prepared.value);
}

/** Only RSA needs a resolved key to determine the signature width. */
async function resolveVerificationKey(
	prepared: PreparedVerify,
	header: JwsHeader<JwsAlgorithm>,
	profile: JwsAlgorithmProfile,
	length: number,
): Promise<JoseResult<CryptoKey, KeyResolutionErrorCode | 'invalid_signature'>> {
	const { alg } = header;
	const wrongLength = () =>
		joseFailure('invalid_signature', 'The signature length does not match the algorithm and key', {
			alg,
		});
	if (profile.kind === 'akp' && length !== profile.signatureBytes) return wrongLength();
	if (profile.kind === 'ec' && length !== ecdsaSignatureBytes(ECDSA_CURVES[profile.curve])) {
		return wrongLength();
	}

	const key = await resolveKey(prepared, header);
	if (!key.ok) return key;
	const rsaWidth = checkJwsVerificationKey(key.value, alg);
	if (!rsaWidth.ok) return rsaWidth;
	if (rsaWidth.value !== undefined && length !== rsaWidth.value) return wrongLength();
	return key;
}

/** Verifies `token` under options already checked by {@linkcode prepareVerify}. */
export async function verifyPrepared(
	token: string,
	prepared: PreparedVerify,
): Promise<JoseResult<VerifiedJws, VerifyJwsErrorCode>> {
	const parsed = parseJwsWithLimits(token, prepared.limits);
	if (!parsed.ok) return parsed;
	return await verifyParsedJws(parsed.value, prepared);
}

/** Internal path for a bounded parse owned by the JWT or JWS verifier. */
export async function verifyParsedJws(
	unverified: UnverifiedJws,
	prepared: PreparedVerify,
): Promise<JoseResult<VerifiedJws, VerifyJwsErrorCode>> {
	const alg = unverified.header.alg;
	if (alg === 'none') {
		return joseFailure('unsigned_token', 'Unsigned tokens are never accepted', { alg });
	}
	if (!isAlgorithmAdmitted(alg, prepared.algorithms)) {
		return joseFailure('algorithm_not_allowed', 'The token algorithm is not in the allowed list', {
			alg,
		});
	}
	if (!matchesTokenType(unverified.header, prepared.typeRule)) {
		return joseFailure('token_type_mismatch', 'The token "typ" does not match the expected type', {
			alg,
		});
	}
	const headerFailure = checkProtectedHeader(unverified.header, prepared.headerPolicy);
	if (headerFailure !== undefined) return headerFailure;
	const profile = jwsAlgorithmProfile(alg);
	const header: JwsHeader<JwsAlgorithm> = { ...unverified.header, alg };
	const key = await resolveVerificationKey(prepared, header, profile, unverified.signature.length);
	if (!key.ok) return key;
	const failure = joseFailure('invalid_signature', 'The signature does not verify', {
		alg,
		...(header.kid === undefined ? {} : { kid: header.kid }),
	});
	if (profile.kind === 'akp') {
		try {
			const valid = await getCrypto().subtle.verify(
				alg,
				key.value,
				toArrayBuffer(unverified.signature),
				toArrayBuffer(unverified.signingInput),
			);
			return valid
				? successResult({ verified: true, header, payload: unverified.payload })
				: failure;
		} catch (error) {
			return error instanceof Error && error.name === 'NotSupportedError'
				? joseFailure('unsupported_algorithm', 'WebCrypto cannot verify this algorithm', { alg })
				: failure;
		}
	}
	const verification = await verifySignatureWithKey({
		publicKey: key.value,
		signatureAlgorithm: { oid: profile.oid },
		signatureEncoding: 'raw',
		signature: unverified.signature,
		data: unverified.signingInput,
	});
	if (!verification.ok || !verification.valid) return failure;
	return successResult({ verified: true, header, payload: unverified.payload });
}

function assertSigningKey(algorithm: JwsAlgorithm, privateKey: CryptoKey): void {
	if (!JWS_ALGORITHMS.includes(algorithm)) {
		throwMicro509Error('unsupported_algorithm', 'Unsupported JWS algorithm');
	}
	const suitable = checkJwsKey(privateKey, algorithm, 'private');
	if (!suitable.ok) {
		throwMicro509Error('incompatible_key', suitable.message);
	}
}

/**
 * Signs a compact JWS with an existing private `CryptoKey`.
 *
 * The header is `alg` followed by the optional `typ`, `kid` and `cty`. Throws a `ResultError`
 * (see `isResultError`) coded {@linkcode SignJoseErrorCode} when the algorithm, key or header
 * input is invalid. Native ML-DSA refusal throws `unsupported_algorithm` when unavailable or
 * `signing_failed` on other signing failures.
 */
export async function signCompactJws(input: SignJwsInput): Promise<string> {
	const { algorithm, privateKey } = input;
	assertSigningKey(algorithm, privateKey);
	const profile = jwsAlgorithmProfile(algorithm);
	const header: Record<string, string> = { alg: algorithm };
	for (const name of ['typ', 'kid', 'cty'] as const) {
		const value = input.header?.[name];
		if (value === undefined) continue;
		if (typeof value !== 'string') {
			throwMicro509Error('invalid_header', `Header "${name}" must be a string`);
		}
		header[name] = value;
	}
	const signingInput = `${base64UrlEncode(textEncoder.encode(JSON.stringify(header)))}.${base64UrlEncode(input.payload)}`;
	const data = textEncoder.encode(signingInput);
	const signature = isMlDsaAlgorithm(algorithm)
		? await signMlDsa(algorithm, privateKey, data)
		: (await signData(privateKey, data)).signature;
	const joseSignature =
		profile.kind === 'ec' ? ecdsaSignatureDerToRaw(signature, profile.curve) : signature;
	return `${signingInput}.${base64UrlEncode(joseSignature)}`;
}

async function signMlDsa(
	algorithm: MlDsaAlgorithm,
	key: CryptoKey,
	data: Uint8Array<ArrayBuffer>,
): Promise<Uint8Array> {
	try {
		return new Uint8Array(await getCrypto().subtle.sign(algorithm, key, data));
	} catch (error) {
		if (error instanceof Error && error.name === 'NotSupportedError') {
			throwMicro509Error('unsupported_algorithm', 'WebCrypto cannot sign with this algorithm');
		}
		return throwMicro509Error('signing_failed', 'WebCrypto could not produce an ML-DSA signature');
	}
}
