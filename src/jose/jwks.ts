/**
 * JSON Web Key Set (RFC 7517) parsing, key selection and a local key resolver. Nothing here
 * performs network access.
 *
 * @module
 */

import { isPrimeEcPoint, PRIME_EC_CURVES } from '#micro509/internal/crypto/prime-ec';
import { rsaModulusBits, validRsaPublicExponent } from '#micro509/internal/crypto/rsa';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import { base64UrlDecode } from '#micro509/internal/jose/base64url';
import { snapshotJsonData } from '#micro509/internal/jose/json-data';
import type { JsonObject, JsonValue } from '#micro509/internal/jose/strict-json';
import { isJsonArray, isJsonObject, parseStrictJson } from '#micro509/internal/jose/strict-json';
import type { JoseErrorResult, JoseResult } from '#micro509/jose/errors';
import { joseFailure } from '#micro509/jose/errors';
import type { JwsAlgorithm, JwsKeyResolver, MlDsaAlgorithm } from '#micro509/jose/jws';
import {
	checkJwsVerificationKey,
	isMlDsaAlgorithm,
	JWS_ALGORITHMS,
	jwsAlgorithmProfile,
	MIN_JWS_RSA_MODULUS_BITS,
} from '#micro509/jose/jws';
import type { ImportKeyResult } from '#micro509/keys/keys';
import { importPublicJwk } from '#micro509/keys/keys';
import { successResult } from '#micro509/result/result';

/** Bounds applied while parsing a JWK Set. */
export interface JwksLimits {
	/** Maximum JWK Set size in bytes. Default `65536`. */
	readonly maxBytes: number;
	/** Maximum number of keys in the set. Default `32`. */
	readonly maxKeys: number;
}

/** The limits applied when a caller supplies none. */
export const DEFAULT_JWKS_LIMITS: JwksLimits = { maxBytes: 65_536, maxKeys: 32 };

const MAX_RSA_MODULUS_BYTES = 1024;
const MAX_JWKS_JSON_DEPTH = 8;

/** Members every JWK entry carries beside its key material. */
export interface JwkMetadata {
	/** Key identifier. */
	readonly kid?: string;
	/** Intended use: `sig` or `enc`, or another value kept verbatim. */
	readonly use?: string;
	/** Permitted operations, verbatim. */
	readonly keyOps?: readonly string[];
	/** The algorithm the key is restricted to. */
	readonly alg?: string;
}

/** Members shared by every parsed entry. */
export interface JwkEntryBase extends JwkMetadata {
	/** Every member the entry carried, as parsed, including key material this module does not read. */
	readonly members: JsonObject;
}

/** An RSA public key entry. */
export interface RsaJwkEntry extends JwkEntryBase {
	/** Discriminant. */
	readonly kind: 'rsa';
	/** Base64url modulus. */
	readonly n: string;
	/** Base64url public exponent. */
	readonly e: string;
}

/** An EC public key entry, with its curve and uncompressed affine coordinates. */
export interface EcJwkEntry extends JwkEntryBase {
	/** Discriminant. */
	readonly kind: 'ec';
	/** The curve identifier, retained even when unsupported. */
	readonly crv: string;
	/** Base64url fixed-width affine x coordinate. */
	readonly x: string;
	/** Base64url fixed-width affine y coordinate. */
	readonly y: string;
}

/** An Algorithm Key Pair public entry for ML-DSA (RFC 9964 §3). */
export interface AkpJwkEntry extends JwkEntryBase {
	/** Discriminant. */
	readonly kind: 'akp';
	/** Required algorithm binding, including the parameter set. */
	readonly alg: MlDsaAlgorithm;
	/** Base64url public key bytes. */
	readonly pub: string;
}

/** Public key entries whose type this module can select. */
export type SupportedJwkEntry = RsaJwkEntry | EcJwkEntry | AkpJwkEntry;

/**
 * An entry this module never selects, including unknown key types, private AKP entries and
 * entries with missing or wrongly typed members (RFC 7517 §5). Kept for inspection.
 */
export interface UnsupportedJwkEntry extends JwkEntryBase {
	/** Discriminant. */
	readonly kind: 'unsupported';
	/** The `kty` the entry carried, when it was a string. */
	readonly kty?: string;
}

/** One key of a JWK Set. */
export type JwkEntry = SupportedJwkEntry | UnsupportedJwkEntry;

/** A parsed JWK Set. */
export interface Jwks {
	/** The keys, in document order. */
	readonly keys: readonly JwkEntry[];
	/** Every top-level member of the document, as parsed. */
	readonly members: JsonObject;
}

/** Codes {@linkcode parseJwks} returns. */
export type ParseJwksErrorCode = 'jwks_malformed' | 'limit_exceeded' | 'invalid_options';

function malformed(message: string): JoseErrorResult<'jwks_malformed'> {
	return joseFailure('jwks_malformed', message);
}

function memberString(object: JsonObject, name: string): string | undefined | null {
	if (!Object.hasOwn(object, name)) return undefined;
	const value = object[name];
	return typeof value === 'string' ? value : null;
}

function memberStrings(object: JsonObject, name: string): readonly string[] | undefined | null {
	if (!Object.hasOwn(object, name)) return undefined;
	const value: JsonValue | undefined = object[name];
	if (!isJsonArray(value)) return null;
	const items: string[] = [];
	for (const item of value) {
		if (typeof item !== 'string' || items.includes(item)) return null;
		items.push(item);
	}
	return items;
}

function parseEntry(value: JsonValue): JoseResult<JwkEntry, 'jwks_malformed'> {
	if (!isJsonObject(value)) {
		return malformed('JWK Set key is not an object');
	}
	const kty = memberString(value, 'kty');
	const kid = memberString(value, 'kid');
	const use = memberString(value, 'use');
	const alg = memberString(value, 'alg');
	const ops = memberStrings(value, 'key_ops');
	if (typeof kty !== 'string' || kid === null || use === null || alg === null || ops === null) {
		return successResult({
			kind: 'unsupported',
			...(typeof kty === 'string' ? { kty } : {}),
			members: value,
		});
	}
	const metadata: JwkMetadata = {
		...(kid === undefined ? {} : { kid }),
		...(use === undefined ? {} : { use }),
		...(alg === undefined ? {} : { alg }),
		...(ops === undefined ? {} : { keyOps: ops }),
	};
	if (kty === 'RSA' && typeof value.n === 'string' && typeof value.e === 'string') {
		return successResult({ kind: 'rsa', n: value.n, e: value.e, ...metadata, members: value });
	}
	if (
		kty === 'AKP' &&
		alg !== undefined &&
		isMlDsaAlgorithm(alg) &&
		typeof value.pub === 'string' &&
		!Object.hasOwn(value, 'priv')
	) {
		return successResult({ ...metadata, kind: 'akp', alg, pub: value.pub, members: value });
	}
	if (
		kty === 'EC' &&
		typeof value.crv === 'string' &&
		typeof value.x === 'string' &&
		typeof value.y === 'string'
	) {
		return successResult({
			kind: 'ec',
			crv: value.crv,
			x: value.x,
			y: value.y,
			...metadata,
			members: value,
		});
	}
	return successResult({ kind: 'unsupported', kty, ...metadata, members: value });
}

/**
 * Parses a JWK Set document.
 *
 * The document must be duplicate-free JSON with a `keys` array within `limits`. Unknown key types,
 * private or unknown AKP keys and keys with missing or wrongly typed members are kept as `unsupported`
 * entries and never selected (RFC 7517 §5). A set that is not a duplicate-free object with a
 * `keys` array of objects is `jwks_malformed`.
 */
export function parseJwks(
	input: string | Uint8Array,
	limits?: Partial<JwksLimits>,
): JoseResult<Jwks, ParseJwksErrorCode> {
	const bounds = resolveJwksLimits(limits);
	if (!bounds.ok) return bounds;
	return parseWithLimits(input, bounds.value);
}

/**
 * Validates already parsed, plain JSON data and owns a detached deep snapshot of it.
 *
 * Prefer {@linkcode parseJwks} for untrusted transport text: an object cannot reveal lost duplicate
 * member names or invalid original UTF-8. No getters or `toJSON` are called. Cycles, non-JSON values,
 * sparse arrays, accessors, symbols and custom prototypes are refused. `maxBytes` bounds the UTF-8
 * size of the compact JSON data spelling, not the original transport bytes. Depth and node limits
 * match the text parser. A changed source object requires a new validation and resolver instance.
 */
export function validateJwks(
	value: unknown,
	limits?: Partial<JwksLimits>,
): JoseResult<Jwks, ParseJwksErrorCode> {
	const bounds = resolveJwksLimits(limits);
	if (!bounds.ok) return bounds;
	const snapshot = snapshotJsonData(value, {
		maxBytes: bounds.value.maxBytes,
		maxDepth: MAX_JWKS_JSON_DEPTH,
		maxNodes: bounds.value.maxKeys * 64 + 64,
	});
	if (!snapshot.ok)
		return snapshot.code === 'limit_exceeded'
			? joseFailure('limit_exceeded', 'JWK Set exceeds its JSON data bounds')
			: malformed('JWK Set is not plain JSON data');
	return validateDocument(snapshot.value, bounds.value);
}

const MAX_JWKS_BYTES_LIMIT = 16_777_216;
const MAX_JWKS_KEYS_LIMIT = 1024;

function resolveJwksLimits(
	overrides: Partial<JwksLimits> | undefined,
): JoseResult<JwksLimits, 'invalid_options'> {
	if (overrides !== undefined && (typeof overrides !== 'object' || overrides === null)) {
		return joseFailure('invalid_options', 'limits must be an object');
	}
	const maxBytes =
		overrides?.maxBytes === undefined ? DEFAULT_JWKS_LIMITS.maxBytes : overrides.maxBytes;
	const maxKeys =
		overrides?.maxKeys === undefined ? DEFAULT_JWKS_LIMITS.maxKeys : overrides.maxKeys;
	if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_JWKS_BYTES_LIMIT) {
		return joseFailure(
			'invalid_options',
			`limits.maxBytes must be from 1 to ${MAX_JWKS_BYTES_LIMIT}`,
		);
	}
	if (!Number.isSafeInteger(maxKeys) || maxKeys < 1 || maxKeys > MAX_JWKS_KEYS_LIMIT) {
		return joseFailure(
			'invalid_options',
			`limits.maxKeys must be from 1 to ${MAX_JWKS_KEYS_LIMIT}`,
		);
	}
	return successResult({ maxBytes, maxKeys });
}

function parseWithLimits(
	input: string | Uint8Array,
	bounds: JwksLimits,
): JoseResult<Jwks, 'jwks_malformed' | 'limit_exceeded'> {
	if (typeof input === 'string' && input.length > bounds.maxBytes) {
		return joseFailure('limit_exceeded', `JWK Set exceeds ${bounds.maxBytes} bytes`);
	}
	if (typeof input !== 'string' && !(input instanceof Uint8Array)) {
		return malformed('JWK Set input is neither a string nor bytes');
	}
	const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input;
	if (bytes.byteLength > bounds.maxBytes) {
		return joseFailure('limit_exceeded', `JWK Set exceeds ${bounds.maxBytes} bytes`);
	}
	let text: string;
	try {
		text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
	} catch {
		return malformed('JWK Set is not valid UTF-8');
	}
	const parsed = parseStrictJson(text, {
		maxDepth: MAX_JWKS_JSON_DEPTH,
		maxNodes: bounds.maxKeys * 64 + 64,
	});
	if (!parsed.ok) {
		return parsed.code === 'limit_exceeded'
			? joseFailure('limit_exceeded', `JWK Set: ${parsed.message}`)
			: malformed(`JWK Set: ${parsed.message}`);
	}
	return validateDocument(parsed.value, bounds);
}

function validateDocument(
	document: JsonValue,
	bounds: JwksLimits,
): JoseResult<Jwks, 'jwks_malformed' | 'limit_exceeded'> {
	if (!isJsonObject(document)) {
		return malformed('JWK Set is not an object');
	}
	const keys = document.keys;
	if (!isJsonArray(keys)) return malformed('JWK Set "keys" is not an array');
	if (keys.length > bounds.maxKeys) {
		return joseFailure('limit_exceeded', `JWK Set holds more than ${bounds.maxKeys} keys`);
	}
	const entries: JwkEntry[] = [];
	for (const key of keys) {
		const entry = parseEntry(key);
		if (!entry.ok) return entry;
		entries.push(entry.value);
	}
	return successResult({ keys: entries, members: document });
}

/** Why a key entry cannot verify a given algorithm, or `undefined` when it can. */
function unsuitableReason(entry: JwkEntry, algorithm: JwsAlgorithm): string | undefined {
	if (!JWS_ALGORITHMS.includes(algorithm)) return 'unsupported algorithm';
	const profile = jwsAlgorithmProfile(algorithm);
	if (entry.kind !== profile.kind) return 'key type does not match the algorithm';
	const metadata = unsuitableMetadata(entry, algorithm);
	if (metadata !== undefined) return metadata;
	if (entry.kind === 'akp' && profile.kind === 'akp') {
		if (entry.alg !== algorithm || Object.hasOwn(entry.members, 'priv')) {
			return 'AKP needs a public key bound to the selected algorithm';
		}
		return base64UrlDecode(entry.pub)?.length === profile.publicKeyBytes
			? undefined
			: 'AKP "pub" must be canonical base64url of the required fixed width';
	}
	if (entry.kind === 'ec' && profile.kind === 'ec') {
		if (entry.crv !== profile.curve) return 'EC curve does not match the algorithm';
		const x = base64UrlDecode(entry.x);
		const y = base64UrlDecode(entry.y);
		const { size } = PRIME_EC_CURVES[profile.curve];
		if (x?.length !== size || y?.length !== size) {
			return 'EC coordinates must be canonical base64url of the required fixed width';
		}
		return isPrimeEcPoint(profile.curve, x, y) ? undefined : 'EC point is not on the curve';
	}
	return entry.kind === 'rsa'
		? unsuitableRsaParameters(entry)
		: 'key type does not match the algorithm';
}

function unsuitableMetadata(entry: JwkMetadata, algorithm: JwsAlgorithm): string | undefined {
	if (entry.use !== undefined && entry.use !== 'sig') return '"use" is not "sig"';
	if (entry.keyOps !== undefined && !entry.keyOps.includes('verify')) {
		return '"key_ops" does not include "verify"';
	}
	if (entry.use === 'sig' && entry.keyOps?.some((op) => op !== 'sign' && op !== 'verify')) {
		return '"use" and "key_ops" are inconsistent';
	}
	if (entry.alg !== undefined && entry.alg !== algorithm) return '"alg" names another algorithm';
	return undefined;
}

function unsuitableRsaParameters(entry: RsaJwkEntry): string | undefined {
	const modulus = base64UrlDecode(entry.n);
	const exponent = base64UrlDecode(entry.e);
	if (modulus === undefined || exponent === undefined || modulus.length === 0) {
		return 'RSA parameters are not canonical base64url';
	}
	if (modulus[0] === 0 || exponent[0] === 0 || exponent.length === 0) {
		return 'RSA parameters have leading zero octets';
	}
	if (modulus.length > MAX_RSA_MODULUS_BYTES) return 'RSA modulus is too large';
	const modulusBits = rsaModulusBits(modulus);
	if (modulusBits < MIN_JWS_RSA_MODULUS_BITS) return 'RSA modulus is too small';
	if (!validRsaPublicExponent(exponent, modulus)) return 'RSA public exponent is invalid';
	return undefined;
}

/** What {@linkcode selectJwk} matches against. */
export interface JwkSelector {
	/** The algorithm the token uses. */
	readonly algorithm: JwsAlgorithm;
	/** The token's `kid`, when it carries one. */
	readonly kid?: string;
}

/**
 * Selects the one key of a set that can verify `selector`.
 *
 * Keys are filtered by `kid` (when the token has one), key type, `use`, `key_ops`, `alg` and key
 * parameters. No match is `key_not_found`, or `key_unsuitable` when `kid` matched only keys that
 * fail the other checks. More than one match is `ambiguous_key`: a token without `kid` therefore
 * resolves only against a set with a single usable key.
 */
export function selectJwk(
	jwks: Jwks,
	selector: JwkSelector,
): JoseResult<SupportedJwkEntry, 'key_not_found' | 'key_unsuitable' | 'ambiguous_key'> {
	const named = jwks.keys.filter(
		(entry) => selector.kid === undefined || entry.kid === selector.kid,
	);
	const details = selector.kid === undefined ? {} : { kid: selector.kid };
	if (named.length === 0) return joseFailure('key_not_found', 'No key matches the token', details);
	const usable: SupportedJwkEntry[] = [];
	for (const entry of named) {
		if (entry.kind !== 'unsupported' && unsuitableReason(entry, selector.algorithm) === undefined) {
			usable.push(entry);
		}
	}
	const [only, second] = usable;
	if (only === undefined) {
		return joseFailure('key_unsuitable', 'No matching key can verify this algorithm', details);
	}
	if (second !== undefined) {
		return joseFailure('ambiguous_key', 'More than one key matches the token', details);
	}
	return successResult(only);
}

/**
 * Imports a selected entry as a verify-only key for `algorithm`. Pass the selected algorithm
 * explicitly for every profile other than RS256. AKP requires native ML-DSA JWK import.
 */
export async function importJwkEntry(
	entry: SupportedJwkEntry,
	algorithm: JwsAlgorithm = 'RS256',
): Promise<JoseResult<CryptoKey, 'key_unsuitable' | 'unsupported_algorithm'>> {
	const reason = unsuitableReason(entry, algorithm);
	if (reason !== undefined) {
		return joseFailure(
			'key_unsuitable',
			reason,
			entry.kid === undefined ? undefined : { kid: entry.kid },
		);
	}
	const imported = await importVerificationKey(entry, algorithm);
	if (!imported.ok) return imported;
	const suitable = checkJwsVerificationKey(imported.value, algorithm);
	return suitable.ok ? imported : suitable;
}

async function importVerificationKey(
	entry: SupportedJwkEntry,
	algorithm: JwsAlgorithm,
): Promise<JoseResult<CryptoKey, 'key_unsuitable' | 'unsupported_algorithm'>> {
	if (entry.kind === 'akp') {
		// Only pass the validated public fields to the runtime, never the original JWK.
		const jwk = { kty: 'AKP', alg: algorithm, pub: entry.pub };
		try {
			return successResult(
				await getCrypto().subtle.importKey('jwk', jwk, algorithm, false, ['verify']),
			);
		} catch (error) {
			if (error instanceof Error && error.name === 'NotSupportedError') {
				return joseFailure('unsupported_algorithm', 'WebCrypto cannot import this AKP key', {
					alg: algorithm,
				});
			}
			return joseFailure('key_unsuitable', 'The AKP key cannot be imported');
		}
	}
	const profile = jwsAlgorithmProfile(algorithm);
	const metadata = { alg: algorithm, key_ops: ['verify'], ext: true };
	let imported: ImportKeyResult<CryptoKey> | undefined;
	if (entry.kind === 'rsa' && profile.kind === 'rsa') {
		imported = await importPublicJwk(
			{ kty: 'RSA', n: entry.n, e: entry.e, ...metadata },
			{ kind: 'rsa', scheme: profile.scheme, hash: profile.hash },
		);
	} else if (entry.kind === 'ec' && profile.kind === 'ec') {
		imported = await importPublicJwk(
			{ kty: 'EC', crv: entry.crv, x: entry.x, y: entry.y, ...metadata },
			{ kind: 'ecdsa', curve: profile.curve },
		);
	}
	if (!imported?.ok) {
		return joseFailure('key_unsuitable', 'The JWK cannot be imported', {
			...(entry.kid === undefined ? {} : { kid: entry.kid }),
		});
	}
	return successResult(imported.value);
}

/** Cache identity includes the admitted algorithm, which binds the RSA import hash. */
export function jwkEntryCacheKey(entry: SupportedJwkEntry, algorithm: JwsAlgorithm): string {
	if (entry.kind === 'akp') return `${algorithm}.akp.${entry.pub}`;
	return entry.kind === 'rsa'
		? `${algorithm}.rsa.${entry.n}.${entry.e}`
		: `${algorithm}.ec.${entry.crv}.${entry.x}.${entry.y}`;
}

/** Per-snapshot imports keyed by public material and the requested algorithm. */
export type JwkImportCache = Map<string, ReturnType<typeof importJwkEntry>>;

/** Every snapshot sharing a pending import must evict it if that import fails. */
export function trackJwkImport(
	cache: JwkImportCache,
	key: string,
	pending: ReturnType<typeof importJwkEntry>,
): void {
	cache.set(key, pending);
	function forget(): void {
		if (cache.get(key) === pending) cache.delete(key);
	}
	void pending.then((result) => {
		if (!result.ok) forget();
	}, forget);
}

/** Share work only after selection has checked the current entry's metadata. */
export function importCachedJwk(
	cache: JwkImportCache,
	entry: SupportedJwkEntry,
	algorithm: JwsAlgorithm,
): ReturnType<typeof importJwkEntry> {
	const key = jwkEntryCacheKey(entry, algorithm);
	const cached = cache.get(key);
	if (cached !== undefined) return cached;
	const pending = importJwkEntry(entry, algorithm);
	trackJwkImport(cache, key, pending);
	return pending;
}

/**
 * Creates a key resolver over a fixed JWK Set.
 *
 * The resolver selects with {@linkcode selectJwk} on each call. Concurrent requests share
 * the pending import. Successful imports reuse the same `CryptoKey` for the resolver's lifetime.
 * Every failed import can be retried by the next call. Keep one resolver per trusted source and
 * replace it when that snapshot changes so removed keys do not survive rotation.
 *
 * @see https://micro509.kjanat.dev/guide/jose-cache for application-owned raw JWKS caches.
 */
export function createJwksKeyResolver(jwks: Jwks): JwsKeyResolver {
	const imported: JwkImportCache = new Map();
	return async (request) => {
		const selected = selectJwk(jwks, {
			algorithm: request.algorithm,
			...(request.kid === undefined ? {} : { kid: request.kid }),
		});
		if (!selected.ok) return selected;
		return await importCachedJwk(imported, selected.value, request.algorithm);
	};
}
