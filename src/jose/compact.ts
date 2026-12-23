/** Shared limits and protected JSON decoding for compact JOSE serializations. @module */

import { base64UrlDecode } from '#micro509/jose/codecs/base64url';
import type { JsonObject } from '#micro509/jose/codecs/strict-json';
import { isJsonArray, isJsonObject, parseStrictJson } from '#micro509/jose/codecs/strict-json';
import type { JoseResult } from '#micro509/jose/errors';
import { joseFailure } from '#micro509/jose/errors';
import { successResult } from '#micro509/result/result';

/** Size and structure bounds enforced before any expensive parsing. */
export interface JoseLimits {
	/** Maximum compact serialization length in characters. Default `32768`. */
	readonly maxTokenLength: number;
	/** Maximum decoded protected header size in bytes. Default `4096`. */
	readonly maxHeaderBytes: number;
	/** Maximum decoded payload size in bytes. Default `16384`. */
	readonly maxPayloadBytes: number;
	/** Maximum decoded signature size in bytes. Defaults to 5120 for ML-DSA and 1024 otherwise. */
	readonly maxSignatureBytes: number;
	/** Maximum JSON nesting in the header and payload. Default `16`. */
	readonly maxJsonDepth: number;
	/** Maximum JSON values in the header or payload. Default `2048`. */
	readonly maxJsonNodes: number;
}

/** Base limits. ML-DSA has a larger default only when `maxSignatureBytes` is omitted. */
export const DEFAULT_JOSE_LIMITS: JoseLimits = {
	maxTokenLength: 32_768,
	maxHeaderBytes: 4096,
	maxPayloadBytes: 16_384,
	maxSignatureBytes: 1024,
	maxJsonDepth: 16,
	maxJsonNodes: 2048,
};

const LIMIT_NAMES = [
	'maxTokenLength',
	'maxHeaderBytes',
	'maxPayloadBytes',
	'maxSignatureBytes',
	'maxJsonDepth',
	'maxJsonNodes',
] as const;

export interface ResolvedJoseLimits extends JoseLimits {
	readonly maxMlDsaSignatureBytes: number;
}

/** Deepest JSON nesting any limit may allow; keeps the recursive parser inside the stack. */
export const MAX_JSON_DEPTH_LIMIT = 64;

/**
 * Resolves caller-supplied limit overrides against {@linkcode DEFAULT_JOSE_LIMITS}. An omitted or
 * `undefined` field takes its default; any other value must be a positive safe integer, and
 * `maxJsonDepth` may not exceed {@linkcode MAX_JSON_DEPTH_LIMIT}.
 */
export function resolveJoseLimits(
	overrides: Partial<JoseLimits> | undefined,
): JoseResult<ResolvedJoseLimits, 'invalid_options'> {
	if (overrides !== undefined && (typeof overrides !== 'object' || overrides === null)) {
		return joseFailure('invalid_options', 'limits must be an object');
	}
	const resolved: { -readonly [Name in keyof JoseLimits]: JoseLimits[Name] } = {
		...DEFAULT_JOSE_LIMITS,
	};
	// Keep the original bound on classical signatures, unknown algorithms and JWE encrypted keys.
	let maxMlDsaSignatureBytes = 5120;
	for (const name of LIMIT_NAMES) {
		const value = overrides?.[name];
		if (value === undefined) continue;
		const ceiling = name === 'maxJsonDepth' ? MAX_JSON_DEPTH_LIMIT : Number.MAX_SAFE_INTEGER;
		if (!Number.isSafeInteger(value) || value < 1 || value > ceiling) {
			return joseFailure('invalid_options', `limits.${name} must be a positive safe integer`);
		}
		resolved[name] = value;
		if (name === 'maxSignatureBytes') maxMlDsaSignatureBytes = value;
	}
	return successResult({ ...resolved, maxMlDsaSignatureBytes });
}

/** Bounds allocation before decoding one canonical compact segment. */
export function decodeSegment(
	segment: string,
	limit: number,
	label: string,
): JoseResult<Uint8Array, 'limit_exceeded' | 'invalid_encoding'> {
	if (segment.length > Math.ceil((limit * 4) / 3))
		return joseFailure('limit_exceeded', `${label} exceeds its byte limit`);
	const bytes = base64UrlDecode(segment);
	return bytes === undefined
		? joseFailure('invalid_encoding', `${label} is not canonical base64url`)
		: successResult(bytes);
}

/** Reads the common `crit` list. Profile-specific member checks belong to the caller. */
export function criticalNames(
	members: JsonObject,
): JoseResult<readonly string[], 'invalid_header'> {
	if (!Object.hasOwn(members, 'crit')) return successResult([]);
	const { crit } = members;
	if (
		!isJsonArray(crit) ||
		!crit.length ||
		!crit.every((name) => typeof name === 'string') ||
		new Set(crit).size !== crit.length
	)
		return joseFailure(
			'invalid_header',
			'Expected a nonempty array of unique critical header names',
		);
	return successResult(crit);
}

const strictDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/** Decodes UTF-8 strictly and parses it as a JSON object with no duplicate members. */
export function decodeJsonObject<TCode extends 'invalid_header' | 'invalid_payload'>(
	bytes: Uint8Array,
	limits: JoseLimits,
	name: string,
	notObjectCode: TCode,
	serialization: 'JWS' | 'JWE' = 'JWS',
): JoseResult<
	JsonObject,
	TCode | 'invalid_utf8' | 'invalid_json' | 'duplicate_member' | 'limit_exceeded'
> {
	let text: string;
	try {
		text = strictDecoder.decode(bytes);
	} catch {
		return joseFailure('invalid_utf8', `${serialization} ${name} is not valid UTF-8`);
	}
	const parsed = parseStrictJson(text, {
		maxDepth: limits.maxJsonDepth,
		maxNodes: limits.maxJsonNodes,
	});
	if (!parsed.ok) {
		return joseFailure(parsed.code, `${serialization} ${name}: ${parsed.message}`);
	}
	const value = parsed.value;
	if (!isJsonObject(value)) {
		return joseFailure(notObjectCode, `${serialization} ${name} is not a JSON object`);
	}
	return successResult(value);
}
