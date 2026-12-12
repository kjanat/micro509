/**
 * RSA-PSS `AlgorithmIdentifier` parameter parsing, validation, and encoding.
 *
 * Only the three hash-matched profiles (SHA-256/384/512 with MGF1 and matching salt
 * length) are accepted; SHA-1 defaults and mismatched MGF hashes are rejected.
 *
 * @module
 */

import {
	childrenOf,
	decodeNonNegativeIntegerNumber,
	decodeObjectIdentifier,
	requireElement,
} from '#micro509/internal/asn1/asn1';
import { DECODE_LIMIT_CODES, rethrowDecodeRefusal } from '#micro509/internal/asn1/decode-refusal';
import {
	DEFAULT_MAX_DER_DEPTH,
	explicitContext,
	integerFromNumber,
	nullValue,
	objectIdentifier,
	readRootElement,
	sequence,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import type { Sha2Digest } from '#micro509/internal/crypto/digests';
import { DIGESTS, digestByOid, sha2ByName } from '#micro509/internal/crypto/digests';

/** Hash algorithm accepted for RSA-PSS signatures in this library. */
export type RsaPssHash = Sha2Digest['name'];

/**
 * One of the three supported RSA-PSS parameter profiles.
 *
 * Hash, MGF1 hash, and salt length are always matched (e.g. SHA-256 / SHA-256 / 32).
 */
export type RsaPssParameters = { [Hash in RsaPssHash]: PssProfile<Hash> }[RsaPssHash];

interface PssProfile<Hash extends RsaPssHash> {
	readonly hash: Hash;
	readonly mgfHash: Hash;
	readonly saltLength: (typeof DIGESTS)[Hash]['bytes'];
	readonly trailerField: 1;
}

/** Machine-readable reason why an RSA-PSS parameter set is not supported. */
export type UnsupportedRsaPssParametersReason =
	| 'default_hash_sha1'
	| 'unsupported_hash'
	| 'unsupported_mgf_algorithm'
	| 'unsupported_mgf_hash'
	| 'mgf_hash_mismatch'
	| 'unsupported_salt_length'
	| 'unsupported_trailer_field';

/** Success branch of {@linkcode ParsedRsaPssParametersResult}. */
export interface ParsedRsaPssParametersSuccess {
	/** Discriminant for the success branch. */
	readonly ok: true;
	/** The validated RSA-PSS parameter profile. */
	readonly value: RsaPssParameters;
}

/** Failure: valid ASN.1 but an unsupported parameter combination. */
export interface ParsedRsaPssParametersUnsupported {
	/** Discriminant for the failure branch. */
	readonly ok: false;
	/** Machine-readable failure code. */
	readonly code: 'unsupported_rsa_pss_parameters';
	/** Which specific parameter is unsupported. */
	readonly reason: UnsupportedRsaPssParametersReason;
}

/** Failure: the DER encoding is structurally invalid. */
export interface ParsedRsaPssParametersMalformed {
	/** Discriminant for the failure branch. */
	readonly ok: false;
	/** Machine-readable failure code. */
	readonly code: 'malformed_rsa_pss_parameters';
	/** Human-readable description of the structural defect. */
	readonly reason: string;
}

/** Result of {@linkcode parseRsaPssParameters}: success, unsupported, or malformed. */
export type ParsedRsaPssParametersResult =
	| ParsedRsaPssParametersSuccess
	| ParsedRsaPssParametersUnsupported
	| ParsedRsaPssParametersMalformed;

/** Parsed MGF AlgorithmIdentifier from an RSA-PSS parameter SEQUENCE. */
interface ParsedMaskGenAlgorithm {
	/** OID of the mask generation function (expected: id-mgf1). */
	readonly oid: string;
	/** OID of the hash algorithm used by MGF1, if present. */
	readonly hashOid?: string;
}

interface MutableRsaPssParameterState {
	hashOid: string;
	maskGenAlgorithm: ParsedMaskGenAlgorithm;
	saltLength: number;
	trailerField: number;
	sawHash: boolean;
	sawMaskGen: boolean;
	sawSaltLength: boolean;
	sawTrailerField: boolean;
}

function requirePssDigest(hash: RsaPssHash): Sha2Digest {
	const digest = sha2ByName(hash);
	if (digest === undefined) throw new Error(`Unhandled RsaPssHash: ${String(hash)}`);
	return digest;
}

function pssProfile<Hash extends RsaPssHash>(hash: Hash): PssProfile<Hash> {
	return { hash, mgfHash: hash, saltLength: DIGESTS[hash].bytes, trailerField: 1 };
}

const profiles = {
	'SHA-256': pssProfile('SHA-256'),
	'SHA-384': pssProfile('SHA-384'),
	'SHA-512': pssProfile('SHA-512'),
} as const satisfies { [Hash in RsaPssHash]: PssProfile<Hash> };

/** Return the canonical {@linkcode RsaPssParameters} profile for a given hash algorithm. */
export function rsaPssParametersForHash(hash: RsaPssHash): RsaPssParameters {
	return { ...profiles[requirePssDigest(hash).name] };
}

/** DER-encode an {@linkcode RsaPssParameters} profile as an ASN.1 RSASSA-PSS-params SEQUENCE. */
export function encodeRsaPssParameters(parameters: RsaPssParameters): Uint8Array {
	const hashOid = requirePssDigest(parameters.hash).oid;
	const hashAlgorithmIdentifier = encodeHashAlgorithmIdentifier(hashOid);
	return sequence([
		explicitContext(0, hashAlgorithmIdentifier),
		explicitContext(
			1,
			sequence([objectIdentifier(OIDS.mgf1), encodeHashAlgorithmIdentifier(hashOid)]),
		),
		explicitContext(2, integerFromNumber(parameters.saltLength)),
		...(parameters.trailerField === 1
			? []
			: [explicitContext(3, integerFromNumber(parameters.trailerField))]),
	]);
}

/**
 * Parse and validate DER-encoded RSASSA-PSS-params.
 *
 * Returns a typed result: success with a supported profile, unsupported with
 * a reason code, or malformed with an error message.
 *
 * @throws `limit_exceeded` on an OID sub-identifier over 64 octets.
 */
export function parseRsaPssParameters(
	parametersDer: Uint8Array | undefined,
): ParsedRsaPssParametersResult {
	if (parametersDer === undefined) {
		return unsupportedResult('default_hash_sha1');
	}

	try {
		const element = readRootElement(parametersDer, { maxDepth: DEFAULT_MAX_DER_DEPTH });
		if (element.tag !== 0x30) {
			throw new Error('RSA-PSS parameters must be a SEQUENCE');
		}
		const state = parseRsaPssParameterFields(parametersDer, element);
		return validateRsaPssParameterProfile(state);
	} catch (error) {
		rethrowDecodeRefusal(error, DECODE_LIMIT_CODES);
		return {
			ok: false,
			code: 'malformed_rsa_pss_parameters',
			reason: error instanceof Error ? error.message : 'Malformed RSA-PSS parameters',
		};
	}
}

/** Parses the optional context-specific RSA-PSS fields into their defaulted state. */
function parseRsaPssParameterFields(
	parametersDer: Uint8Array,
	element: ReturnType<typeof readRootElement>,
): MutableRsaPssParameterState {
	const state: MutableRsaPssParameterState = {
		hashOid: DIGESTS['SHA-1'].oid,
		maskGenAlgorithm: { oid: OIDS.mgf1, hashOid: DIGESTS['SHA-1'].oid },
		saltLength: DIGESTS['SHA-1'].bytes,
		trailerField: 1,
		sawHash: false,
		sawMaskGen: false,
		sawSaltLength: false,
		sawTrailerField: false,
	};
	for (const child of childrenOf(parametersDer, element)) {
		parseRsaPssParameterField(parametersDer, child, state);
	}
	return state;
}

function parseRsaPssParameterField(
	parametersDer: Uint8Array,
	child: ReturnType<typeof readRootElement>,
	state: MutableRsaPssParameterState,
): void {
	switch (child.tag) {
		case 0xa0:
			if (state.sawHash) throw new Error('RSA-PSS parameters contain duplicate hashAlgorithm');
			state.hashOid = parseHashAlgorithmIdentifier(
				parametersDer,
				requireSingleExplicitChild(parametersDer, child, 'hashAlgorithm'),
				'hashAlgorithm',
			);
			state.sawHash = true;
			return;
		case 0xa1:
			if (state.sawMaskGen)
				throw new Error('RSA-PSS parameters contain duplicate maskGenAlgorithm');
			state.maskGenAlgorithm = parseMaskGenAlgorithmIdentifier(
				parametersDer,
				requireSingleExplicitChild(parametersDer, child, 'maskGenAlgorithm'),
			);
			state.sawMaskGen = true;
			return;
		case 0xa2:
			state.saltLength = parseUniqueRsaPssIntegerField(
				parametersDer,
				child,
				state.sawSaltLength,
				'saltLength',
				'RSA-PSS saltLength',
			);
			state.sawSaltLength = true;
			return;
		case 0xa3:
			state.trailerField = parseUniqueRsaPssIntegerField(
				parametersDer,
				child,
				state.sawTrailerField,
				'trailerField',
				'RSA-PSS trailerField',
			);
			state.sawTrailerField = true;
			return;
		default:
			throw new Error(
				`RSA-PSS parameters contain unexpected field tag 0x${child.tag.toString(16)}`,
			);
	}
}

function parseUniqueRsaPssIntegerField(
	parametersDer: Uint8Array,
	child: ReturnType<typeof readRootElement>,
	alreadySeen: boolean,
	fieldName: string,
	integerLabel: string,
): number {
	if (alreadySeen) throw new Error(`RSA-PSS parameters contain duplicate ${fieldName}`);
	return parseExplicitInteger(parametersDer, child, fieldName, integerLabel);
}

function validateRsaPssParameterProfile(
	state: MutableRsaPssParameterState,
): ParsedRsaPssParametersResult {
	const supportedHash = hashNameFromOid(state.hashOid);
	if (supportedHash === undefined) {
		return state.hashOid === DIGESTS['SHA-1'].oid
			? unsupportedResult('default_hash_sha1')
			: unsupportedResult('unsupported_hash');
	}
	if (state.maskGenAlgorithm.oid !== OIDS.mgf1)
		return unsupportedResult('unsupported_mgf_algorithm');
	const mgfHash = hashNameFromOid(state.maskGenAlgorithm.hashOid);
	if (mgfHash === undefined) return unsupportedResult('unsupported_mgf_hash');
	if (mgfHash !== supportedHash) return unsupportedResult('mgf_hash_mismatch');
	const supported = rsaPssParametersForHash(supportedHash);
	if (state.saltLength !== supported.saltLength)
		return unsupportedResult('unsupported_salt_length');
	if (state.trailerField !== 1) return unsupportedResult('unsupported_trailer_field');
	return { ok: true, value: supported };
}

/** Unwrap an explicit context tag and assert it contains exactly one child element. */
function requireSingleExplicitChild(
	source: Uint8Array,
	element: ReturnType<typeof readRootElement>,
	label: string,
): ReturnType<typeof readRootElement> {
	const children = childrenOf(source, element);
	if (children.length !== 1) {
		throw new Error(`RSA-PSS ${label} must wrap exactly one value`);
	}
	return requireElement(children[0], `RSA-PSS ${label}`);
}

/** Extract a non-negative integer from an explicit context-tagged wrapper. */
function parseExplicitInteger(
	source: Uint8Array,
	element: ReturnType<typeof readRootElement>,
	label: string,
	integerLabel: string,
): number {
	const integerElement = requireSingleExplicitChild(source, element, label);
	if (integerElement.tag !== 0x02) {
		throw new Error(`RSA-PSS ${label} must be an INTEGER`);
	}
	return decodeNonNegativeIntegerNumber(integerElement.value, integerLabel);
}

/** Parse an AlgorithmIdentifier SEQUENCE and return the algorithm OID. */
function parseHashAlgorithmIdentifier(
	source: Uint8Array,
	element: ReturnType<typeof readRootElement>,
	label: string,
): string {
	if (element.tag !== 0x30) {
		throw new Error(`RSA-PSS ${label} must be a SEQUENCE`);
	}
	const children = childrenOf(source, element);
	if (children.length === 0 || children.length > 2) {
		throw new Error(`Malformed RSA-PSS ${label} AlgorithmIdentifier`);
	}
	const oid = requireElement(children[0], `${label} OID`);
	if (oid.tag !== 0x06) {
		throw new Error(`Malformed RSA-PSS ${label} AlgorithmIdentifier`);
	}
	if (children.length === 2 && requireElement(children[1], `${label} parameters`).tag !== 0x05) {
		throw new Error(`RSA-PSS ${label} AlgorithmIdentifier parameters must be NULL when present`);
	}
	return decodeObjectIdentifier(oid.value);
}

/** Parse an MGF AlgorithmIdentifier SEQUENCE into OID and optional inner hash OID. */
function parseMaskGenAlgorithmIdentifier(
	source: Uint8Array,
	element: ReturnType<typeof readRootElement>,
): ParsedMaskGenAlgorithm {
	if (element.tag !== 0x30) {
		throw new Error('RSA-PSS maskGenAlgorithm must be a SEQUENCE');
	}
	const children = childrenOf(source, element);
	if (children.length === 0 || children.length > 2) {
		throw new Error('Malformed RSA-PSS maskGenAlgorithm AlgorithmIdentifier');
	}
	const oidElement = requireElement(children[0], 'maskGenAlgorithm OID');
	if (oidElement.tag !== 0x06) {
		throw new Error('Malformed RSA-PSS maskGenAlgorithm AlgorithmIdentifier');
	}
	const oid = decodeObjectIdentifier(oidElement.value);
	if (oid !== OIDS.mgf1) {
		return { oid };
	}
	const parameters = requireElement(children[1], 'maskGenAlgorithm parameters');
	return { oid, hashOid: parseHashAlgorithmIdentifier(source, parameters, 'MGF1 hashAlgorithm') };
}

/** DER-encode a hash AlgorithmIdentifier as `SEQUENCE { OID, NULL }`. */
function encodeHashAlgorithmIdentifier(oid: string): Uint8Array {
	return sequence([objectIdentifier(oid), nullValue()]);
}

function hashNameFromOid(oid: string | undefined): RsaPssHash | undefined {
	const digest = digestByOid(oid);
	return digest?.name === 'SHA-1' ? undefined : digest?.name;
}

/** Build an unsupported-parameters failure result. */
function unsupportedResult(
	reason: UnsupportedRsaPssParametersReason,
): ParsedRsaPssParametersUnsupported {
	return {
		ok: false,
		code: 'unsupported_rsa_pss_parameters',
		reason,
	};
}
