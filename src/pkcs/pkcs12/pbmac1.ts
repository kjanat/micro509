/**
 * RFC 9879 PBMAC1 parameters, password encoding and integrity checks.
 *
 * @module
 */

import type { AlgorithmIdentifierFields } from '#micro509/internal/asn1/algorithm-identifier';
import { algorithmIdentifierFields } from '#micro509/internal/asn1/algorithm-identifier';
import { decodeIntegerMagnitude, toHex } from '#micro509/internal/asn1/asn1';
import type { DerElement } from '#micro509/internal/asn1/der';
import {
	nullValue,
	objectIdentifier,
	readSequenceChildren,
	sequence,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import type { Sha2Digest } from '#micro509/internal/crypto/digests';
import { DIGESTS, hmacByName, hmacByOid } from '#micro509/internal/crypto/digests';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import type { KdfBudget } from '#micro509/internal/password/budget';
import { chargeKdfBudget } from '#micro509/internal/password/budget';
import {
	derivePbkdf2Bytes,
	encodePbkdf2AlgorithmIdentifier,
	isPbkdf2IterationCount,
	readPbkdf2Fields,
	WEBCRYPTO_MAX_PBKDF2_ITERATIONS,
} from '#micro509/internal/password/pbkdf2';
import { equalDigestBytes } from '#micro509/pkcs/compare';
import type { ParsedPkcs12MacData, Pkcs12MacOptions } from '#micro509/pkcs/pkcs12/mac-data';
import {
	encodeMacData,
	hmac,
	throwMacDataError,
	throwPkcs12MacError,
} from '#micro509/pkcs/pkcs12/mac-data';

type ParsedPbmac1MacData = Extract<ParsedPkcs12MacData, { readonly type: 'pbmac1' }>;
type Pbmac1Hmac = ParsedPbmac1MacData['prf'];

const SHA256 = DIGESTS['SHA-256'];
const PBMAC1_MAX_KEY_LENGTH = 64;
const PBMAC1_MIN_KEY_LENGTH = 20;

interface Pbmac1Parameters {
	readonly salt: Uint8Array;
	readonly iterations: number;
	readonly keyLength: number;
	readonly prf: Pbmac1Hmac;
	readonly messageAuthScheme: Pbmac1Hmac;
}

export async function createPbmac1MacData(
	authenticatedSafe: Uint8Array,
	options: Extract<Pkcs12MacOptions, { readonly type: 'pbmac1' }>,
): Promise<{ readonly der: Uint8Array; readonly parsed: ParsedPkcs12MacData }> {
	const iterations = options.iterations ?? 100_000;
	if (!isPbkdf2IterationCount(iterations)) {
		throwPkcs12MacError(
			'invalid_iterations',
			`PBMAC1 iterations must be an integer from 1 to ${WEBCRYPTO_MAX_PBKDF2_ITERATIONS}, got ${iterations}`,
		);
	}
	const salt = options.salt ?? getCrypto().getRandomValues(new Uint8Array(16));
	const parameters: Pbmac1Parameters = {
		salt,
		iterations,
		keyLength: SHA256.bytes,
		prf: SHA256.hmac,
		messageAuthScheme: SHA256.hmac,
	};
	const mac = await computePbmac1(authenticatedSafe, options.password, parameters);
	const hmacWithSha256 = sequence([objectIdentifier(SHA256.hmacOid), nullValue()]);
	const algorithm = sequence([
		objectIdentifier(OIDS.pbmac1),
		sequence([
			encodePbkdf2AlgorithmIdentifier(salt, iterations, parameters.keyLength, hmacWithSha256),
			hmacWithSha256,
		]),
	]);
	return {
		der: encodeMacData(algorithm, mac, salt),
		parsed: {
			type: 'pbmac1',
			digestAlgorithmOid: OIDS.pbmac1,
			digestAlgorithmName: 'PBMAC1',
			digestHex: toHex(mac),
			saltHex: toHex(salt),
			iterations,
			keyLength: parameters.keyLength,
			prf: parameters.prf,
			messageAuthScheme: parameters.messageAuthScheme,
			verification: 'valid',
		},
	};
}

export async function verifyPbmac1MacData(
	algorithmDer: Uint8Array,
	parametersElement: DerElement | undefined,
	digest: Uint8Array,
	authenticatedSafe: Uint8Array,
	password: string | undefined,
	budget: KdfBudget,
): Promise<ParsedPbmac1MacData> {
	if (parametersElement === undefined) {
		throw new Error('PBMAC1 parameters must be present');
	}
	const parameters = parsePbmac1Parameters(algorithmDer, parametersElement);
	const unchecked = {
		type: 'pbmac1',
		digestAlgorithmOid: OIDS.pbmac1,
		digestAlgorithmName: 'PBMAC1',
		digestHex: toHex(digest),
		saltHex: toHex(parameters.salt),
		iterations: parameters.iterations,
		keyLength: parameters.keyLength,
		prf: parameters.prf,
		messageAuthScheme: parameters.messageAuthScheme,
		verification: 'unchecked',
	} as const;
	if (password === undefined) {
		return unchecked;
	}
	chargeKdfBudget(budget, parameters.iterations);
	const expected = await computePbmac1(authenticatedSafe, password, parameters);
	return { ...unchecked, verification: equalDigestBytes(expected, digest) ? 'valid' : 'invalid' };
}

function parsePbmac1Parameters(
	algorithmDer: Uint8Array,
	parametersElement: DerElement,
): Pbmac1Parameters {
	if (parametersElement.tag !== 0x30) {
		throw new Error('Malformed PBMAC1-params');
	}
	const paramsDer = algorithmDer.slice(
		parametersElement.start - parametersElement.headerLength,
		parametersElement.end,
	);
	const children = readSequenceChildren(paramsDer);
	const kdfElement = children[0];
	const macElement = children[1];
	if (children.length !== 2 || kdfElement === undefined || macElement === undefined) {
		throw new Error('Malformed PBMAC1-params');
	}
	const kdf = readPbmac1Algorithm(paramsDer, kdfElement, 'PBMAC1 keyDerivationFunc');
	if (kdf.oid !== OIDS.pbkdf2) {
		throwMacDataError(
			'unsupported_mac_algorithm',
			`Unsupported PBMAC1 key derivation function ${kdf.oid}`,
		);
	}
	const messageAuthScheme = parseHmacAlgorithm(
		readPbmac1Algorithm(paramsDer, macElement, 'PBMAC1 messageAuthScheme'),
		'PBMAC1 messageAuthScheme',
	);
	return { ...parsePbmac1Kdf(kdf), messageAuthScheme };
}

function parsePbmac1Kdf(kdf: Pbmac1Algorithm): Omit<Pbmac1Parameters, 'messageAuthScheme'> {
	if (kdf.parameters === undefined || kdf.parameters.tag !== 0x30) {
		throw new Error('Malformed PBKDF2-params');
	}
	const der = kdf.der.slice(kdf.parameters.start - kdf.parameters.headerLength, kdf.parameters.end);
	const {
		salt,
		iterationCount,
		keyLength: keyLengthElement,
		prf: prfElement,
		hasTrailingFields,
	} = readPbkdf2Fields(der, 'PBKDF2-params');
	if (salt.tag === 0x30) {
		throwMacDataError('unsupported_mac_algorithm', 'PBKDF2 otherSource salt is not supported');
	}
	if (salt.tag !== 0x04) {
		throw new Error('Malformed PBKDF2 salt');
	}
	if (hasTrailingFields || (prfElement !== undefined && prfElement.tag !== 0x30)) {
		throw new Error('Malformed PBKDF2-params');
	}
	if (keyLengthElement === undefined) {
		throw new Error('PBKDF2-params in PBMAC1 must include keyLength');
	}
	if (prfElement === undefined) {
		throwMacDataError(
			'unsupported_mac_algorithm',
			'PBKDF2 prf is absent and defaults to HMAC-SHA-1, which PBMAC1 verification does not accept',
		);
	}
	const prf = parseHmacAlgorithm(readPbmac1Algorithm(der, prfElement, 'PBKDF2 prf'), 'PBKDF2 prf');
	const iterations = decodeIntegerMagnitude(iterationCount.value, 'PBKDF2 iterationCount');
	if (iterations.type === 'unsafe' || iterations.value > WEBCRYPTO_MAX_PBKDF2_ITERATIONS) {
		throw new Error(`PBKDF2 iterationCount must be at most ${WEBCRYPTO_MAX_PBKDF2_ITERATIONS}`);
	}
	if (iterations.value === 0) {
		throw new Error('PBKDF2 iterationCount must be at least 1');
	}
	return {
		salt: new Uint8Array(salt.value),
		iterations: iterations.value,
		keyLength: decodePbmac1KeyLength(keyLengthElement.value),
		prf,
	};
}

function decodePbmac1KeyLength(content: Uint8Array): number {
	const magnitude = decodeIntegerMagnitude(content, 'PBKDF2 keyLength');
	if (magnitude.type === 'unsafe' || magnitude.value > PBMAC1_MAX_KEY_LENGTH) {
		throwMacDataError(
			'unsupported_mac_algorithm',
			`PBKDF2 keyLength above ${PBMAC1_MAX_KEY_LENGTH} octets is not supported`,
		);
	}
	if (magnitude.value === 0) {
		throw new Error('PBKDF2 keyLength must be at least 1');
	}
	if (magnitude.value < PBMAC1_MIN_KEY_LENGTH) {
		throwMacDataError(
			'weak_mac_key_length',
			`PBKDF2 keyLength ${magnitude.value} is below ${PBMAC1_MIN_KEY_LENGTH} octets`,
		);
	}
	return magnitude.value;
}

interface Pbmac1Algorithm extends AlgorithmIdentifierFields {
	readonly der: Uint8Array;
}

function readPbmac1Algorithm(
	source: Uint8Array,
	element: DerElement,
	label: string,
): Pbmac1Algorithm {
	if (element.tag !== 0x30) {
		throw new Error(`Malformed ${label}`);
	}
	const der = source.slice(element.start - element.headerLength, element.end);
	return { ...algorithmIdentifierFields(readSequenceChildren(der), label), der };
}

function parseHmacAlgorithm(algorithm: AlgorithmIdentifierFields, label: string): Pbmac1Hmac {
	if (
		algorithm.parameters !== undefined &&
		(algorithm.parameters.tag !== 0x05 || algorithm.parameters.length !== 0)
	) {
		throw new Error(`${label} parameters must be NULL`);
	}
	const digest = hmacByOid(algorithm.oid);
	if (digest === undefined || digest.name === 'SHA-1') {
		return throwMacDataError('unsupported_mac_algorithm', `Unsupported ${label} ${algorithm.oid}`);
	}
	return digest.hmac;
}

function hmacHash(name: Pbmac1Hmac): Sha2Digest['name'] {
	const digest = hmacByName(name);
	if (digest === undefined || digest.name === 'SHA-1') {
		throw new Error(`Unhandled PBMAC1 HMAC: ${String(name)}`);
	}
	return digest.name;
}

async function computePbmac1(
	authenticatedSafe: Uint8Array,
	password: string,
	parameters: Pbmac1Parameters,
): Promise<Uint8Array> {
	const keyBytes = await derivePbkdf2Bytes(
		encodePbmac1Password(password),
		parameters.salt,
		parameters.iterations,
		hmacHash(parameters.prf),
		parameters.keyLength,
	);
	return await hmac(authenticatedSafe, keyBytes, hmacHash(parameters.messageAuthScheme));
}

function encodePbmac1Password(password: string): Uint8Array {
	for (let index = 0; index < password.length; index += 1) {
		const code = password.charCodeAt(index);
		if (code >= 0xd800 && code <= 0xdbff) {
			const next = password.charCodeAt(index + 1);
			if (next >= 0xdc00 && next <= 0xdfff) {
				index += 1;
				continue;
			}
		}
		if (code >= 0xd800 && code <= 0xdfff) {
			throwPkcs12MacError(
				'password_not_utf8',
				`PBMAC1 password has no UTF-8 encoding: unpaired UTF-16 surrogate 0x${code.toString(16)} at index ${index}`,
			);
		}
	}
	return new TextEncoder().encode(password);
}
