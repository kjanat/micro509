/**
 * PBES2 password-based encryption and decryption (RFC 8018).
 *
 * Supports AES-CBC-128/192/256 with PBKDF2 using HMAC-SHA-1 or HMAC-SHA-256.
 * Used internally by encrypted PKCS#8 and PFX flows.
 *
 * @module
 */

import { decodeAlgorithmFields } from '#micro509/internal/asn1/algorithm-identifier';
import { decodeIntegerNumber, toArrayBuffer } from '#micro509/internal/asn1/asn1';
import type { DerElement } from '#micro509/internal/asn1/der';
import {
	nullValue,
	objectIdentifier,
	octetString,
	readSequenceChildren,
	sequence,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import type { AesCbcCipher as Pbes2EncryptionScheme } from '#micro509/internal/crypto/aes-cbc';
import { AES_BLOCK_BYTES, aesCbcByName, aesCbcByOid } from '#micro509/internal/crypto/aes-cbc';
import { DIGESTS } from '#micro509/internal/crypto/digests';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import type { KdfBudget } from '#micro509/internal/password/budget';
import { chargeKdfBudget, createKdfBudget } from '#micro509/internal/password/budget';
import { wrongPasswordError } from '#micro509/internal/password/errors';
import {
	assertPbkdf2IterationCount,
	derivePbkdf2Key,
	encodePbkdf2AlgorithmIdentifier,
	readPbkdf2Fields,
	WEBCRYPTO_MAX_PBKDF2_ITERATIONS,
} from '#micro509/internal/password/pbkdf2';

/** AES-CBC key sizes supported by this PBES2 implementation. */
export type { AesCbcCipher as Pbes2EncryptionScheme } from '#micro509/internal/crypto/aes-cbc';

/** PBKDF2 pseudo-random function choices. `HMAC-SHA-1` is the RFC default; `HMAC-SHA-256` is preferred. */
export type Pbes2Prf = 'HMAC-SHA-1' | 'HMAC-SHA-256';

const PBES2_PRFS = [DIGESTS['SHA-1'], DIGESTS['SHA-256']];

/** Input for `encryptPbes2`. */
export interface Pbes2EncryptionOptions {
	/** Password fed to PBKDF2 for key derivation. */
	readonly password: string;
	/** PBKDF2 iteration count, an integer from 1 to 4294967295. Default: `100_000`. */
	readonly iterations?: number;
	/** PBKDF2 salt. Default: 16 cryptographically random bytes. */
	readonly salt?: Uint8Array;
	/** AES-CBC initialization vector. Default: 16 cryptographically random bytes. */
	readonly iv?: Uint8Array;
	/** AES-CBC cipher. Default: `'AES-256-CBC'`. */
	readonly cipher?: Pbes2EncryptionScheme;
	/** PBKDF2 PRF. Default: `'HMAC-SHA-256'`. */
	readonly prf?: Pbes2Prf;
}

/** Resolved PBES2 algorithm parameters, either parsed from DER or built by `encryptPbes2`. */
export interface Pbes2Parameters {
	/** PBKDF2 iteration count, an integer from 1 to 4294967295. */
	readonly iterations: number;
	/** PBKDF2 salt bytes. */
	readonly salt: Uint8Array;
	/** AES-CBC initialization vector. */
	readonly iv: Uint8Array;
	/** AES-CBC key-size variant. */
	readonly cipher: Pbes2EncryptionScheme;
	/** PBKDF2 pseudo-random function. */
	readonly prf: Pbes2Prf;
}

/** Output of `encryptPbes2`: ciphertext plus the DER-encoded AlgorithmIdentifier. */
export interface Pbes2EncryptionResult {
	/** DER-encoded PBES2 AlgorithmIdentifier SEQUENCE (embeds KDF + cipher params). */
	readonly algorithmIdentifierDer: Uint8Array;
	/** AES-CBC ciphertext (includes PKCS#7 padding). */
	readonly encryptedData: Uint8Array;
	/** Resolved algorithm parameters used during encryption. */
	readonly parameters: Pbes2Parameters;
}

/** Encrypts `data` using PBES2 (PBKDF2 + AES-CBC) and returns ciphertext with algorithm params. */
export async function encryptPbes2(
	data: Uint8Array,
	options: Pbes2EncryptionOptions,
): Promise<Pbes2EncryptionResult> {
	const iterations = options.iterations ?? 100_000;
	const salt = options.salt ?? getCrypto().getRandomValues(new Uint8Array(16));
	const iv = options.iv ?? getCrypto().getRandomValues(new Uint8Array(AES_BLOCK_BYTES));
	const encryption = options.cipher ?? 'AES-256-CBC';
	const prf = options.prf ?? 'HMAC-SHA-256';

	// Validate inputs before any WebCrypto calls
	assertPbkdf2IterationCount(iterations);
	if (!(salt instanceof Uint8Array) || salt.length < 8) {
		throw new TypeError(
			`Invalid salt: must be Uint8Array with length >= 8, got length ${salt.length}`,
		);
	}
	if (!(iv instanceof Uint8Array) || iv.length !== AES_BLOCK_BYTES) {
		throw new TypeError(
			`Invalid IV: must be Uint8Array of exactly 16 bytes, got length ${iv.length}`,
		);
	}

	const key = await deriveAesKey(options.password, salt, iterations, encryption, prf, ['encrypt']);
	const encryptedData = new Uint8Array(
		await getCrypto().subtle.encrypt(
			{ name: 'AES-CBC', iv: toArrayBuffer(iv) },
			key,
			toArrayBuffer(data),
		),
	);
	return {
		algorithmIdentifierDer: encodePbes2AlgorithmIdentifier({
			iterations,
			salt,
			iv,
			cipher: encryption,
			prf,
		}),
		encryptedData,
		parameters: { iterations, salt, iv, cipher: encryption, prf },
	};
}

/**
 * Decrypts PBES2 ciphertext given the DER AlgorithmIdentifier and password.
 * Throws on wrong password, and before derivation when the encoded iteration
 * count exceeds what `budget` still allows.
 */
export async function decryptPbes2(
	algorithmIdentifierDer: Uint8Array,
	encryptedData: Uint8Array,
	password: string,
	budget: KdfBudget = createKdfBudget(undefined),
): Promise<Uint8Array> {
	const parameters = parsePbes2AlgorithmIdentifier(algorithmIdentifierDer);
	chargeKdfBudget(budget, parameters.iterations);
	const key = await deriveAesKey(
		password,
		parameters.salt,
		parameters.iterations,
		parameters.cipher,
		parameters.prf,
		['decrypt'],
	);
	try {
		return new Uint8Array(
			await getCrypto().subtle.decrypt(
				{ name: 'AES-CBC', iv: toArrayBuffer(parameters.iv) },
				key,
				toArrayBuffer(encryptedData),
			),
		);
	} catch {
		throw wrongPasswordError('Invalid password or encrypted content');
	}
}

/**
 * DER-encodes a PBES2 AlgorithmIdentifier SEQUENCE from resolved parameters.
 *
 * @throws {RangeError} if `parameters.iterations` is not an integer from 1 to 4294967295.
 */
export function encodePbes2AlgorithmIdentifier(parameters: Pbes2Parameters): Uint8Array {
	assertPbkdf2IterationCount(parameters.iterations);
	const encryption = resolveEncryptionProfile(parameters.cipher);
	const prf = resolvePrfProfile(parameters.prf);
	// DER omits the default algid-hmacWithSHA1 (X.690 §11.5).
	const pbkdf2 = encodePbkdf2AlgorithmIdentifier(
		parameters.salt,
		parameters.iterations,
		encryption.keyLengthBytes,
		parameters.prf === 'HMAC-SHA-1'
			? undefined
			: sequence([objectIdentifier(prf.hmacOid), nullValue()]),
	);
	return sequence([
		objectIdentifier(OIDS.pbes2),
		sequence([pbkdf2, sequence([objectIdentifier(encryption.oid), octetString(parameters.iv)])]),
	]);
}

/**
 * Decodes a DER-encoded PBES2 AlgorithmIdentifier into structured {@linkcode Pbes2Parameters}.
 *
 * @throws if the encoding is malformed, names an unsupported KDF, PRF or cipher, or carries an
 * iteration count outside 1 to 4294967295.
 */
export function parsePbes2AlgorithmIdentifier(algorithmIdentifierDer: Uint8Array): Pbes2Parameters {
	const { paramsDer, kdf, scheme } = parsePbes2OuterFields(algorithmIdentifierDer);
	const pbkdf2Der = parsePbes2KdfParameters(paramsDer, kdf);
	// PBES2 accepts a default PRF and ignores fields after the PRF. PBMAC1
	// checks those fields and requires an explicit key length and PRF.
	const {
		salt,
		iterationCount,
		keyLength,
		prf: prfElement,
	} = readPbkdf2Fields(pbkdf2Der, 'PBKDF2 params');
	if (salt.tag !== 0x04) {
		throw new Error('Malformed PBKDF2 params');
	}
	const schemeDer = paramsDer.slice(scheme.start - scheme.headerLength, scheme.end);
	const schemeChildren = readSequenceChildren(schemeDer);
	const iv = schemeChildren[1];
	if (iv === undefined || iv.tag !== 0x04) {
		throw new Error('Malformed encryption scheme');
	}
	const schemeOid = decodeAlgorithmFields(schemeChildren, 'encryption scheme OID').oid;
	const encryption = aesCbcByOid(schemeOid);
	if (encryption === undefined) {
		throw new Error('Unsupported content encryption scheme');
	}
	if (keyLength === undefined && prfElement !== undefined && prfElement.tag !== 0x30) {
		throw new Error('Malformed PBKDF2 params');
	}
	if (
		keyLength !== undefined &&
		decodeIntegerNumber(keyLength.value) !== encryption.keyLengthBytes
	) {
		throw new Error('Unsupported PBKDF2 key length');
	}
	const prf = parsePbkdf2Prf(pbkdf2Der, prfElement);

	// Validate parsed parameters before returning
	const iterationsValue = decodeIntegerNumber(iterationCount.value);
	const saltValue = new Uint8Array(salt.value);
	const ivValue = new Uint8Array(iv.value);

	if (iterationsValue < 1) {
		throw new Error(`Invalid PBES2 iterations: must be >= 1, got ${iterationsValue}`);
	}
	if (iterationsValue > WEBCRYPTO_MAX_PBKDF2_ITERATIONS) {
		throw new Error(
			`Invalid PBES2 iterations: must be <= ${WEBCRYPTO_MAX_PBKDF2_ITERATIONS}, got ${iterationsValue}`,
		);
	}
	if (ivValue.length !== AES_BLOCK_BYTES) {
		throw new Error(`Invalid PBES2 IV: must be exactly 16 bytes, got ${ivValue.length}`);
	}

	return {
		salt: saltValue,
		iterations: iterationsValue,
		iv: ivValue,
		cipher: encryption.name,
		prf,
	};
}

/** Extracts the KDF and encryption-scheme fields from a PBES2 AlgorithmIdentifier. */
function parsePbes2OuterFields(algorithmIdentifierDer: Uint8Array): {
	readonly paramsDer: Uint8Array;
	readonly kdf: DerElement;
	readonly scheme: DerElement;
} {
	const topLevel = readSequenceChildren(algorithmIdentifierDer);
	const params = topLevel[1];
	if (params === undefined) {
		throw new Error('Malformed PBES2 algorithm identifier');
	}
	if (decodeAlgorithmFields(topLevel, 'PBES2 algorithm OID').oid !== OIDS.pbes2) {
		throw new Error('Unsupported encryption algorithm');
	}
	const paramsDer = algorithmIdentifierDer.slice(params.start - params.headerLength, params.end);
	const pbes2Params = readSequenceChildren(paramsDer);
	const kdf = pbes2Params[0];
	const scheme = pbes2Params[1];
	if (kdf === undefined || scheme === undefined) {
		throw new Error('Malformed PBES2 params');
	}
	return { paramsDer, kdf, scheme };
}

function parsePbes2KdfParameters(paramsDer: Uint8Array, kdf: DerElement): Uint8Array {
	const kdfDer = paramsDer.slice(kdf.start - kdf.headerLength, kdf.end);
	const kdfChildren = readSequenceChildren(kdfDer);
	const kdfParams = kdfChildren[1];
	if (kdfParams === undefined) {
		throw new Error('Malformed KDF params');
	}
	if (decodeAlgorithmFields(kdfChildren, 'KDF algorithm OID').oid !== OIDS.pbkdf2) {
		throw new Error('Unsupported KDF');
	}
	return kdfDer.slice(kdfParams.start - kdfParams.headerLength, kdfParams.end);
}

/** Derives an AES-CBC `CryptoKey` from a password via PBKDF2. */
function deriveAesKey(
	password: string,
	salt: Uint8Array,
	iterations: number,
	encryptionName: Pbes2EncryptionScheme,
	prfName: Pbes2Prf,
	usages: KeyUsage[],
): Promise<CryptoKey> {
	const encryption = resolveEncryptionProfile(encryptionName);
	const prf = resolvePrfProfile(prfName);
	return derivePbkdf2Key(
		new TextEncoder().encode(password),
		salt,
		iterations,
		prf.name,
		{ name: 'AES-CBC', length: encryption.keyLengthBits },
		usages,
	);
}

/** Parses the optional PRF AlgorithmIdentifier from PBKDF2 params. Absent means HMAC-SHA-1. */
function parsePbkdf2Prf(pbkdf2Der: Uint8Array, element: DerElement | undefined): Pbes2Prf {
	if (element === undefined) {
		return 'HMAC-SHA-1';
	}
	if (element.tag !== 0x30) {
		throw new Error('Malformed PBKDF2 PRF');
	}
	const prfDer = readSequenceChildren(
		pbkdf2Der.slice(element.start - element.headerLength, element.end),
	);
	if (prfDer.length === 0) {
		throw new Error('Malformed PBKDF2 PRF');
	}
	const prfOid = decodeAlgorithmFields(prfDer, 'PBKDF2 PRF OID').oid;
	const prf = PBES2_PRFS.find((digest) => digest.hmacOid === prfOid);
	if (prf === undefined) {
		throw new Error('Unsupported PBKDF2 PRF');
	}
	return prf.hmac;
}

function resolveEncryptionProfile(name: Pbes2EncryptionScheme) {
	const profile = aesCbcByName(name);
	if (profile === undefined) throw new Error('Unsupported content encryption scheme');
	return profile;
}

function resolvePrfProfile(name: Pbes2Prf) {
	const profile = PBES2_PRFS.find((digest) => digest.hmac === name);
	if (profile === undefined) {
		throw new Error(`Unhandled Pbes2Prf: ${String(name)}`);
	}
	return profile;
}
