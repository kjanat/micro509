/**
 * MacData fields, errors and HMAC operations shared by both integrity profiles.
 *
 * @module
 */

import { toArrayBuffer } from '#micro509/internal/asn1/asn1';
import { integerFromNumber, octetString, sequence } from '#micro509/internal/asn1/der';
import type { Sha2Digest } from '#micro509/internal/crypto/digests';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import { throwMicro509Error } from '#micro509/result/result';

/** Machine-readable reason {@linkcode createPkcs12MacData} rejected its construction input. */
export type CreatePkcs12MacDataErrorCode =
	| 'password_not_bmp_string'
	| 'password_not_utf8'
	| 'invalid_iterations';

export function throwPkcs12MacError(code: CreatePkcs12MacDataErrorCode, message: string): never {
	throwMicro509Error(code, message);
}

/**
 * Input for {@linkcode createPkcs12MacData}. `type` selects the MAC: `'pkcs12-kdf'` (the
 * default) is the RFC 7292 HMAC-SHA-256 MAC keyed by the PKCS#12 KDF, and `'pbmac1'` is
 * RFC 9879 PBMAC1 with PBKDF2-HMAC-SHA-256, a 32-octet key and HMAC-SHA-256.
 */
export type Pkcs12MacOptions =
	| {
			/** RFC 7292 Appendix B key derivation with HMAC-SHA-256. */
			readonly type?: 'pkcs12-kdf';
			/**
			 * Password used to derive the HMAC key via the PKCS#12 KDF. Every character must be a
			 * BMPString character, so UTF-16 surrogates, U+FFFE and U+FFFF are rejected.
			 */
			readonly password: string;
			/** PKCS#12 KDF iteration count, a positive safe integer. Default: `2048`. */
			readonly iterations?: number;
			/** Random salt. Default: 16 cryptographically random bytes. */
			readonly salt?: Uint8Array;
	  }
	| {
			/** RFC 9879 PBMAC1. */
			readonly type: 'pbmac1';
			/**
			 * Password fed to PBKDF2 as UTF-8 without a NULL terminator. Unpaired UTF-16
			 * surrogates are rejected.
			 */
			readonly password: string;
			/** PBKDF2 iteration count, an integer from 1 to 4294967295. Default: `100_000`. */
			readonly iterations?: number;
			/** PBKDF2 salt, also written to the ignored MacData macSalt. Default: 16 random bytes. */
			readonly salt?: Uint8Array;
	  };

/**
 * Decoded PKCS#12 MacData block returned by {@linkcode parsePkcs12MacData}. `type` names the
 * MAC: `'pkcs12-kdf'` for the RFC 7292 MAC and `'pbmac1'` for RFC 9879 PBMAC1.
 */
export type ParsedPkcs12MacData =
	| {
			/** RFC 7292 MAC keyed by the PKCS#12 KDF. */
			readonly type: 'pkcs12-kdf';
			/** OID of the digest algorithm (always SHA-256). */
			readonly digestAlgorithmOid: string;
			/** Human-readable digest algorithm name (`"SHA-256"`). */
			readonly digestAlgorithmName: string;
			/** Hex-encoded MAC digest value. */
			readonly digestHex: string;
			/** Hex-encoded MacData macSalt. */
			readonly saltHex: string;
			/** MacData iterations, the PKCS#12 KDF iteration count. */
			readonly iterations: number;
			/**
			 * MAC verification outcome: `'unchecked'` when no password was supplied
			 * during parsing, otherwise `'valid'` or `'invalid'`.
			 */
			readonly verification: 'valid' | 'invalid' | 'unchecked';
	  }
	| {
			/** RFC 9879 PBMAC1 keyed by PBKDF2. */
			readonly type: 'pbmac1';
			/** The id-PBMAC1 OID. */
			readonly digestAlgorithmOid: string;
			/** Always `"PBMAC1"`. */
			readonly digestAlgorithmName: string;
			/** Hex-encoded MAC value. */
			readonly digestHex: string;
			/** Hex-encoded PBKDF2 salt. MacData macSalt is ignored. */
			readonly saltHex: string;
			/** PBKDF2 iteration count. MacData iterations is ignored. */
			readonly iterations: number;
			/** PBKDF2 keyLength in octets. */
			readonly keyLength: number;
			/** PBKDF2 pseudorandom function. */
			readonly prf: 'HMAC-SHA-256' | 'HMAC-SHA-384' | 'HMAC-SHA-512';
			/** PBMAC1 message authentication scheme. */
			readonly messageAuthScheme: 'HMAC-SHA-256' | 'HMAC-SHA-384' | 'HMAC-SHA-512';
			/**
			 * MAC verification outcome: `'unchecked'` when no password was supplied
			 * during parsing, otherwise `'valid'` or `'invalid'`.
			 */
			readonly verification: 'valid' | 'invalid' | 'unchecked';
	  };

export function throwMacDataError(
	code: 'unsupported_mac_algorithm' | 'weak_mac_key_length',
	message: string,
): never {
	throwMicro509Error(code, message);
}

export function encodeMacData(
	algorithm: Uint8Array,
	digest: Uint8Array,
	salt: Uint8Array,
	iterations = 1,
): Uint8Array {
	return sequence([
		sequence([algorithm, octetString(digest)]),
		octetString(salt),
		...(iterations === 1 ? [] : [integerFromNumber(iterations)]),
	]);
}

export async function hmac(
	message: Uint8Array,
	keyBytes: Uint8Array,
	hash: Sha2Digest['name'],
): Promise<Uint8Array> {
	const key = await getCrypto().subtle.importKey(
		'raw',
		toArrayBuffer(keyBytes),
		{ name: 'HMAC', hash },
		false,
		['sign'],
	);
	return new Uint8Array(await getCrypto().subtle.sign('HMAC', key, toArrayBuffer(message)));
}
