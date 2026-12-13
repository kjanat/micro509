/** Canonical unpadded base64url for JOSE inputs. @module */
import { ALPHABET } from '#micro509/internal/shared/base64url';

export { base64UrlEncode } from '#micro509/internal/shared/base64url';

const DECODE_TABLE: Int8Array = (() => {
	const table = new Int8Array(128).fill(-1);
	for (let index = 0; index < ALPHABET.length; index++) {
		table[ALPHABET.charCodeAt(index)] = index;
	}
	return table;
})();

/**
 * Decodes canonical unpadded base64url. Returns `undefined` for any character outside the URL-safe
 * alphabet, padding, whitespace, an impossible length, or non-zero trailing bits. Empty input yields empty bytes.
 */
export function base64UrlDecode(value: string): Uint8Array | undefined {
	const remainder = value.length % 4;
	if (remainder === 1) return undefined;
	const bytes = new Uint8Array(Math.floor((value.length * 3) / 4));
	let written = 0;
	let buffer = 0;
	let bits = 0;
	for (let index = 0; index < value.length; index++) {
		const code = value.charCodeAt(index);
		const sextet = code < 128 ? (DECODE_TABLE[code] ?? -1) : -1;
		if (sextet < 0) return undefined;
		buffer = (buffer << 6) | sextet;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			bytes[written++] = (buffer >> bits) & 0xff;
			buffer &= (1 << bits) - 1;
		}
	}
	if (buffer !== 0) return undefined;
	return bytes;
}
