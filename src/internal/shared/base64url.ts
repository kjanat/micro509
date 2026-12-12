export const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/** Encodes bytes as unpadded base64url (RFC 4648 §5, RFC 7515 §2). */
export function base64UrlEncode(bytes: Uint8Array): string {
	let out = '';
	let index = 0;
	for (; index + 2 < bytes.length; index += 3) {
		const chunk =
			(bytes[index] ?? 0) * 65536 + (bytes[index + 1] ?? 0) * 256 + (bytes[index + 2] ?? 0);
		out += ALPHABET[(chunk >> 18) & 63] ?? '';
		out += ALPHABET[(chunk >> 12) & 63] ?? '';
		out += ALPHABET[(chunk >> 6) & 63] ?? '';
		out += ALPHABET[chunk & 63] ?? '';
	}
	const remaining = bytes.length - index;
	if (remaining === 1) {
		const chunk = (bytes[index] ?? 0) * 65536;
		out += ALPHABET[(chunk >> 18) & 63] ?? '';
		out += ALPHABET[(chunk >> 12) & 63] ?? '';
	} else if (remaining === 2) {
		const chunk = (bytes[index] ?? 0) * 65536 + (bytes[index + 1] ?? 0) * 256;
		out += ALPHABET[(chunk >> 18) & 63] ?? '';
		out += ALPHABET[(chunk >> 12) & 63] ?? '';
		out += ALPHABET[(chunk >> 6) & 63] ?? '';
	}
	return out;
}
