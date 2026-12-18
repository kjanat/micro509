// ../../dist/internal/shared/base64url.js
const e = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
/** Encodes bytes as unpadded base64url (RFC 4648 §5, RFC 7515 §2). */
function base64UrlEncode(e) {
	let t = "", n = 0;
	for (; n + 2 < e.length; n += 3) {
		let r = (e[n] ?? 0) * 65536 + (e[n + 1] ?? 0) * 256 + (e[n + 2] ?? 0);
		t += "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[r >> 18 & 63] ?? "", t += "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[r >> 12 & 63] ?? "", t += "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[r >> 6 & 63] ?? "", t += "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[r & 63] ?? "";
	}
	let r = e.length - n;
	if (r === 1) {
		let r = (e[n] ?? 0) * 65536;
		t += "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[r >> 18 & 63] ?? "", t += "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[r >> 12 & 63] ?? "";
	} else if (r === 2) {
		let r = (e[n] ?? 0) * 65536 + (e[n + 1] ?? 0) * 256;
		t += "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[r >> 18 & 63] ?? "", t += "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[r >> 12 & 63] ?? "", t += "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[r >> 6 & 63] ?? "";
	}
	return t;
}
export { e as n, base64UrlEncode as t };
