// ../../dist/internal/shared/bytes.js
/** Byte equality for public encodings. Stops at the first difference. */
function bytesEqual(e, t) {
	if (e.length !== t.length) return !1;
	for (let n = 0; n < e.length; n += 1) if (e[n] !== t[n]) return !1;
	return !0;
}
/** Compares two optional byte arrays; two absent values are equal. */
function optionalBytesEqual(e, t) {
	return e === void 0 || t === void 0 ? e === t : bytesEqual(e, t);
}
export { optionalBytesEqual as n, bytesEqual as t };
