import { _ as e, h as ecdsaSignatureBytes, m as ecdsaCurveByName, y as isSha2DigestName } from "./digests-a92bf516.js";
import { _ as r, w as keyHashName } from "./import-717fc2cb.js";
// ../../dist/internal/crypto/signature-operation.js
/** WebCrypto signature operations shared by key checks and signed objects. @module */
/** Choose parameters for a WebCrypto sign/verify operation, without building any DER. */
function signatureOperation(o) {
	let { name: s } = o;
	if (s === "Ed25519") return {
		kind: "ed25519",
		params: { name: s }
	};
	if (s === "ECDSA") {
		if (!("namedCurve" in o)) return {
			kind: "unsupported",
			message: "ECDSA key is missing namedCurve metadata"
		};
		let n = ecdsaCurveByName(o.namedCurve);
		if (n === void 0) return {
			kind: "unsupported",
			message: `Unsupported curve: ${String(o.namedCurve)}`
		};
		let { hash: r } = n;
		return {
			kind: "ecdsa",
			params: {
				name: s,
				hash: r
			},
			hash: r,
			rawBytes: ecdsaSignatureBytes(n)
		};
	}
	if (s === r.pss || s === r["pkcs1-v1_5"]) {
		let e$1 = keyHashName(o);
		return isSha2DigestName(e$1) ? s === r.pss ? {
			kind: "pss",
			params: {
				name: s,
				saltLength: e[e$1]
			},
			hash: e$1
		} : {
			kind: "pkcs1-v1_5",
			params: { name: s },
			hash: e$1
		} : {
			kind: "unsupported",
			message: `Unsupported RSA hash: ${e$1}`
		};
	}
	return {
		kind: "unsupported",
		message: `Unsupported signing key algorithm: ${s}`
	};
}
export { signatureOperation as t };
