import { c as rethrowIfInvariant, l as successResult, n as failureResult, u as throwMicro509Error } from "./result-7929c1dd.js";
// ../../dist/internal/shared/base64.js
/** Encode raw bytes as standard base64 without line breaks. */
function base64Encode(e) {
	let t = [];
	for (let n of e) t.push(String.fromCharCode(n));
	return btoa(t.join(""));
}
/** Decode a standard base64 string into raw bytes. */
function base64Decode(e) {
	let t = atob(e), n = new Uint8Array(t.length);
	for (let e = 0; e < t.length; e++) n[e] = t.charCodeAt(e);
	return assertCanonicalFinalQuantum(e, n), n;
}
/** RFC 4648 §4 completes a final quantum with pad characters and bits of value zero. */
function assertCanonicalFinalQuantum(e, t) {
	let n = e.replace(/[\t\n\f\r ]/g, "");
	if (n.length % 4 != 0) throw Error("Base64 final quantum is missing its padding");
	if (n.length !== 0 && base64Encode(t.slice(t.length - ((t.length - 1) % 3 + 1))) !== n.slice(-4)) throw Error("Base64 final quantum has non-zero pad bits");
}
// ../../dist/pem/pem.js
/**
* PEM helpers used across the public API.
*
* Encodes, decodes, splits, and categorizes PEM blocks as defined by
* RFC 7468.
*
* @module
*/
const o = /^(?:[!-,.-~](?:[- ]?[!-,.-~])*)?$/;
/**
* Wraps DER bytes in a PEM envelope with 64-character base64 lines.
*
* @param label PEM type label (e.g. `"CERTIFICATE"`, `"PRIVATE KEY"`).
* @param der Raw DER-encoded content.
*/
function pemEncode(e, t) {
	return `${formatPemBlock(e, t)}
`;
}
/** Frame a single block without a trailing newline. Traditional PEM adds header lines. */
function formatPemBlock(e, n, r = []) {
	if (!isPemLabel(e)) throw Error("Invalid PEM label");
	let i = base64Encode(n).match(/.{1,64}/g) ?? [];
	return `-----BEGIN ${e}-----
${r.length === 0 ? "" : `${r.join("\n")}

`}${i.join("\n")}
-----END ${e}-----`;
}
/**
* Throwing core for {@linkcode pemDecode}: extracts and base64-decodes the
* DER content from a PEM string. By default, text ahead of the `BEGIN` line
* is ignored. Throws if the input fails the selected policy or the
* `BEGIN`/`END` markers don't match `label`.
*
* @param label Expected PEM type label.
* @param pem PEM-encoded text (may contain `\r`).
* @param options Set `wholeInput` to require one block with exact boundaries.
*/
function pemDecodeOrThrow(t, n, i) {
	let o = i?.wholeInput === !0, s = (o ? n.replace(/\r\n/g, "\n") : trimPemDocument(n.replace(/\r\n?/g, "\n"))).split("\n");
	o && s.at(-1) === "" && s.pop();
	let c = o ? 0 : findPreEncapsulationBoundary(s);
	(c === void 0 || parsePemBoundaryLine(s[c] ?? "", "BEGIN", o) !== t || parsePemBoundaryLine(s.at(-1) ?? "", "END", o) !== t || s.length - c < 3) && throwMicro509Error("malformed", `Invalid PEM for ${t}`, {
		stage: "pem",
		reason: "invalid_armor"
	});
	let l = s.slice(c + 1, -1), u = o ? l : normalizePemBodyLines(l);
	u.every((e) => /^[A-Za-z0-9+/=]+$/.test(e)) || throwMicro509Error("malformed", `Invalid PEM for ${t}`, {
		stage: "base64",
		reason: "invalid_base64"
	});
	try {
		return base64Decode(u.join(""));
	} catch (e) {
		rethrowIfInvariant(e), throwMicro509Error("malformed", `Invalid PEM for ${t}`, {
			stage: "base64",
			reason: "invalid_base64"
		});
	}
}
/**
* Finds all `BEGIN`/`END`-delimited PEM blocks in a string and returns
* them as parsed {@linkcode PemBlock} entries. Handles concatenated PEM files
* and ignores non-PEM text between blocks.
*/
function splitPemBlocksOrThrow(e) {
	return splitPemTextBlocksOrThrow(e).map((e) => ({
		...e,
		bytes: pemDecodeOrThrow(e.label, e.pem)
	}));
}
/** @internal Shares the ordinary boundary scanner, retaining legacy encrypted bodies verbatim. */
function splitPemTextBlocksOrThrow(e) {
	let t = e.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n"), n = [], r, i = 0;
	for (; i < t.length;) {
		let e = t.indexOf("\n", i), a = e === -1 ? t.length : e, o = e === -1 ? t.length : e + 1, s = t.slice(i, a), c = s.replace(/^[ \t]+/, ""), l = parsePemBoundaryLine(s, "BEGIN"), u = parsePemBoundaryLine(s, "END");
		if (l !== void 0) {
			if (r !== void 0) throw Error("Malformed PEM block");
			r = {
				label: l,
				start: i + s.length - c.length
			};
		} else if (u !== void 0) n.push(closePemBlock(t, r, u, o)), r = void 0;
		else if (looksLikePemBoundary(s)) throw Error("Malformed PEM block");
		if (e === -1) break;
		i = o;
	}
	if (r !== void 0) throw Error("Malformed PEM block");
	return n;
}
function closePemBlock(e, t, n, r) {
	if (t === void 0 || t.label !== n) throw Error("Malformed PEM block");
	let i = e.slice(t.start, r);
	return {
		label: t.label,
		pem: i
	};
}
/**
* Groups PEM blocks by label into well-known PKI categories
* (certificates, CSRs, private keys, public keys, and everything else).
* Accepts either raw PEM text or pre-split {@linkcode PemBlock} entries.
*/
function categorizePemBlocksOrThrow(e) {
	let t = typeof e == "string" ? splitPemBlocksOrThrow(e) : e, n = [], r = [], i = [], a = [], o = [];
	for (let e of t) switch (e.label) {
		case "CERTIFICATE":
			n.push(e);
			break;
		case "CERTIFICATE REQUEST":
			r.push(e);
			break;
		case "PRIVATE KEY":
		case "RSA PRIVATE KEY":
		case "EC PRIVATE KEY":
			i.push(e);
			break;
		case "PUBLIC KEY":
			a.push(e);
			break;
		default: o.push(e);
	}
	return {
		certificates: n,
		certificateRequests: r,
		privateKeys: i,
		publicKeys: a,
		others: o
	};
}
function normalizePemBodyLines(e) {
	return e.map((e) => e.replace(/[ \t]/g, "")).filter((e) => e !== "");
}
function parsePemBoundaryLine(e, t, n = !1) {
	let r = `-----${t} `, i = n ? e : trimLwsp(e);
	if (!i.startsWith(r) || !i.endsWith("-----")) return;
	let a = i.slice(r.length, -5);
	return isPemLabel(a) ? a : void 0;
}
/** RFC 7468 §2: data before the encapsulation boundaries is permitted. */
function findPreEncapsulationBoundary(e) {
	for (let [t, n] of e.entries()) {
		if (parsePemBoundaryLine(n, "BEGIN") !== void 0) return t;
		if (looksLikePemBoundary(n)) return;
	}
}
function looksLikePemBoundary(e) {
	return /^[ \t]*-{5,}(?:BEGIN|END)/.test(e);
}
/** RFC 822 §3.2: `field-name = 1*<any CHAR, excluding CTLs, SPACE, and ":">`. */
const s = /^[\x21-\x39\x3b-\x7e]+$/;
/** RFC 822 §3.3: `LWSP-char = SPACE / HTAB`. */
function isLwspChar(e) {
	return e === " " || e === "	";
}
/**
* Strips the whitespace surrounding a PEM document: `LWSP-char`s and the line
* terminators that separate the boundary lines from the body.
*
* `String.prototype.trim` would also strip VT, FF, NBSP, and every Unicode
* `Zs`, making those characters acceptable at a document edge while
* {@linkcode parsePemBoundaryLine} rejects them everywhere else.
*/
function trimPemDocument(e) {
	return e.replace(/^[ \t\n]+|[ \t\n]+$/g, "");
}
/**
* @internal Strips surrounding RFC 822 §3.3 `LWSP-char`s.
*
* `String.prototype.trim` would also strip VT, FF, NBSP, and every Unicode `Zs`,
* none of which the grammar admits.
*/
function trimLwsp(e) {
	return e.replace(/^[ \t]+|[ \t]+$/g, "");
}
/**
* @internal Parses a PEM block with RFC 1421 §4.6 encapsulated headers.
*
* RFC 7468 §2 forbids headers, so this path exists only for the legacy
* OpenSSL-style encrypted PKCS#1 and SEC1 blocks that predate it.
*/
function parseTraditionalPemOrThrow(e) {
	let t = trimPemDocument(e.replace(/\r\n?/g, "\n")).split("\n"), n = parsePemBoundaryLine(t[0] ?? "", "BEGIN");
	if (n === void 0 || t.length < 2) throw Error("Invalid PEM block");
	if (parsePemBoundaryLine(t[t.length - 1] ?? "", "END") !== n) throw Error("PEM boundaries do not match");
	let r = /* @__PURE__ */ new Map(), i = 1, a;
	for (; i < t.length - 1;) {
		let e = t[i];
		if (e === void 0) break;
		if (e.length === 0) {
			i += 1;
			break;
		}
		if (a !== void 0 && isLwspChar(e.charAt(0))) {
			r.set(a, `${r.get(a) ?? ""}${e}`), i += 1;
			continue;
		}
		let n = e.indexOf(":");
		if (n === -1) break;
		let o = e.slice(0, n);
		if (!s.test(o)) throw Error(`Invalid PEM header name: ${o}`);
		if (r.has(o)) throw Error(`Duplicate PEM header: ${o}`);
		r.set(o, e.slice(n + 1).replace(/^[ \t]+/, "")), a = o, i += 1;
	}
	return {
		label: n,
		headers: r,
		base64Body: t.slice(i, t.length - 1).join("")
	};
}
function isPemLabel(e) {
	return o.exec(e)?.[0] === e;
}
/**
* Extracts and base64-decodes the DER content from a PEM string.
* Text ahead of the `BEGIN` line is ignored by default. Set
* {@linkcode PemDecodeOptions.wholeInput} to require one complete block.
*
* Returns a typed failure (`code: 'malformed'`) when the `BEGIN`/`END`
* markers don't match `label`, the input fails the selected policy, or the
* body is not valid base64. For the throwing form use {@linkcode pemDecodeOrThrow}.
*/
function pemDecode(e, t, n) {
	return toPemResult(() => pemDecodeOrThrow(e, t, n), "Invalid PEM");
}
/**
* Finds all `BEGIN`/`END`-delimited PEM blocks in a string and returns them
* as parsed {@linkcode PemBlock} entries. Handles concatenated PEM files and
* ignores non-PEM text between blocks.
*
* Returns a typed failure (`code: 'malformed'`) on stray or truncated PEM
* markers. For the throwing form use {@linkcode splitPemBlocksOrThrow}.
*/
function splitPemBlocks(e) {
	return toPemResult(() => splitPemBlocksOrThrow(e), "Malformed PEM block");
}
/**
* Groups PEM blocks by label into well-known PKI categories
* (certificates, CSRs, private keys, public keys, and everything else).
* Accepts either raw PEM text or pre-split {@linkcode PemBlock} entries.
*
* Returns a typed failure (`code: 'malformed'`) when raw text contains stray
* or truncated PEM markers. For the throwing form use
* {@linkcode categorizePemBlocksOrThrow}.
*/
function categorizePemBlocks(e) {
	return toPemResult(() => categorizePemBlocksOrThrow(e), "Malformed PEM block");
}
/** Shared Result wrapper around the throwing PEM cores. */
function toPemResult(e, t) {
	try {
		return successResult(e());
	} catch (e) {
		return rethrowIfInvariant(e), failureResult("malformed", e instanceof Error ? e.message : t);
	}
}
export { pemDecode as a, splitPemBlocks as c, trimLwsp as d, base64Decode as f, parseTraditionalPemOrThrow as i, splitPemBlocksOrThrow as l, categorizePemBlocksOrThrow as n, pemDecodeOrThrow as o, base64Encode as p, formatPemBlock as r, pemEncode as s, categorizePemBlocks as t, splitPemTextBlocksOrThrow as u };
