/**
 * Distinguished name comparison utilities implementing RFC 5280 §7.1, which
 * defers string preparation to the RFC 4518 LDAP profile.
 *
 * {@linkcode prepareNameCompareString} runs the RFC 4518 Map, Normalize,
 * Prohibit, and Insignificant Space steps with RFC 3454 Appendix B.2 case
 * folding. The Prohibit step rejects code points unassigned in the running
 * Unicode version; RFC 3454 Table A.1 pins that set to Unicode 3.2.
 *
 * @see {@link https://datatracker.ietf.org/doc/html/rfc4518 | RFC 4518}
 * @see {@link https://datatracker.ietf.org/doc/html/rfc5280#section-7.1 | RFC 5280 §7.1}
 * @module
 */

import { OIDS } from '#micro509/internal/asn1/oids';
import type { CodePointRange } from '#micro509/internal/shared/rfc3454-tables';
import {
	A1_UNASSIGNED_RANGES,
	B2_CASE_FOLD,
	NFKC_3_2_CORRECTIONS,
} from '#micro509/internal/shared/rfc3454-tables';
import { COMBINING_MARK_RANGES } from '#micro509/internal/shared/rfc4518-tables';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import type {
	ParsedName,
	ParsedNameAttribute,
	ParsedRelativeDistinguishedName,
} from '#micro509/x509/names/model';

/** Returns `true` if the certificate's subject and issuer DNs are semantically equal (RFC 5280 §7.1). */
export function isSelfIssued(certificate: ParsedCertificate): boolean {
	return compareDistinguishedNames(certificate.subject, certificate.issuer);
}

/** RFC 5280 [§7.1](https://datatracker.ietf.org/doc/html/rfc5280#section-7.1) semantic equality: same RDN count, each pair matches attribute-by-attribute. */
export function compareDistinguishedNames(left: ParsedName, right: ParsedName): boolean {
	if (left.rdns.length !== right.rdns.length) {
		return false;
	}
	for (let index = 0; index < left.rdns.length; index += 1) {
		const leftRdn = left.rdns[index];
		const rightRdn = right.rdns[index];
		if (leftRdn === undefined || rightRdn === undefined) {
			return false;
		}
		if (!compareRelativeDistinguishedNames(leftRdn, rightRdn)) {
			return false;
		}
	}
	return true;
}

/**
 * Produces a deterministic string key for a parsed DN, suitable as a Map key.
 * Semantically equal DNs (per RFC 5280 [§7.1](https://datatracker.ietf.org/doc/html/rfc5280#section-7.1)) produce identical keys.
 *
 * Format: RDNs joined by `,`, attributes within each RDN sorted by OID then by prepared value, joined by `+`.
 */
export function canonicalDnKey(name: ParsedName): string {
	return name.rdns.map(canonicalRdnKey).join(',');
}

/** True when `subject` equals or is subordinate to `constraint` (RDN prefix match). */
export function isWithinDirectoryNameSubtree(subject: ParsedName, constraint: ParsedName): boolean {
	return directoryNameSubtreeMatch(subject, constraint) === 'match';
}

/**
 * Outcome of an RFC 5280 §7.1 name comparison. `undetermined` is the RFC 4518
 * Undefined result: a DirectoryString value that string preparation refuses.
 */
export type NameMatch = 'match' | 'mismatch' | 'undetermined';

/** {@linkcode isWithinDirectoryNameSubtree}, keeping an undetermined comparison apart from a mismatch. */
export function directoryNameSubtreeMatch(subject: ParsedName, constraint: ParsedName): NameMatch {
	if (constraint.rdns.length > subject.rdns.length) {
		return 'mismatch';
	}
	let undetermined = false;
	for (let index = 0; index < constraint.rdns.length; index += 1) {
		const subjectRdn = subject.rdns[index];
		const constraintRdn = constraint.rdns[index];
		if (subjectRdn === undefined || constraintRdn === undefined) {
			return 'mismatch';
		}
		const match = relativeDistinguishedNameMatch(subjectRdn, constraintRdn);
		if (match === 'mismatch') {
			return 'mismatch';
		}
		undetermined ||= match === 'undetermined';
	}
	return undetermined ? 'undetermined' : 'match';
}

// RDN / attribute comparison

/** Order-independent RDN equality: same attribute count, each pair matched exactly once. */
export function compareRelativeDistinguishedNames(
	left: ParsedRelativeDistinguishedName,
	right: ParsedRelativeDistinguishedName,
): boolean {
	return relativeDistinguishedNameMatch(left, right) === 'match';
}

/**
 * `match` when the two RDNs' attributes pair one to one with every pair
 * matching, else `undetermined` when they pair with Undefined pairs allowed.
 */
function relativeDistinguishedNameMatch(
	left: ParsedRelativeDistinguishedName,
	right: ParsedRelativeDistinguishedName,
): NameMatch {
	if (left.attributes.length !== right.attributes.length) {
		return 'mismatch';
	}
	const leftClasses = comparisonClasses(left.attributes);
	const rightClasses = comparisonClasses(right.attributes);
	if (leftClasses === undefined || rightClasses === undefined) {
		return 'mismatch';
	}
	let undetermined = false;
	for (const [comparisonClass, leftClass] of leftClasses) {
		const rightClass = rightClasses.get(comparisonClass);
		if (rightClass === undefined || rightClass.size !== leftClass.size) {
			return 'mismatch';
		}
		if (
			unpairedKeys(leftClass, rightClass) > rightClass.unprepared ||
			unpairedKeys(rightClass, leftClass) > leftClass.unprepared
		) {
			return 'mismatch';
		}
		undetermined ||= leftClass.unprepared > 0 || rightClass.unprepared > 0;
	}
	return undetermined ? 'undetermined' : 'match';
}

/** The attributes of one comparison class in an RDN. */
interface ComparisonClass {
	readonly keys: Map<string, number>;
	unprepared: number;
	size: number;
}

/** An RDN's attributes by comparison class, or `undefined` when one of them is incomparable. */
function comparisonClasses(
	attributes: readonly ParsedNameAttribute[],
): Map<string, ComparisonClass> | undefined {
	const classes = new Map<string, ComparisonClass>();
	for (const attribute of attributes) {
		const comparison = attributeComparison(attribute);
		if (comparison.type === 'incomparable') {
			return undefined;
		}
		const comparisonClass = classes.get(comparison.comparisonClass) ?? {
			keys: new Map<string, number>(),
			unprepared: 0,
			size: 0,
		};
		comparisonClass.size += 1;
		if (comparison.type === 'unprepared') {
			comparisonClass.unprepared += 1;
		} else {
			comparisonClass.keys.set(comparison.key, (comparisonClass.keys.get(comparison.key) ?? 0) + 1);
		}
		classes.set(comparison.comparisonClass, comparisonClass);
	}
	return classes;
}

/** How many keyed attributes of `from` find no equal key left in `to`. */
function unpairedKeys(from: ComparisonClass, to: ComparisonClass): number {
	let unpaired = 0;
	for (const [key, count] of from.keys) {
		unpaired += Math.max(0, count - (to.keys.get(key) ?? 0));
	}
	return unpaired;
}

/** Compares two AttributeTypeAndValue pairs using RFC 5280 [§7.1](https://datatracker.ietf.org/doc/html/rfc5280#section-7.1) string-prep for DirectoryString tags. */
export function compareNameAttributeValue(
	left: ParsedNameAttribute,
	right: ParsedNameAttribute,
): boolean {
	return nameAttributeValueMatch(left, right) === 'match';
}

function nameAttributeValueMatch(left: ParsedNameAttribute, right: ParsedNameAttribute): NameMatch {
	const leftComparison = attributeComparison(left);
	const rightComparison = attributeComparison(right);
	if (
		leftComparison.type === 'incomparable' ||
		rightComparison.type === 'incomparable' ||
		leftComparison.comparisonClass !== rightComparison.comparisonClass
	) {
		return 'mismatch';
	}
	if (leftComparison.type === 'keyed' && rightComparison.type === 'keyed') {
		return leftComparison.key === rightComparison.key ? 'match' : 'mismatch';
	}
	return 'undetermined';
}

/**
 * How an attribute value takes part in matching. Two attributes match when
 * they share a comparison class and a key, a value string preparation refuses
 * is Undefined against every value of its class, and an incomparable value
 * matches nothing.
 */
type AttributeComparison =
	| { readonly type: 'keyed'; readonly comparisonClass: string; readonly key: string }
	| { readonly type: 'unprepared'; readonly comparisonClass: string }
	| { readonly type: 'incomparable' };

const INCOMPARABLE: AttributeComparison = { type: 'incomparable' };

function attributeComparison(attribute: ParsedNameAttribute): AttributeComparison {
	if (attribute.oid === OIDS.domainComponent) {
		// RFC 5280 §7.3 / RFC 4519 caseIgnoreIA5Match: domainComponent is
		// IA5String, prepared and compared case-insensitively with insignificant
		// spaces collapsed.
		return attribute.valueTag === 0x16 && isAscii(attribute.value)
			? preparedComparison(`${attribute.oid} ia5`, attribute.value)
			: INCOMPARABLE;
	}
	// RFC 5280 §4.1.2.6 and RFC 2985 §6.1 pkcs9CaseIgnoreMatch: emailAddress is
	// IA5String, matched character by character without regard to case and
	// without the RFC 4518 space collapsing a DirectoryString attribute gets.
	// Under any other tag the value falls through to the general comparison.
	if (
		attribute.oid === OIDS.emailAddress &&
		attribute.valueTag === 0x16 &&
		isAscii(attribute.value)
	) {
		return {
			type: 'keyed',
			comparisonClass: `${attribute.oid} exact`,
			key: `ia5 ${attribute.value.toLowerCase()}`,
		};
	}
	if (isDirectoryStringTag(attribute.valueTag)) {
		return preparedComparison(`${attribute.oid} directory`, attribute.value);
	}
	return {
		type: 'keyed',
		comparisonClass: `${attribute.oid} exact`,
		key: `${attribute.valueTag} ${attribute.value}`,
	};
}

function preparedComparison(comparisonClass: string, value: string): AttributeComparison {
	const prepared = prepareNameCompareString(value);
	return prepared === undefined
		? { type: 'unprepared', comparisonClass }
		: { type: 'keyed', comparisonClass, key: prepared };
}

// Helpers

/**
 * True for the DirectoryString alternatives compared after RFC 4518
 * preparation: UTF8String (0x0C), PrintableString (0x13), TeletexString (0x14,
 * transcoded by RFC 4518 §2.1's local mapping at decode time), UniversalString
 * (0x1C), and BMPString (0x1E).
 */
export function isDirectoryStringTag(tag: number): boolean {
	return tag === 0x0c || tag === 0x13 || tag === 0x14 || tag === 0x1c || tag === 0x1e;
}

/** RFC 4518 §2.2: code points deleted (Cc/Cf controls, joiners, ignorables). */
const MAP_TO_NOTHING: readonly CodePointRange[] = [
	[0x0000, 0x0008], // C0 controls NUL..BS
	[0x000e, 0x001f], // C0 controls SO..US
	[0x007f, 0x0084], // DEL, C1 controls
	[0x0086, 0x009f], // C1 controls
	[0x00ad, 0x00ad], // SOFT HYPHEN
	[0x034f, 0x034f], // COMBINING GRAPHEME JOINER
	[0x06dd, 0x06dd], // ARABIC END OF AYAH
	[0x070f, 0x070f], // SYRIAC ABBREVIATION MARK
	[0x1806, 0x1806], // MONGOLIAN TODO SOFT HYPHEN
	[0x180b, 0x180e], // variation selectors, MONGOLIAN VOWEL SEPARATOR
	[0x200b, 0x200f], // ZWSP, ZWNJ, ZWJ, LRM, RLM
	[0x202a, 0x202e], // bidi embedding/override controls
	[0x2060, 0x2063], // WORD JOINER, invisible operators
	[0x206a, 0x206f], // deprecated format controls
	[0xfe00, 0xfe0f], // variation selectors
	[0xfeff, 0xfeff], // ZERO WIDTH NO-BREAK SPACE (BOM)
	[0xfff9, 0xfffc], // interlinear annotations, OBJECT REPLACEMENT CHARACTER
	[0x1d173, 0x1d17a], // musical symbol format controls
	[0xe0001, 0xe0001], // LANGUAGE TAG
	[0xe0020, 0xe007f], // tag characters
];

/** RFC 4518 §2.2: code points mapped to SPACE (control whitespace and Zs/Zl/Zp). */
const MAP_TO_SPACE: readonly CodePointRange[] = [
	[0x0009, 0x000d], // TAB, LF, VT, FF, CR
	[0x0085, 0x0085], // NEL
	[0x00a0, 0x00a0], // NO-BREAK SPACE
	[0x1680, 0x1680], // OGHAM SPACE MARK
	[0x2000, 0x200a], // EN QUAD .. HAIR SPACE
	[0x2028, 0x2029], // LINE SEPARATOR, PARAGRAPH SEPARATOR
	[0x202f, 0x202f], // NARROW NO-BREAK SPACE
	[0x205f, 0x205f], // MEDIUM MATHEMATICAL SPACE
	[0x3000, 0x3000], // IDEOGRAPHIC SPACE
];

/** True when `codePoint` falls in one of the inclusive `ranges`. */
function inRanges(codePoint: number, ranges: readonly CodePointRange[]): boolean {
	return ranges.some(([first, last]) => codePoint >= first && codePoint <= last);
}

/** True when every code point in `value` is ASCII. */
function isAscii(value: string): boolean {
	for (const ch of value) {
		const codePoint = ch.codePointAt(0);
		if (codePoint === undefined || codePoint > 0x7f) {
			return false;
		}
	}
	return true;
}

/**
 * RFC 4518 §2.4 Prohibit against the frozen Unicode 3.2 repertoire: code points
 * unassigned in 3.2 (RFC 3454 Table A.1), private use, surrogate, non-character,
 * and the replacement character. `\p{Cn}` is avoided because it tracks the
 * running Unicode version rather than 3.2.
 */
function isProhibited(codePoint: number): boolean {
	return (
		inRanges(codePoint, A1_UNASSIGNED_RANGES) ||
		(codePoint >= 0xe000 && codePoint <= 0xf8ff) ||
		(codePoint >= 0xf0000 && codePoint <= 0xffffd) ||
		(codePoint >= 0x100000 && codePoint <= 0x10fffd) ||
		(codePoint >= 0xd800 && codePoint <= 0xdfff) ||
		(codePoint >= 0xfdd0 && codePoint <= 0xfdef) ||
		(codePoint & 0xffff) >= 0xfffe ||
		codePoint === 0xfffd
	);
}

/**
 * RFC 4518 §2.2 Map against the Unicode 3.2 repertoire: delete ignorable code
 * points, fold separators to SPACE, reject any code point prohibited in 3.2
 * before the host NFKC can reinterpret it, and freeze the CJK compatibility
 * ideographs whose NFKC decomposition Unicode 4.0 later corrected. Returns
 * `undefined` when a prohibited code point is present.
 */
function mapAndProhibitSource(value: string): string | undefined {
	let mapped = '';
	for (const ch of value) {
		const codePoint = ch.codePointAt(0);
		if (codePoint === undefined || inRanges(codePoint, MAP_TO_NOTHING)) {
			continue;
		}
		if (inRanges(codePoint, MAP_TO_SPACE)) {
			mapped += ' ';
			continue;
		}
		if (isProhibited(codePoint)) {
			return undefined;
		}
		mapped += NFKC_3_2_CORRECTIONS.get(ch) ?? ch;
	}
	return mapped;
}

/** RFC 3454 Appendix B.2 case fold, applied per code point with identity fallback. */
function caseFold(value: string): string {
	let out = '';
	for (const ch of value) {
		out += B2_CASE_FOLD.get(ch) ?? ch;
	}
	return out;
}

/**
 * RFC 4518 §2.6.1: collapses insignificant SPACE runs. A U+0020 followed by a
 * combining mark is significant (the base of a combining sequence) and stays.
 */
function collapseInsignificantSpaces(value: string): string {
	let collapsed = '';
	for (let index = 0; index < value.length; ) {
		const codePoint = value.codePointAt(index);
		if (codePoint === undefined) {
			break;
		}
		if (codePoint !== 0x20) {
			collapsed += String.fromCodePoint(codePoint);
			index += codePoint > 0xffff ? 2 : 1;
			continue;
		}

		let nextIndex = index + 1;
		while (value.codePointAt(nextIndex) === 0x20) {
			nextIndex += 1;
		}
		const nextCodePoint = value.codePointAt(nextIndex);
		const followedByCombiningMark =
			nextCodePoint !== undefined && inRanges(nextCodePoint, COMBINING_MARK_RANGES);
		if (followedByCombiningMark) {
			// Only the final SPACE in the run is the combining sequence's base.
			// Collapse any preceding, inner insignificant run separately.
			if (nextIndex - index > 1 && collapsed.length > 0) {
				collapsed += ' ';
			}
			collapsed += ' ';
		} else if (collapsed.length > 0 && nextCodePoint !== undefined) {
			collapsed += ' ';
		}
		index = nextIndex;
	}
	return collapsed;
}

/**
 * Prepares a DirectoryString value for RFC 5280 §7.1 comparison through the RFC
 * 4518 Map, Normalize, Prohibit, and Insignificant Space steps against the
 * Unicode 3.2 repertoire. B.2 case folds first, the host NFKC runs once, and
 * the Prohibit set is rechecked on the output. Returns `undefined` when a
 * prohibited code point is present.
 */
export function prepareNameCompareString(value: string): string | undefined {
	const mapped = mapAndProhibitSource(value);
	if (mapped === undefined) {
		return undefined;
	}
	const normalized = caseFold(mapped).normalize('NFKC');
	for (const ch of normalized) {
		const codePoint = ch.codePointAt(0);
		if (codePoint !== undefined && isProhibited(codePoint)) {
			return undefined;
		}
	}
	return collapseInsignificantSpaces(normalized);
}

/** Canonical string for a single RDN: attributes sorted, values prepared. */
function canonicalRdnKey(rdn: ParsedRelativeDistinguishedName): string {
	return rdn.attributes
		.map((attr) => {
			const val = canonicalAttributeValue(attr);
			return `${attr.oid}=${escapeCanonicalDnValue(val)}`;
		})
		.sort()
		.join('+');
}

/** Tag-independent canonical value for one attribute, matching {@linkcode compareNameAttributeValue}. */
function canonicalAttributeValue(attr: ParsedNameAttribute): string {
	if (attr.oid === OIDS.domainComponent && attr.valueTag === 0x16 && isAscii(attr.value)) {
		return `[dc]${prepareNameCompareString(attr.value) ?? attr.value.toLowerCase()}`;
	}
	if (attr.oid === OIDS.emailAddress && attr.valueTag === 0x16 && isAscii(attr.value)) {
		return `[email]${attr.value.toLowerCase()}`;
	}
	if (isDirectoryStringTag(attr.valueTag)) {
		return prepareNameCompareString(attr.value) ?? `[raw:${attr.valueTag}]${attr.value}`;
	}
	return `[${String(attr.valueTag)}]${attr.value}`;
}

function escapeCanonicalDnValue(value: string): string {
	return value
		.replaceAll('\\', '\\\\')
		.replaceAll(',', '\\,')
		.replaceAll('+', '\\+')
		.replaceAll('=', '\\=');
}
