/**
 * Opt-in FOWL extraction, pinned to draft-davidben-lamps-turducken-certs-03.
 * The two draft identifiers and the reconstruction rules may change together.
 *
 * @module
 */

import {
	canonicalizeOid,
	checkStrictDer,
	childrenOf,
	decodeNonNegativeIntegerNumber,
	decodeObjectIdentifier,
	requireElement,
} from '#micro509/internal/asn1/asn1';
import {
	DECODE_REFUSAL_CODES,
	decodeFailureResult,
	rethrowDecodeRefusal,
	throwDecodeRefusal,
} from '#micro509/internal/asn1/decode-refusal';
import type { DerElement } from '#micro509/internal/asn1/der';
import {
	explicitContext,
	optionalBytesEqual,
	readSequenceChildren,
	sequence,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import type { DecodeFailureCode, ErrorResult, Micro509Error } from '#micro509/result/result';
import { failureResult, rethrowIfInvariant, successResult } from '#micro509/result/result';
import { embeddedSctEntries, encodeExtension } from '#micro509/x509/extensions';
import type { ParsedCertificate } from '#micro509/x509/parse';
import { parseCertificateDerOrThrow } from '#micro509/x509/parse';

// Draft §4.2.1. This value identifies this wire format, not arbitrary SCTs.
const ALTERNATE_ISSUER_INFO = 0x3ea8;

/** Issuer-specific extensions excluded by default on both sides of the binding (§§4.1, 5.2). */
export const FOWL_FORBIDDEN_ISSUER_EXTENSION_OIDS: readonly string[] = Object.freeze([
	OIDS.subjectKeyIdentifier,
	OIDS.keyUsage,
	OIDS.subjectAltName,
	OIDS.subjectDirectoryAttributes,
	OIDS.basicConstraints,
	OIDS.nameConstraints,
	OIDS.extendedKeyUsage,
	OIDS.subjectInfoAccess,
	OIDS.cabfOrganizationIdentifier,
]);

/** Local work limits and issuer-extension policy for a single extraction. */
export interface ExtractAlternateCertificatesOptions {
	/** Maximum matching SCTs to attempt, including malformed candidates. Default 8. */
	readonly maxCandidates?: number;
	/** Total DER bytes for the input and all reconstructed certificates, including rejected ones. Default 1 MiB. */
	readonly maxBytes?: number;
	/**
	 * Replaces {@linkcode FOWL_FORBIDDEN_ISSUER_EXTENSION_OIDS}. Spread that list to
	 * add local restrictions. Only relax it if all subsequent authorization decisions
	 * use the independently validated target (§§5.2–5.3).
	 */
	readonly forbiddenIssuerExtensionOids?: readonly string[];
}

/** Certificate decoding failures, shared work limits or invalid extraction options. */
export type ExtractAlternateCertificatesErrorCode = DecodeFailureCode | 'invalid_options';

/** In-order, unverified candidates or a failure of the outer input, framing, options or budget. */
export type ExtractAlternateCertificatesResult =
	| { readonly ok: true; readonly value: readonly ParsedCertificate[] }
	| ErrorResult<
			ExtractAlternateCertificatesErrorCode,
			Record<never, never>,
			Micro509Error<ExtractAlternateCertificatesErrorCode>
	  >;

function raw(bytes: Uint8Array, element: DerElement): Uint8Array {
	return bytes.subarray(element.start - element.headerLength, element.end);
}

function requireStrictDer(bytes: Uint8Array): void {
	const verdict = checkStrictDer(bytes);
	if (verdict === 'unsupported') {
		throwDecodeRefusal('unsupported', 'FOWL input uses an encoding micro509 cannot validate');
	}
	if (verdict === 'malformed') throw new Error('Malformed DER in FOWL input');
}

/** Keep each Extension's original TLV, including unrecognized critical extensions. */
function extensionFields(bytes: Uint8Array) {
	return readSequenceChildren(bytes).map((element) => {
		if (element.tag !== 0x30) throw new Error('Expected an Extension SEQUENCE');
		const fields = childrenOf(bytes, element);
		const [oid, critical] = fields;
		if (oid?.tag !== 0x06 || fields.at(-1)?.tag !== 0x04) {
			throw new Error('Malformed Extension');
		}
		// DER omits the DEFAULT FALSE. An explicit flag must be TRUE.
		if (
			fields.length !== 2 &&
			(fields.length !== 3 || critical?.tag !== 0x01 || critical.value[0] !== 0xff)
		) {
			throw new Error('Malformed Extension critical flag');
		}
		return { oid: decodeObjectIdentifier(oid.value), der: raw(bytes, element) };
	});
}

/** The ordinary parser has checked the certificate. Read exact TLVs for the draft's splice. */
function outerFields(outer: ParsedCertificate, forbidden: ReadonlySet<string>) {
	const final = outer.extensions.at(-1);
	if (outer.version !== 3 || final?.oid !== OIDS.embeddedSctCtV1) return undefined;
	const { der } = outer;
	const [tbs, algorithm] = readSequenceChildren(der);
	if (tbs?.tag !== 0x30 || !algorithm) {
		throw new Error('Malformed outer certificate');
	}
	requireStrictDer(der);
	const fields = childrenOf(der, tbs);
	// A v3 TBSCertificate ending in [3] has exactly eight fields without unique IDs.
	if (fields.length !== 8) return undefined;
	const container = requireElement(fields[7], 'extensions');
	const extensions = extensionFields(container.value).slice(0, -1);
	const [version, serial, signature, issuer, validity, subject, spki] = fields.map((field) =>
		raw(der, field),
	);
	if (!optionalBytesEqual(signature, raw(der, algorithm))) return undefined;
	return {
		version: requireElement(version, 'version'),
		issuerFields: [
			requireElement(serial, 'serial'),
			requireElement(signature, 'signature'),
			requireElement(issuer, 'issuer'),
		],
		shared: [
			requireElement(validity, 'validity'),
			requireElement(subject, 'subject'),
			requireElement(spki, 'SPKI'),
		],
		// Every forbidden outer extension must be part of the shared prefix.
		// Compute the cutoff once, including for inputs with many unusable candidates.
		minimumCommon: extensions.findLastIndex((ext) => forbidden.has(ext.oid)) + 1,
		extensions: extensions.map((ext) => ext.der),
		scts: final.valueDer,
	};
}

type Outer = NonNullable<ReturnType<typeof outerFields>>;

function reconstruct(
	outer: Outer,
	info: Uint8Array,
	forbidden: ReadonlySet<string>,
): Uint8Array | undefined {
	const fields = readSequenceChildren(info);
	const [serial, algorithm, issuer, count, extensions, signature] = fields;
	if (
		fields.length !== 6 ||
		serial?.tag !== 0x02 ||
		algorithm?.tag !== 0x30 ||
		issuer?.tag !== 0x30 ||
		count?.tag !== 0x02 ||
		extensions?.tag !== 0x30 ||
		signature?.tag !== 0x03
	) {
		return undefined;
	}
	requireStrictDer(info);
	const common = decodeNonNegativeIntegerNumber(count.value);
	// The final SCT extension was already removed. All remaining extensions may be shared.
	if (common < outer.minimumCommon || common > outer.extensions.length) return undefined;
	const added = extensionFields(raw(info, extensions));
	if (added.some((ext) => forbidden.has(ext.oid))) return undefined;

	// §§4.3, 5.1. Bind the replaced fields, excluding the SCT list itself.
	const binding = sequence([
		...outer.issuerFields,
		raw(info, count),
		sequence(outer.extensions.slice(common)),
	]);
	const final = encodeExtension(OIDS.outerCertificateBinding, binding);
	const alternateExtensions = sequence([
		...outer.extensions.slice(0, common),
		...added.map((ext) => ext.der),
		final,
	]);
	const signatureAlgorithm = raw(info, algorithm);
	const tbs = sequence([
		outer.version,
		raw(info, serial),
		signatureAlgorithm,
		raw(info, issuer),
		...outer.shared,
		explicitContext(3, alternateExtensions),
	]);
	return sequence([tbs, signatureAlgorithm, raw(info, signature)]);
}

function extract(
	der: Uint8Array,
	maxCandidates: number,
	maxBytes: number,
	forbidden: ReadonlySet<string>,
): ParsedCertificate[] {
	let remaining = maxBytes - der.length;
	if (remaining < 0) {
		throwDecodeRefusal('limit_exceeded', 'Outer certificate exceeds the FOWL byte limit');
	}
	const outer = outerFields(parseCertificateDerOrThrow(der), forbidden);
	if (!outer) return [];
	const candidates: ParsedCertificate[] = [];
	let attempted = 0;
	for (const entry of embeddedSctEntries(outer.scts)) {
		const view = new DataView(entry.buffer, entry.byteOffset, entry.byteLength);
		if (entry.length < 2 || view.getUint16(0) !== ALTERNATE_ISSUER_INFO) continue;
		attempted++;
		if (attempted > maxCandidates) {
			throwDecodeRefusal('limit_exceeded', 'Too many FOWL candidates');
		}
		if (entry.length <= 4 || view.getUint16(2) !== entry.length - 4) continue;
		try {
			const alternate = reconstruct(outer, entry.subarray(4), forbidden);
			if (!alternate) continue;
			remaining -= alternate.length;
			if (remaining < 0) {
				throwDecodeRefusal('limit_exceeded', 'FOWL extraction exceeds the byte limit');
			}
			candidates.push(parseCertificateDerOrThrow(alternate));
		} catch (error) {
			// A malformed candidate has its own length. Continue at the next SCT, but
			// never turn an implementation limit or unsupported decode into success.
			rethrowIfInvariant(error);
			rethrowDecodeRefusal(error, DECODE_REFUSAL_CODES);
		}
	}
	return candidates;
}

/**
 * Reconstruct unverified alternate certificates from a DER or parsed outer certificate.
 * Experimental, pinned to [FOWL draft 03](https://www.ietf.org/archive/id/draft-davidben-lamps-turducken-certs-03.html#section-5).
 *
 * Only the received DER is authoritative. A missing or non-final SCT list yields no
 * candidates. Malformed list framing fails the call. An individually malformed or
 * policy-forbidden entry is skipped. Limits and unsupported encodings fail the
 * whole call without partial output, even when encountered in a forbidden entry.
 *
 * No signature, trust, time or revocation checks are made. Validate each target
 * independently. Keep the received DER separately for transport bindings.
 */
export function extractAlternateCertificates(
	source: ParsedCertificate | Uint8Array,
	options: ExtractAlternateCertificatesOptions = {},
): ExtractAlternateCertificatesResult {
	if (typeof options !== 'object' || options === null || Array.isArray(options)) {
		return failureResult('invalid_options', 'Expected FOWL extraction options');
	}
	const {
		maxCandidates = 8,
		maxBytes = 1_048_576,
		forbiddenIssuerExtensionOids = FOWL_FORBIDDEN_ISSUER_EXTENSION_OIDS,
	} = options;
	if (
		!Number.isSafeInteger(maxCandidates) ||
		maxCandidates < 0 ||
		!Number.isSafeInteger(maxBytes) ||
		maxBytes < 1 ||
		!Array.isArray(forbiddenIssuerExtensionOids)
	) {
		return failureResult('invalid_options', 'Invalid FOWL limits or issuer extension policy');
	}
	const forbidden = new Set<string>();
	try {
		for (const oid of forbiddenIssuerExtensionOids) {
			forbidden.add(canonicalizeOid(oid));
		}
	} catch {
		return failureResult('invalid_options', 'Invalid issuer extension OID');
	}
	try {
		const der = source instanceof Uint8Array ? source : source?.der;
		if (!(der instanceof Uint8Array)) {
			return failureResult('malformed', 'Expected an outer certificate with DER bytes');
		}
		return successResult(extract(der, maxCandidates, maxBytes, forbidden));
	} catch (error) {
		rethrowIfInvariant(error);
		return decodeFailureResult(error, DECODE_REFUSAL_CODES, 'Malformed FOWL input');
	}
}
