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
	byteLength,
	concatBytes,
	readSequenceChildren,
	sequenceParts,
	tlvParts,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import { optionalBytesEqual } from '#micro509/internal/shared/bytes';
import type { DecodeFailureCode, ErrorResult, Micro509Error } from '#micro509/result/result';
import { failureResult, rethrowIfInvariant, successResult } from '#micro509/result/result';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import { parseCertificateDerOrThrow } from '#micro509/x509/certificate/read';
import {
	embeddedSctEntries,
	encodeExtensionParts,
	readRawExtensions,
} from '#micro509/x509/extensions';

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
	/** Encoded input and candidate sizes, including rejected reconstructions. Not a heap limit. Default 1 MiB. */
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
	const extensions = readRawExtensions(container.value);
	const firstOffset = requireElement(extensions[0], 'first extension').offset;
	const sctOffset = requireElement(extensions.at(-1), 'final SCT extension').offset;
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
		minimumCommon: extensions.slice(0, -1).findLastIndex((ext) => forbidden.has(ext.oid)) + 1,
		// The final SCT offset is also the split point when all other extensions are shared.
		extensions,
		firstOffset,
		sctOffset,
		extensionDer: container.value,
		scts: final.valueDer,
	};
}

type Outer = NonNullable<ReturnType<typeof outerFields>>;

function alternateParts(
	outer: Outer,
	info: Uint8Array,
	forbidden: ReadonlySet<string>,
): Uint8Array[] | undefined {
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
	const split = outer.extensions[common]?.offset;
	if (common < outer.minimumCommon || split === undefined) return undefined;
	const added = readRawExtensions(raw(info, extensions));
	if (added.some((ext) => forbidden.has(ext.oid))) return undefined;

	// §§4.3, 5.1. Bind the replaced fields, excluding the SCT list itself.
	const shared = outer.extensionDer.subarray(outer.firstOffset, split);
	const replaced = outer.extensionDer.subarray(split, outer.sctOffset);
	const binding = sequenceParts([
		...outer.issuerFields,
		raw(info, count),
		...sequenceParts([replaced]),
	]);
	const final = encodeExtensionParts(OIDS.outerCertificateBinding, binding);
	const alternateExtensions = sequenceParts([shared, extensions.value, ...final]);
	const signatureAlgorithm = raw(info, algorithm);
	const tbs = sequenceParts([
		outer.version,
		raw(info, serial),
		signatureAlgorithm,
		raw(info, issuer),
		...outer.shared,
		...tlvParts(0xa3, alternateExtensions), // [3] EXPLICIT Extensions
	]);
	return sequenceParts([...tbs, signatureAlgorithm, raw(info, signature)]);
}

/** Internal DER extraction with a single assembly step after budget admission. */
export function extractFowlCandidates(
	der: Uint8Array,
	maxCandidates: number,
	maxBytes: number,
	forbidden: ReadonlySet<string>,
	assemble: typeof concatBytes,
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
			const parts = alternateParts(outer, entry.subarray(4), forbidden);
			if (!parts) continue;
			// Charge the exact wire size before allocating, even if parsing later rejects it.
			remaining -= byteLength(parts);
			if (remaining < 0) {
				throwDecodeRefusal('limit_exceeded', 'FOWL extraction exceeds the byte limit');
			}
			candidates.push(parseCertificateDerOrThrow(assemble(parts)));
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
 * The received DER must pass ordinary certificate parsing, including known extensions.
 * A missing or non-final SCT list yields no candidates. For an eligible outer certificate,
 * malformed list framing takes precedence over candidate errors. An individually malformed or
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
		return successResult(
			extractFowlCandidates(der, maxCandidates, maxBytes, forbidden, concatBytes),
		);
	} catch (error) {
		rethrowIfInvariant(error);
		return decodeFailureResult(error, DECODE_REFUSAL_CODES, 'Malformed FOWL input');
	}
}
