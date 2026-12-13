/**
 * The X.509 Extension envelope and exact TLVs for signed-data reconstruction.
 *
 * @module
 */

import {
	childrenOf,
	decodeBoolean,
	decodeObjectIdentifier,
	requireElement,
} from '#micro509/internal/asn1/asn1';
import type { DerElement } from '#micro509/internal/asn1/der';
import {
	bool,
	concatBytes,
	objectIdentifier,
	readRootElement,
	readSequenceChildren,
	sequenceParts,
	tlvParts,
} from '#micro509/internal/asn1/der';
import { validateOid } from '#micro509/x509/extensions/errors';

/** Borrowed fields, before applying any profile's tag or criticality rules. */
interface ExtensionFields {
	readonly oid: DerElement;
	readonly flag: DerElement | undefined;
	readonly value: DerElement;
}

/** Split the fields by position. The middle field is absent for a two-field encoding. */
export function readExtensionFields(
	source: Uint8Array,
	extension: DerElement,
	label = 'Extension',
): ExtensionFields {
	const children = childrenOf(source, extension);
	if (children.length < 2 || children.length > 3) throw new Error(`Malformed ${label}`);
	return {
		oid: requireElement(children[0], 'extension OID'),
		flag: children.length === 3 ? children[1] : undefined,
		value: requireElement(children[children.length - 1], 'extension value'),
	};
}

/**
 * CRL and OCSP check the optional tag before the OID. The caller owns duplicate
 * detection, BOOLEAN decoding (only for CRLs) and the OCTET STRING diagnostic.
 */
export function readExtensionEnvelope(
	source: Uint8Array,
	extension: DerElement,
	label: string,
): { readonly oid: string; readonly flag: DerElement | undefined; readonly value: DerElement } {
	const { oid, flag, value } = readExtensionFields(source, extension, label);
	if (flag !== undefined && flag.tag !== 0x01) throw new Error(`Malformed ${label}`);
	return { oid: decodeObjectIdentifier(oid.value), flag, value };
}

/**
 * Certificates and CSRs recognize the optional critical flag by tag. Even a
 * truncated extension ending in a BOOLEAN decodes it before reporting a missing
 * value. Reconstruction also rejects an explicitly encoded DEFAULT FALSE.
 */
export function readExtensionValue(
	{ flag, value }: ExtensionFields,
	omitDefault = false,
): { readonly critical: boolean; readonly value: Uint8Array } {
	const second = flag ?? value;
	const hasFlag = second.tag === 0x01;
	const critical = hasFlag && decodeBoolean(second.value);
	if (omitDefault && hasFlag && !critical) {
		throw new Error('DER omits the default Extension critical flag');
	}
	if (hasFlag && flag === undefined) throw new Error('Missing extension value');
	if (value.tag !== 0x04 || (flag !== undefined && !hasFlag)) {
		throw new Error('Extension value must use OCTET STRING');
	}
	return { critical, value: value.value };
}

/** Check the schema tags and locate complete Extension TLVs for reconstruction. */
export function readRawExtensions(
	bytes: Uint8Array,
): readonly { readonly oid: string; readonly offset: number }[] {
	return readSequenceChildren(bytes).map((element) => {
		if (element.tag !== 0x30) throw new Error('Expected an Extension SEQUENCE');
		const fields = readExtensionFields(bytes, element);
		if (fields.oid.tag !== 0x06) throw new Error('Expected an Extension OID');
		const oid = decodeObjectIdentifier(fields.oid.value);
		readExtensionValue(fields, true);
		return { oid, offset: element.start - element.headerLength };
	});
}

/**
 * Walk the opaque entries of a CT v1 embedded SCT list on explicit request.
 * The extension value contains a second OCTET STRING around a TLS vector.
 * Ordinary certificate parsing continues to treat the extension as opaque.
 */
export function* embeddedSctEntries(valueDer: Uint8Array): Generator<Uint8Array> {
	const inner = readRootElement(valueDer);
	const bytes = inner.value;
	const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	if (inner.tag !== 0x04 || bytes.length <= 2 || view.getUint16(0) !== bytes.length - 2) {
		throw new Error('Malformed embedded SCT list');
	}
	// Validate the full uint16-sized vector before any candidate can fail. The first
	// pass retains no entries, even for a list of many tiny unrelated SCTs.
	function next(offset: number): number {
		if (offset + 2 > bytes.length) throw new Error('Truncated SCT length');
		const length = view.getUint16(offset);
		const end = offset + 2 + length;
		if (length === 0 || end > bytes.length) throw new Error('Invalid SCT length');
		return end;
	}
	let offset = 2;
	while (offset < bytes.length) offset = next(offset);
	offset = 2;
	while (offset < bytes.length) {
		const end = next(offset);
		yield bytes.subarray(offset + 2, end);
		offset = end;
	}
}

/**
 * Encode a single X.509 Extension SEQUENCE (OID + optional critical BOOLEAN + OCTET STRING).
 *
 * @param oid Dotted-decimal extension OID.
 * @param extnValue DER-encoded extension payload.
 * @param critical Whether to mark the extension as critical. Default `false`.
 */
export function encodeExtension(oid: string, extnValue: Uint8Array, critical = false): Uint8Array {
	return concatBytes(encodeExtensionParts(oid, [extnValue], critical));
}

/** Keep the payload in chunks when the enclosing certificate has a byte budget. */
export function encodeExtensionParts(
	oid: string,
	extnValue: readonly Uint8Array[],
	critical = false,
): Uint8Array[] {
	validateOid(oid);
	const fields = [objectIdentifier(oid)];
	if (critical) {
		fields.push(bool(true));
	}
	return sequenceParts([...fields, ...tlvParts(0x04, extnValue)]);
}
