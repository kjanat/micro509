import type { DerElement } from '#micro509/internal/asn1/der';
import {
	bool,
	objectIdentifier,
	octetString,
	readElement,
	readSequenceChildren,
	sequence,
} from '#micro509/internal/asn1/der';

export function childrenOf(
	source: Uint8Array,
	parent: { readonly start: number; readonly end: number },
): ReturnType<typeof readElement>[] {
	const children: ReturnType<typeof readElement>[] = [];
	let offset = parent.start;
	while (offset < parent.end) {
		const child = readElement(source, offset);
		children.push(child);
		offset = child.end;
	}
	return children;
}

export function decodeObjectIdentifier(bytes: Uint8Array): string {
	const first = bytes[0];
	if (first === undefined) {
		throw new Error('OID is empty');
	}
	const values = [Math.floor(first / 40), first % 40];
	let current = 0;
	for (let index = 1; index < bytes.length; index += 1) {
		const next = bytes[index];
		if (next === undefined) {
			throw new Error('Malformed OID');
		}
		current = (current << 7) | (next & 0x7f);
		if ((next & 0x80) === 0) {
			values.push(current);
			current = 0;
		}
	}
	return values.join('.');
}

export function hexToBytes(value: string): Uint8Array {
	const normalized = value.length % 2 === 0 ? value : `0${value}`;
	const bytes: number[] = [];
	for (let index = 0; index < normalized.length; index += 2) {
		bytes.push(Number.parseInt(normalized.slice(index, index + 2), 16));
	}
	return Uint8Array.from(bytes);
}

export function hasExtensionOid(certificateDer: Uint8Array, oid: string): boolean {
	const top = childrenOf(certificateDer, readElement(certificateDer));
	const tbsCertificate = top[0];
	if (tbsCertificate === undefined) {
		throw new Error('Missing TBSCertificate');
	}
	const tbsChildren = childrenOf(certificateDer, tbsCertificate);
	const extensions = tbsChildren.find((child) => child.tag === 0xa3);
	if (extensions === undefined) {
		return false;
	}
	const extensionSequence = childrenOf(certificateDer, extensions)[0];
	if (extensionSequence === undefined) {
		return false;
	}
	for (const extension of childrenOf(certificateDer, extensionSequence)) {
		const oidElement = childrenOf(certificateDer, extension)[0];
		if (oidElement !== undefined && decodeObjectIdentifier(oidElement.value) === oid) {
			return true;
		}
	}
	return false;
}

export function sliceElement(
	source: Uint8Array,
	element: { readonly start: number; readonly end: number; readonly headerLength: number },
): Uint8Array {
	return source.slice(element.start - element.headerLength, element.end);
}

/** The `index`-th child of a SEQUENCE, as its own DER element. */
export function fieldAt(der: Uint8Array, index: number): DerElement {
	const child = readSequenceChildren(der)[index];
	if (child === undefined) {
		throw new Error(`no child at index ${index}`);
	}
	return child;
}

/** The `index`-th child of a SEQUENCE, as its own encoding. */
export function childAt(der: Uint8Array, index: number): Uint8Array {
	return sliceElement(der, fieldAt(der, index));
}

/** The children of a constructed element, whatever its tag, as their own encodings. */
export function constructedChildren(der: Uint8Array): Uint8Array[] {
	const asSequence = new Uint8Array(der);
	asSequence[0] = 0x30;
	return readSequenceChildren(asSequence).map((child) => sliceElement(asSequence, child));
}

/** The same SEQUENCE, with the third child replaced by `signatureValue`. */
export function withSignatureValue(der: Uint8Array, signatureValue: Uint8Array): Uint8Array {
	return sequence(
		readSequenceChildren(der).map((child, index) =>
			index === 2 ? signatureValue : sliceElement(der, child),
		),
	);
}

/** The same SEQUENCE, with the AlgorithmIdentifier child at `index` naming `oid`. */
export function withAlgorithmOid(der: Uint8Array, index: number, oid: string): Uint8Array {
	return sequence(
		readSequenceChildren(der).map((child, at) =>
			at === index ? sequence([objectIdentifier(oid)]) : sliceElement(der, child),
		),
	);
}

/** An octet string read as the little-endian integer RFC 8032 §5.1.2 encodes. */
export function littleEndianInteger(bytes: Uint8Array): bigint {
	let value = 0n;
	for (let index = bytes.length - 1; index >= 0; index -= 1) {
		value = (value << 8n) | BigInt(bytes[index] ?? 0);
	}
	return value;
}

export function encodeExtension(oid: string, value: Uint8Array, critical = false): Uint8Array {
	return sequence([objectIdentifier(oid), ...(critical ? [bool(true)] : []), octetString(value)]);
}
