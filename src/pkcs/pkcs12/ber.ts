/**
 * BER context wrappers shared by PFX ContentInfo and SafeBag readers.
 *
 * @module
 */

import type { BerElement } from '#micro509/internal/asn1/ber';
import { berStringContent } from '#micro509/internal/asn1/ber';

/** Reads the OCTET STRING inside a `[0] EXPLICIT` wrapper. */
export function extractContextOctetString(source: Uint8Array, element: BerElement): Uint8Array {
	return berStringContent(source, extractContextChild(element), 0x04);
}

/** Reads the single child element inside a `[0] EXPLICIT` wrapper. */
export function extractContextChild(element: BerElement): BerElement {
	if (element.tag !== 0xa0) {
		throw new Error('Expected [0] EXPLICIT value');
	}
	const child = element.children[0];
	if (element.children.length !== 1 || child === undefined) {
		throw new Error('Expected context-specific wrapper with exactly one value');
	}
	return child;
}
