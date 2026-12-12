/**
 * Read and write the nonce extension shared by OCSP requests and responses.
 *
 * @module
 */

import { childrenOf, requireElement, toHex } from '#micro509/internal/asn1/asn1';
import type { DerElement } from '#micro509/internal/asn1/der';
import {
	DEFAULT_MAX_DER_DEPTH,
	octetString,
	readRootElement,
	sequence,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import { encodeExtension, readExtensionEnvelope } from '#micro509/x509/extensions';

/** Extracts the nonce value (as hex) from an OCSP extensions wrapper, if present. */
export function parseOcspNonceFromExtensions(
	source: Uint8Array,
	element: DerElement,
): string | undefined {
	const extensionsChildren = childrenOf(source, element);
	const extensionsSequence = requireElement(extensionsChildren[0], 'extensions');
	if (extensionsChildren.length !== 1 || extensionsSequence.tag !== 0x30) {
		throw new Error('Malformed OCSP extensions');
	}
	const seenOids = new Set<string>();
	let nonce: string | undefined;
	for (const extension of childrenOf(source, extensionsSequence)) {
		// Only the critical field's tag is checked here. Its value is not interpreted.
		const { oid, value: extnValue } = readExtensionEnvelope(source, extension, 'OCSP extension');
		if (seenOids.has(oid)) {
			throw new Error(`Duplicate OCSP extension OID: ${oid}`);
		}
		seenOids.add(oid);
		if (extnValue.tag !== 0x04) {
			throw new Error('OCSP extension value must use OCTET STRING');
		}
		if (oid !== OIDS.ocspNonce) {
			continue;
		}
		const nonceElement = readRootElement(extnValue.value, { maxDepth: DEFAULT_MAX_DER_DEPTH });
		if (nonceElement.tag !== 0x04) {
			throw new Error('OCSP nonce extension value must use OCTET STRING');
		}
		nonce = toHex(nonceElement.value);
	}
	return nonce;
}

/** The nonce itself is an OCTET STRING inside the extension's extnValue. */
export function encodeOcspNonceExtensions(nonce: Uint8Array): Uint8Array {
	return sequence([encodeExtension(OIDS.ocspNonce, octetString(nonce))]);
}
