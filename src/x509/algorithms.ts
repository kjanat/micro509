/**
 * AlgorithmIdentifier and public key fields shared by certificates and CSRs.
 *
 * @module
 */

import {
	encodedAlgorithmIdentifier,
	readAlgorithmIdentifier,
} from '#micro509/internal/asn1/algorithm-identifier';
import {
	childrenOf,
	decodeObjectIdentifier,
	extractBitStringValue,
} from '#micro509/internal/asn1/asn1';
import type { DerElement } from '#micro509/internal/asn1/der';
import { spkiFields } from '#micro509/internal/asn1/spki';

/** Extract the algorithm identifier from a SubjectPublicKeyInfo SEQUENCE. */
export function parseSubjectPublicKeyInfo(
	source: Uint8Array,
	element: DerElement,
): ParsedAlgorithmIdentifier {
	if (element.tag !== 0x30) {
		throw new Error('SubjectPublicKeyInfo must use SEQUENCE');
	}
	const { algorithm: identifier, subjectPublicKey } = spkiFields(childrenOf(source, element));
	const algorithm = parseAlgorithmIdentifier(source, identifier);
	extractBitStringValue(subjectPublicKey);
	return algorithm;
}

/** Decoded AlgorithmIdentifier: OID plus optional DER parameters. */
export interface ParsedAlgorithmIdentifier {
	/** Dotted-decimal algorithm OID. */
	readonly oid: string;
	/** Full DER of the parameters element, when present. */
	readonly parametersDer?: Uint8Array;
	/** Decoded OID when the parameters element is itself an OID (e.g. named curves). */
	readonly parametersOid?: string;
}

/** Decode an AlgorithmIdentifier SEQUENCE (OID + optional parameters). */
export function parseAlgorithmIdentifier(
	source: Uint8Array,
	element: DerElement,
): ParsedAlgorithmIdentifier {
	const fields = readAlgorithmIdentifier(source, element);
	const encoded = encodedAlgorithmIdentifier(source, fields);
	return fields.parameters?.tag === 0x06
		? { ...encoded, parametersOid: decodeObjectIdentifier(fields.parameters.value) }
		: encoded;
}
