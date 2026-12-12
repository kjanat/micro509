/** SubjectPublicKeyInfo framing shared by key import, certificate decoding and key identifiers. @module */

import { requireElement } from '#micro509/internal/asn1/asn1';
import { DECODE_LIMIT_CODES, rethrowDecodeRefusal } from '#micro509/internal/asn1/decode-refusal';
import type { DerElement } from '#micro509/internal/asn1/der';
import { readSequenceChildren } from '#micro509/internal/asn1/der';

/** Retain both encoded elements so each consumer can enforce its own key and padding requirements. */
export function spkiFields(children: readonly DerElement[]): {
	readonly algorithm: DerElement;
	readonly subjectPublicKey: DerElement;
} {
	if (children.length !== 2) {
		throw new Error('SubjectPublicKeyInfo must contain algorithm and subjectPublicKey');
	}
	const algorithm = requireElement(children[0], 'SPKI algorithm');
	if (algorithm.tag !== 0x30) {
		throw new Error('SubjectPublicKeyInfo algorithm must use SEQUENCE');
	}
	return {
		algorithm,
		subjectPublicKey: requireElement(children[1], 'subjectPublicKey BIT STRING'),
	};
}

/** Project the algorithm from an encoded key without importing it or interpreting the parameters. */
export function spkiAlgorithm(der: Uint8Array): DerElement | undefined {
	return readSequenceChildren(der)[0];
}

/**
 * Read the parameter TLV for working keys and caller verifiers. These callers
 * need a view of the second field even when the algorithm is unknown. Malformed
 * sequences have no parameters, while decoding limits still propagate.
 */
export function spkiAlgorithmParametersDer(spkiDer: Uint8Array): Uint8Array | undefined {
	try {
		const algorithm = spkiAlgorithm(spkiDer);
		if (algorithm === undefined) return undefined;
		const algorithmDer = spkiDer.subarray(algorithm.start - algorithm.headerLength, algorithm.end);
		const [, parameters] = readSequenceChildren(algorithmDer);
		return parameters === undefined
			? undefined
			: algorithmDer.subarray(parameters.start - parameters.headerLength, parameters.end);
	} catch (error) {
		rethrowDecodeRefusal(error, DECODE_LIMIT_CODES);
		return undefined;
	}
}

/** Hash and comparison inputs omit the BIT STRING unused-bits octet and retain the original payload. */
export function publicKeyPayload(
	element: DerElement | undefined,
	missingMessage: string,
): Uint8Array {
	if (element?.tag !== 0x03) throw new Error(missingMessage);
	return element.value.slice(1);
}
