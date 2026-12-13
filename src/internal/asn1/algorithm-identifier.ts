/** AlgorithmIdentifier structure, independent of algorithm support and parameter policy. @module */

import { childrenOf, decodeObjectIdentifier, requireElement } from '#micro509/internal/asn1/asn1';
import type { DerElement } from '#micro509/internal/asn1/der';

/** The second field stays encoded so absence, NULL and arbitrary parameters remain distinguishable. */
export interface AlgorithmIdentifierFields {
	readonly oid: string;
	readonly parameters: DerElement | undefined;
}

/** Read the fields after the enclosing protocol has applied its own framing checks. */
export function decodeAlgorithmFields(
	children: readonly DerElement[],
	oidLabel: string,
): AlgorithmIdentifierFields {
	const algorithm = requireElement(children[0], oidLabel);
	return { oid: decodeObjectIdentifier(algorithm.value), parameters: children[1] };
}

/** Validate a framed AlgorithmIdentifier body, retaining the caller's offsets and diagnostic label. */
export function algorithmIdentifierFields(
	children: readonly DerElement[],
	label?: string,
): AlgorithmIdentifierFields {
	if (children.length === 0 || children.length > 2) {
		throw new Error(`Malformed ${label ?? 'AlgorithmIdentifier'}`);
	}
	if (children[0]?.tag !== 0x06) {
		throw new Error(
			label === undefined
				? 'AlgorithmIdentifier algorithm must use OBJECT IDENTIFIER'
				: `Malformed ${label}`,
		);
	}
	return decodeAlgorithmFields(children, 'algorithm OID');
}

/** Read a tagged sequence without applying algorithm-specific parameter rules. */
export function readAlgorithmIdentifier(
	source: Uint8Array,
	element: DerElement,
): AlgorithmIdentifierFields {
	if (element.tag !== 0x30) throw new Error('AlgorithmIdentifier must use SEQUENCE');
	return algorithmIdentifierFields(childrenOf(source, element));
}

/** Preserve the full parameter TLV for signature comparison and verification. */
export function encodedAlgorithmIdentifier(
	source: Uint8Array,
	{ oid, parameters }: AlgorithmIdentifierFields,
): { readonly oid: string; readonly parametersDer?: Uint8Array } {
	return parameters === undefined
		? { oid }
		: {
				oid,
				parametersDer: source.slice(parameters.start - parameters.headerLength, parameters.end),
			};
}
