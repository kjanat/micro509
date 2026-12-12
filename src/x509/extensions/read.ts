/**
 * Read a sequence of extensions, retaining raw values alongside recognized fields.
 *
 * @module
 */

import { childrenOf, decodeObjectIdentifier, toHex } from '#micro509/internal/asn1/asn1';
import type { DerElement } from '#micro509/internal/asn1/der';
import { readExtensionFields, readExtensionValue } from '#micro509/x509/extensions';
import type { ParsedCustomExtensions } from '#micro509/x509/extensions/custom';
import { parseCustomExtensions } from '#micro509/x509/extensions/custom';
import type {
	ExtensionDecoderMap,
	ExtensionRegistryContext,
	KnownParsedExtensionAccumulator,
	MutableKnownParsedExtensionAccumulator,
	ParsedExtension,
	ParseOptions,
} from '#micro509/x509/extensions/model';
import { getExtensionDefinition } from '#micro509/x509/extensions/registry';

/** Aggregate of raw + decoded extensions produced during certificate/CSR parsing. */
export interface ParsedExtensions extends KnownParsedExtensionAccumulator {
	/** Every extension as a raw {@linkcode ParsedExtension}, in wire order. */
	readonly all: readonly ParsedExtension[];
}

/** Walk a SEQUENCE OF Extension and decode each one, populating known-extension slots. */
export function parseExtensionSequence(
	source: Uint8Array,
	sequenceElement: DerElement,
	context: ExtensionRegistryContext,
): ParsedExtensions {
	const parsed: ParsedExtension[] = [];
	const knownParsed: MutableKnownParsedExtensionAccumulator = {};
	const seenOids = new Set<string>();

	for (const extension of childrenOf(source, sequenceElement)) {
		const fields = readExtensionFields(source, extension);
		const oid = decodeObjectIdentifier(fields.oid.value);
		if (seenOids.has(oid)) throw new Error(`Duplicate extension OID: ${oid}`);
		seenOids.add(oid);
		const { critical, value } = readExtensionValue(fields);
		parsed.push({
			oid,
			critical,
			valueDer: new Uint8Array(value),
			valueHex: toHex(value),
		});
		const definition = getExtensionDefinition(oid);
		if (definition?.contexts.includes(context)) {
			definition.decodeAndApply(knownParsed, value);
		}
	}

	return {
		all: parsed,
		...knownParsed,
	};
}

/**
 * Present only fields populated by definitions admitted in this context, in
 * stable order independent of the extension sequence. Run custom decoders only
 * after the enclosing certificate or request has checked its algorithms.
 */
export function projectExtensionFields<TMap extends ExtensionDecoderMap>(
	parsedExtensions: ParsedExtensions,
	options: ParseOptions<TMap> | undefined,
): KnownParsedExtensionAccumulator & ParsedCustomExtensions<TMap> {
	const customExtensions = parseCustomExtensions(parsedExtensions.all, options);
	return {
		...(parsedExtensions.basicConstraints !== undefined
			? { basicConstraints: parsedExtensions.basicConstraints }
			: {}),
		...(parsedExtensions.keyUsage !== undefined ? { keyUsage: parsedExtensions.keyUsage } : {}),
		...(parsedExtensions.extendedKeyUsage !== undefined
			? { extendedKeyUsage: parsedExtensions.extendedKeyUsage }
			: {}),
		...(parsedExtensions.subjectAltNames !== undefined
			? { subjectAltNames: parsedExtensions.subjectAltNames }
			: {}),
		...(parsedExtensions.issuerAltNames !== undefined
			? { issuerAltNames: parsedExtensions.issuerAltNames }
			: {}),
		...(parsedExtensions.nameConstraints !== undefined
			? { nameConstraints: parsedExtensions.nameConstraints }
			: {}),
		...(parsedExtensions.certificatePolicies !== undefined
			? { certificatePolicies: parsedExtensions.certificatePolicies }
			: {}),
		...(parsedExtensions.policyMappings !== undefined
			? { policyMappings: parsedExtensions.policyMappings }
			: {}),
		...(parsedExtensions.policyConstraints !== undefined
			? { policyConstraints: parsedExtensions.policyConstraints }
			: {}),
		...(parsedExtensions.inhibitAnyPolicy !== undefined
			? { inhibitAnyPolicy: parsedExtensions.inhibitAnyPolicy }
			: {}),
		...(parsedExtensions.authorityInfoAccess === undefined
			? {}
			: { authorityInfoAccess: parsedExtensions.authorityInfoAccess }),
		...(parsedExtensions.crlDistributionPoints === undefined
			? {}
			: { crlDistributionPoints: parsedExtensions.crlDistributionPoints }),
		...(parsedExtensions.noRevAvail === true ? { noRevAvail: true } : {}),
		...customExtensions,
		...(parsedExtensions.subjectKeyIdentifier !== undefined
			? { subjectKeyIdentifier: parsedExtensions.subjectKeyIdentifier }
			: {}),
		...(parsedExtensions.authorityKeyIdentifier !== undefined
			? { authorityKeyIdentifier: parsedExtensions.authorityKeyIdentifier }
			: {}),
	};
}
