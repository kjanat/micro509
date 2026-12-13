/**
 * User-defined projections over parsed extension values.
 *
 * @module
 */

import type {
	DecodedExtensionMap,
	DecodedExtensionValue,
	ExtensionDecoder,
	ExtensionDecoderMap,
	ParsedExtension,
	ParseOptions,
} from '#micro509/x509/extensions/model';

/**
 * Identity helper that narrows the type of a custom {@linkcode ExtensionDecoder} literal.
 *
 * @param decoder Decoder definition to return unchanged.
 * @returns The same decoder, properly typed.
 */
export function defineExtensionDecoder<TValue>(
	decoder: ExtensionDecoder<TValue>,
): ExtensionDecoder<TValue> {
	return decoder;
}

/**
 * Identity helper that narrows the type of a custom {@linkcode ExtensionDecoderMap} literal.
 *
 * @param decoderMap Map of named decoders to return unchanged.
 * @returns The same map, properly typed.
 */
export function defineExtensionDecoderMap<TMap extends ExtensionDecoderMap>(
	decoderMap: TMap,
): TMap {
	return decoderMap;
}

export interface ParsedCustomExtensions<TMap extends ExtensionDecoderMap> {
	readonly decodedExtensions?: readonly DecodedExtensionValue<unknown>[];
	readonly decodedExtensionMap?: DecodedExtensionMap<TMap>;
}

/** Run the caller’s projections over the copied extension list. */
export function parseCustomExtensions<TMap extends ExtensionDecoderMap>(
	extensions: readonly ParsedExtension[],
	options: ParseOptions<TMap> | undefined,
): ParsedCustomExtensions<TMap> {
	try {
		return {
			...(options?.decoders === undefined
				? {}
				: { decodedExtensions: decodeExtensions(extensions, options.decoders) }),
			...(options?.decoderMap === undefined
				? {}
				: { decodedExtensionMap: decodeExtensionMap(extensions, options.decoderMap) }),
		};
	} catch (error) {
		// Decoder input comes from the certificate or CSR. Normalize native errors
		// before the Result boundary decides whether an exception is an invariant.
		throw new Error(error instanceof Error ? error.message : 'Custom extension decoder failed', {
			cause: error,
		});
	}
}

/**
 * Find a raw extension by OID within a parsed extension list.
 *
 * @param extensions Extension list from a {@linkcode ParsedCertificate} or CSR.
 * @param oid Dotted-decimal OID to look up.
 * @returns The matching extension, or `undefined` if not present.
 */
export function findExtension(
	extensions: readonly ParsedExtension[],
	oid: string,
): ParsedExtension | undefined {
	return extensions.find((extension) => extension.oid === oid);
}

/**
 * Decode a single extension using a custom {@linkcode ExtensionDecoder}.
 *
 * @param extensions Extension list to search.
 * @param decoder Decoder whose OID will be matched.
 * @returns The decoded value, or `undefined` if the extension is absent.
 */
export function decodeExtension<TValue>(
	extensions: readonly ParsedExtension[],
	decoder: ExtensionDecoder<TValue>,
): TValue | undefined {
	const extension = findExtension(extensions, decoder.oid);
	if (extension === undefined) {
		return undefined;
	}
	return decoder.decode(extension);
}

/**
 * Decode all matching extensions using an array of {@linkcode ExtensionDecoder}s.
 *
 * @param extensions Extension list to search.
 * @param decoders Decoders to apply. Only matching OIDs produce output.
 */
export function decodeExtensions(
	extensions: readonly ParsedExtension[],
	decoders: readonly ExtensionDecoder<unknown>[],
): readonly DecodedExtensionValue<unknown>[] {
	const decoded: DecodedExtensionValue<unknown>[] = [];
	for (const decoder of decoders) {
		const extension = findExtension(extensions, decoder.oid);
		if (extension === undefined) {
			continue;
		}
		decoded.push({
			oid: extension.oid,
			critical: extension.critical,
			value: decoder.decode(extension),
		});
	}
	return decoded;
}

/**
 * Decode all matching extensions using a named {@linkcode ExtensionDecoderMap}.
 *
 * @param extensions Extension list to search.
 * @param decoderMap Named decoders. Results are keyed by the same map keys.
 */
export function decodeExtensionMap<TMap extends ExtensionDecoderMap>(
	extensions: readonly ParsedExtension[],
	decoderMap: TMap,
): DecodedExtensionMap<TMap> {
	let decoded: DecodedExtensionMap<TMap> = {};
	for (const key in decoderMap) {
		const decoder = decoderMap[key];
		if (decoder === undefined) {
			continue;
		}
		const extension = findExtension(extensions, decoder.oid);
		if (extension === undefined) {
			continue;
		}
		decoded = {
			...decoded,
			[key]: {
				oid: extension.oid,
				critical: extension.critical,
				value: decoder.decode(extension),
			},
		};
	}
	return decoded;
}
