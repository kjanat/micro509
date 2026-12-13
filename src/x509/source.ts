/**
 * Normalize PEM, DER and already-parsed certificate sources.
 *
 * @module
 */

import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import {
	parseCertificateChainPemOrThrow,
	parseCertificateDerOrThrow,
	parseCertificatePemOrThrow,
} from '#micro509/x509/certificate/read';
import type { ExtensionDecoderMap, ParseOptions } from '#micro509/x509/extensions/model';

/** Normalizes a PEM bundle or single DER certificate source into parsed certificates. */
export function parseCertificatesFromSource<
	TMap extends ExtensionDecoderMap = Record<never, never>,
>(source: string | Uint8Array, options?: ParseOptions<TMap>): readonly ParsedCertificate<TMap>[] {
	return typeof source === 'string'
		? parseCertificateChainPemOrThrow(source, options)
		: [parseCertificateDerOrThrow(new Uint8Array(source), options)];
}

/** Normalizes a PEM, DER, or already-parsed certificate source into one parsed certificate. */
export function parseCertificateFromSource<TMap extends ExtensionDecoderMap = Record<never, never>>(
	source: ParsedCertificate<TMap> | string | Uint8Array,
	options?: ParseOptions<TMap>,
): ParsedCertificate<TMap> {
	if (typeof source === 'string') {
		return parseCertificatePemOrThrow(source, options);
	}
	if (hasParsedCertificateShape(source)) {
		return source;
	}
	const derSource: Uint8Array = source;
	return parseCertificateDerOrThrow(new Uint8Array(derSource), options);
}

export function hasParsedCertificateShape<TMap extends ExtensionDecoderMap = Record<never, never>>(
	value: ParsedCertificate<TMap> | Uint8Array,
): value is ParsedCertificate<TMap> {
	return 'subjectPublicKeyInfoDer' in value;
}
