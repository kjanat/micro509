/**
 * Recover signed certificate fields from owned copies of the DER before trusting them.
 *
 * @module
 */

import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import { parseCertificateDerOrThrow } from '#micro509/x509/certificate/read';

type NormalizedValidationChain =
	| { readonly ok: true; readonly chain: readonly ParsedCertificate[] }
	| { readonly ok: false; readonly index: number; readonly error: unknown };

export function normalizeValidationChain(
	chain: readonly ParsedCertificate[],
): NormalizedValidationChain {
	const normalized: ParsedCertificate[] = [];
	for (const [index, certificate] of chain.entries()) {
		try {
			normalized.push(reparseCertificateForTrust(certificate));
		} catch (error) {
			return { ok: false, index, error };
		}
	}
	return { ok: true, chain: normalized };
}

export function reparseCertificateForTrust(certificate: ParsedCertificate): ParsedCertificate {
	return parseCertificateDerOrThrow(new Uint8Array(certificate.der));
}
