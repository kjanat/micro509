/**
 * Decode certificate sources for operations that require the original signed fields.
 *
 * @module
 */

import type { RevocationCertificateSource } from '#micro509/revocation/model';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import { parseCertificateDerOrThrow } from '#micro509/x509/certificate/read';
import { hasParsedCertificateShape, parseCertificateFromSource } from '#micro509/x509/source';

/** Reparse a supplied certificate's DER before relying on its signed fields. */
export function normalizeCertificate(certificate: RevocationCertificateSource): ParsedCertificate {
	return typeof certificate !== 'string' && hasParsedCertificateShape(certificate)
		? parseCertificateDerOrThrow(new Uint8Array(certificate.der))
		: parseCertificateFromSource(certificate);
}
