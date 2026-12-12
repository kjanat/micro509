/**
 * Identify noRevAvail and OCSP no-check exemptions in a certificate's signed fields.
 *
 * @module
 */

import { OIDS } from '#micro509/internal/asn1/oids';
import type { RevocationSkipReason } from '#micro509/revocation/model';
import type { OcspCertificateSource } from '#micro509/revocation/ocsp/model';
import { normalizeCertificate } from '#micro509/revocation/source';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import { parseCertificateDer } from '#micro509/x509/certificate/read';

/**
 * Reports whether a certificate carries the `id-pkix-ocsp-nocheck` extension
 * (RFC 6960 §4.2.2.2.1) — the CA's assertion that relying parties may trust
 * this OCSP responder certificate for its lifetime without revocation checks.
 * An extension whose value is not the NULL that §4.2.2.2.1 requires does not count.
 */
export function hasOcspNoCheckExtension(certificate: OcspCertificateSource): boolean {
	return carriesOcspNoCheck(normalizeCertificate(certificate));
}

/** The RFC 9608 §4 exemption a certificate parsed from its signed DER carries. */
export function revocationSkipReasonOf(
	certificate: ParsedCertificate,
): RevocationSkipReason | undefined {
	if (certificate.noRevAvail === true) return 'no_rev_avail';
	return carriesOcspNoCheck(certificate) ? 'ocsp_nocheck' : undefined;
}

/** Whether a parsed certificate carries `id-pkix-ocsp-nocheck` with its NULL value. */
function carriesOcspNoCheck(certificate: ParsedCertificate): boolean {
	return certificate.extensions.some(
		(extension) => extension.oid === OIDS.ocspNoCheck && extension.valueHex === '0500',
	);
}

/**
 * RFC 9608 §4: path validation skips RFC 5280 §6.1.3 step (a)(3) for a
 * certificate carrying noRevAvail or id-pkix-ocsp-nocheck, read from its
 * signed DER.
 */
export function revocationSkipReason(
	certificate: ParsedCertificate,
): RevocationSkipReason | undefined {
	const signed = parseCertificateDer(certificate.der);
	return signed.ok ? revocationSkipReasonOf(signed.value) : undefined;
}
