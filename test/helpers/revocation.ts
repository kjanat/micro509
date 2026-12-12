import { nullValue } from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';

export const FAR_FUTURE_NEXT_UPDATE = new Date('2999-01-01T00:00:00Z');

/** The id-pkix-ocsp-nocheck extension (RFC 6960 §4.2.2.2.1), for a certificate builder's `customExtensions`. */
export const OCSP_NOCHECK_EXTENSION: { readonly oid: string; readonly value: Uint8Array } = {
	oid: OIDS.ocspNoCheck,
	value: nullValue(),
};
