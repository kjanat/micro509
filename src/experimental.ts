/**
 * Opt-in APIs for proposals that may change as their specifications evolve.
 * Check the documented draft revision before relying on a wire format.
 *
 * {@linkcode extractAlternateCertificates} reconstructs unverified FOWL draft-03
 * certificates. Certificate parsing and path validation remain separate operations.
 *
 * @module micro509/experimental
 */

export type {
	ExtractAlternateCertificatesErrorCode,
	ExtractAlternateCertificatesOptions,
	ExtractAlternateCertificatesResult,
} from '#micro509/x509/fowl';
export {
	extractAlternateCertificates,
	FOWL_FORBIDDEN_ISSUER_EXTENSION_OIDS,
} from '#micro509/x509/fowl';
