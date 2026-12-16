/**
 * Named ASN.1 object identifiers for attributes, extensions, algorithms and key purposes.
 *
 * The frozen registry can grow in minor releases. An identifier can be present
 * even when a particular operation or runtime does not support its algorithm.
 *
 * @example
 * ```ts
 * import { OIDS } from 'micro509/oids';
 *
 * console.log(OIDS.subjectAltName);
 * ```
 *
 * @module micro509/oids
 */
export type { KnownOid, OidName } from '#micro509/internal/asn1/oids';
export { OIDS } from '#micro509/internal/asn1/oids';
