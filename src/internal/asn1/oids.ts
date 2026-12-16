/** Shared ASN.1 object identifiers. @module */
import { OIDS } from './oid-values.ts';

export { OIDS };

/** Property names in the OID registry. */
export type OidName = keyof typeof OIDS;

/** Dotted-decimal values in the OID registry. */
export type KnownOid = (typeof OIDS)[OidName];
