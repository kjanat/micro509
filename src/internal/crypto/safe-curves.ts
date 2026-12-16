/** RFC 8410 curve identifiers. Recognition does not imply WebCrypto support. @module */

import { OIDS } from '#micro509/internal/asn1/oids';
import { ED25519_NAME } from '#micro509/internal/crypto/curve-parameters';

interface SafeCurve {
	readonly name: string;
	readonly oid: string;
	readonly family: 'montgomery' | 'edwards';
}

/** Ed25519 uses the same identifier for keys and signatures. */
export const ED25519: SafeCurve & { readonly keyBytes: number } = {
	name: ED25519_NAME,
	oid: OIDS.ed25519,
	family: 'edwards',
	keyBytes: 32,
};

const curves: readonly SafeCurve[] = [
	ED25519,
	{ name: 'Ed448', oid: OIDS.ed448, family: 'edwards' },
	{ name: 'X25519', oid: OIDS.x25519, family: 'montgomery' },
	{ name: 'X448', oid: OIDS.x448, family: 'montgomery' },
];

/** Resolve a canonical public or private key algorithm OID. */
export function safeCurveByOid(oid: string): SafeCurve | undefined {
	return curves.find((curve) => curve.oid === oid);
}
