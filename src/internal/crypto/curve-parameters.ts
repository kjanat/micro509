/** WebCrypto curve names, ECDSA widths and signing defaults. @module */

import type { Sha2DigestName } from '#micro509/internal/crypto/digest-names';

export const ED25519_NAME = 'Ed25519';

/** NIST elliptic curve for ECDSA keys. */
export type EcNamedCurve = 'P-256' | 'P-384' | 'P-521';

export interface EcdsaCurve {
	readonly name: EcNamedCurve;
	readonly size: number;
	readonly hash: Sha2DigestName;
}

export const ECDSA_CURVES: {
	readonly [Name in EcNamedCurve]: EcdsaCurve & { readonly name: Name };
} = {
	'P-256': { name: 'P-256', size: 32, hash: 'SHA-256' },
	'P-384': { name: 'P-384', size: 48, hash: 'SHA-384' },
	'P-521': { name: 'P-521', size: 66, hash: 'SHA-512' },
};

const curves = Object.values(ECDSA_CURVES);

export function ecdsaCurveByName(name: unknown): EcdsaCurve | undefined {
	return curves.find((curve) => curve.name === name);
}

/** The raw signature concatenates two fixed-width integers. */
export function ecdsaSignatureBytes(curve: EcdsaCurve): number {
	return 2 * curve.size;
}
