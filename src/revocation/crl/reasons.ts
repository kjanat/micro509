/**
 * CRLReason codes for issuance and status reporting across CRL and OCSP evidence.
 *
 * @module
 */

import type { ParsedRevocationReason, RevocationReason } from '#micro509/revocation/crl/model';

/** RFC 5280 §5.3.1 CRLReason integer codes, keyed by reason name. */
export const REVOCATION_REASON_CODES: Record<RevocationReason, number> = {
	unspecified: 0,
	keyCompromise: 1,
	cACompromise: 2,
	affiliationChanged: 3,
	superseded: 4,
	cessationOfOperation: 5,
	certificateHold: 6,
	removeFromCRL: 8,
	privilegeWithdrawn: 9,
	aACompromise: 10,
};

/**
 * Maps an integer CRLReason code to its {@linkcode RevocationReason} name, or to
 * an {@linkcode UnrecognizedRevocationReason} carrying a code outside RFC 5280
 * §5.3.1. Returns `undefined` only when `code` is `undefined`.
 */
export function revocationReasonFromCode(
	code: bigint | undefined,
): ParsedRevocationReason | undefined {
	return code === undefined ? undefined : parsedRevocationReason(code);
}

export function parsedRevocationReason(code: bigint): ParsedRevocationReason {
	switch (code) {
		case 0n:
			return 'unspecified';
		case 1n:
			return 'keyCompromise';
		case 2n:
			return 'cACompromise';
		case 3n:
			return 'affiliationChanged';
		case 4n:
			return 'superseded';
		case 5n:
			return 'cessationOfOperation';
		case 6n:
			return 'certificateHold';
		case 8n:
			return 'removeFromCRL';
		case 9n:
			return 'privilegeWithdrawn';
		case 10n:
			return 'aACompromise';
		default:
			return { type: 'unrecognized', code };
	}
}
