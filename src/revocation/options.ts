/**
 * Validate maximum CRL age and clock skew at revocation and verification boundaries.
 *
 * @module
 */

export function assertCrlMaxAge(maxAgeMs: number | undefined): void {
	if (maxAgeMs !== undefined && (!Number.isFinite(maxAgeMs) || maxAgeMs < 0)) {
		throw new RangeError(`Invalid maxAgeMs: must be a non-negative number, got ${maxAgeMs}`);
	}
}

export function assertClockSkew(clockSkewMs: number | undefined): void {
	if (clockSkewMs !== undefined && (!Number.isFinite(clockSkewMs) || clockSkewMs < 0)) {
		throw new RangeError(`Invalid clockSkewMs: must be a non-negative number, got ${clockSkewMs}`);
	}
}
