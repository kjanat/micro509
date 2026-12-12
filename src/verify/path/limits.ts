/**
 * Search work limits and certificate path counter bounds.
 *
 * @module
 */

/** Default upper bound on issuer candidates and trust anchors one path search may try. */
export const DEFAULT_MAX_PATH_BUILDING_CHECKS = 100_000;

/** Throws when a caller-supplied path-building limit is not a positive safe integer. */
export function assertPathBuildingChecks(limit: number | undefined): void {
	if (limit !== undefined && (!Number.isSafeInteger(limit) || limit < 1)) {
		throw new RangeError(`Invalid maxPathBuildingChecks: must be an integer >= 1, got ${limit}`);
	}
}

/** Returns `true` if the value is a non-negative integer (including zero). */
export function isNonNegativeInteger(value: number | undefined): value is number {
	return value !== undefined && Number.isInteger(value) && value >= 0;
}
