/**
 * Account for password derivation work across one operation.
 *
 * @module
 */

/** Upper bound on PBKDF2 iteration counts accepted from untrusted input. */
export const DEFAULT_MAX_KDF_ITERATIONS = 2_000_000;

const kdfIterationLimitBrand = Symbol('micro509.KdfIterationLimitError');

/** Thrown before key derivation when an encoded iteration count exceeds the caller's limit. */
export function kdfIterationLimitError(iterations: number, remaining: number): Error {
	return Object.assign(
		new Error(`KDF iteration count ${iterations} exceeds the remaining budget of ${remaining}`),
		{ name: 'KdfIterationLimitError', [kdfIterationLimitBrand]: true },
	);
}

/** Type guard: was derivation refused because the iteration count exceeds the limit? */
export function isKdfIterationLimitError(value: unknown): value is Error {
	return value instanceof Error && kdfIterationLimitBrand in value;
}

/** Caller-supplied bound on password-based KDF work. */
export interface KdfLimitOptions {
	/**
	 * Maximum KDF iteration count accepted from the input. Higher counts fail
	 * before any derivation runs. Defaults to `2_000_000` for PBKDF2 and
	 * `100_000` for the PKCS#12 KDF, which costs more per round. In a PFX the
	 * PBES2-encrypted entries share one budget of this size and the MAC has a
	 * separate budget of this size.
	 */
	readonly maxKdfIterations?: number;
}

/**
 * KDF iterations one operation may still spend. A container decrypting many
 * entries shares a single budget, so entries that each sit under the ceiling
 * cannot sum past it.
 */
export interface KdfBudget {
	/** Iterations still available. */
	remaining: number;
}

/** Opens a budget from the caller's limit. Throws when that limit is not a positive integer. */
export function createKdfBudget(
	options: KdfLimitOptions | undefined,
	defaultLimit: number = DEFAULT_MAX_KDF_ITERATIONS,
): KdfBudget {
	const limit = options?.maxKdfIterations ?? defaultLimit;
	if (!Number.isSafeInteger(limit) || limit < 1) {
		throw new RangeError(`Invalid maxKdfIterations: must be an integer >= 1, got ${limit}`);
	}
	return { remaining: limit };
}

/** Charges iterations against the budget, throwing before any derivation runs. */
export function chargeKdfBudget(budget: KdfBudget, iterations: number): void {
	if (iterations > budget.remaining) {
		throw kdfIterationLimitError(iterations, budget.remaining);
	}
	budget.remaining -= iterations;
}
