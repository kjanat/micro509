import { expect } from 'bun:test';
import { isResultError } from '#micro509/result';

/**
 * Await a builder promise and assert it rejected with a specific `ResultError` code.
 *
 * Builder input validation throws rather than returning a `Result`, so the code is
 * the stable contract; the message is not.
 */
export async function expectRejectedErrorCode(
	promise: Promise<unknown>,
	code: string,
): Promise<void> {
	try {
		await promise;
	} catch (error) {
		expect(isResultError(error)).toBe(true);
		expect(isResultError(error) ? error.code : undefined).toBe(code);
		return;
	}
	throw new Error(`expected a ResultError with code '${code}', but the promise resolved`);
}

/** Await a promise and assert it rejected with an instance of `type`. */
export async function expectRejectedWith(
	promise: Promise<unknown>,
	type: new (...args: never[]) => Error,
): Promise<void> {
	try {
		await promise;
	} catch (error) {
		expect(error).toBeInstanceOf(type);
		return;
	}
	throw new Error(`expected a ${type.name} rejection, but the promise resolved`);
}

/** The code a builder threw, or `undefined` when it returned. */
export function buildErrorCode(build: () => unknown): string | undefined {
	try {
		build();
		return undefined;
	} catch (error) {
		if (!isResultError(error)) {
			throw error;
		}
		return error.code;
	}
}

export function expectBuildErrorCode(build: () => unknown, code: string): void {
	const thrown = buildErrorCode(build);
	if (thrown === undefined) {
		throw new Error(`expected a ResultError with code '${code}', but nothing was thrown`);
	}
	expect(thrown).toBe(code);
}

/**
 * Calls `fn` with arguments a JavaScript caller could pass whatever the declared parameter types
 * say, so a suite can exercise runtime validation without a cast.
 */
export function callUntyped<TResult>(
	fn: (...args: never[]) => TResult,
	...args: unknown[]
): TResult {
	return Reflect.apply(fn, undefined, args);
}
