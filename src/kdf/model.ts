/** Argon2 parameter, provider and result contracts. @module */

import type { Micro509Error, Result } from '#micro509/result/result';

/** RFC 9106 Argon2 variants. Use Argon2id for new password-based applications. */
export type Argon2Algorithm = 'argon2d' | 'argon2i' | 'argon2id';

/** Argon2 versions used by KDBX. The native backend supports only 0x13. */
export type Argon2Version = 0x10 | 0x13;

/** Exact derivation inputs. Password encoding and format preprocessing belong to the caller. */
export interface Argon2Input {
	/** Select Argon2id for new applications. */
	readonly algorithm: Argon2Algorithm;
	/** Exact version. No version substitution is performed. */
	readonly version: Argon2Version;
	/** Password or format-preprocessed input bytes. */
	readonly password: Uint8Array;
	/** Salt bytes. RFC 9106 recommends 16 bytes; the native backend requires at least eight. */
	readonly salt: Uint8Array;
	/** Total memory in kibibytes, at least eight times parallelism. */
	readonly memoryKiB: number;
	/** Number of full passes through memory. */
	readonly passes: number;
	/** Number of lanes. */
	readonly parallelism: number;
	/** Requested output length in bytes, at least four. */
	readonly outputBytes: number;
	/** Optional secret input, separate from the password. */
	readonly secret?: Uint8Array;
	/** Optional associated data included in the derivation. */
	readonly associatedData?: Uint8Array;
}

/** Per-invocation ceilings, checked before copying inputs or calling the backend. */
export interface Argon2Limits {
	/** Memory ceiling in KiB. Default: 262144 (256 MiB). */
	readonly maxMemoryKiB?: number;
	/** Pass ceiling. Default: 16. */
	readonly maxPasses?: number;
	/** Lane ceiling. Default: 16. */
	readonly maxParallelism?: number;
	/** Output-byte ceiling. Default: 1024. */
	readonly maxOutputBytes?: number;
	/** Sum of password, salt, secret, and associated-data lengths. Default: 1048576. */
	readonly maxInputBytes?: number;
}

/** Stable failures without password, salt, or backend exception content. */
export type Argon2ErrorCode =
	| 'invalid_parameters'
	| 'limit_exceeded'
	| 'unsupported'
	| 'derivation_failed';

/** Derived bytes or a typed error. Successful output belongs to the caller. */
export type Argon2Result = Result<Uint8Array, Micro509Error<Argon2ErrorCode>>;

/**
 * Trusted, explicitly supplied implementation for the exact requested algorithm
 * and version. Called only after parameter and resource checks. Input arrays are
 * private copies, wiped when the promise settles. A backend that transfers an input
 * buffer must erase it in the receiving worker. Transfer ownership of output
 * bytes to the caller: the wrapper copies and wipes that array before returning.
 * Report unsupported requests explicitly, without fallback. Execution behavior
 * and cancellation of a custom backend are its provider's responsibility.
 */
export type Argon2Backend = (input: Argon2Input) => Promise<Argon2Result>;

/** Resource policy and optional external implementation for {@linkcode deriveArgon2}. */
export interface Argon2Options {
	/** Per-call ceilings. Applications must separately bound concurrent calls. */
	readonly limits?: Argon2Limits;
	/**
	 * Omit to prefer native WebCrypto, then the TypeScript implementation on `unsupported` only.
	 * Select `native` or `portable` to require that implementation, or supply a
	 * trusted callback. Explicit selections never fall back to another backend.
	 */
	readonly backend?: Argon2Backend | 'native' | 'portable';
}
