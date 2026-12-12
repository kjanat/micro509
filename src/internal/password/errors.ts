/**
 * Wrong-password failures shared by encrypted key and container formats.
 *
 * @module
 */

/** Module-private brand so {@link isWrongPasswordError} cannot be fooled by look-alike errors. */
const wrongPasswordBrand = Symbol('micro509.WrongPasswordError');

/**
 * Thrown when password-based decryption fails its integrity check, which in
 * practice means the supplied password was wrong (or the ciphertext was
 * corrupted). Lets callers distinguish a bad password from malformed input.
 */
export function wrongPasswordError(message: string): Error {
	return Object.assign(new Error(message), {
		name: 'WrongPasswordError',
		[wrongPasswordBrand]: true,
	});
}

/** Type guard: was decryption rejected for a wrong password / corrupt content? */
export function isWrongPasswordError(value: unknown): value is Error {
	return value instanceof Error && wrongPasswordBrand in value;
}
