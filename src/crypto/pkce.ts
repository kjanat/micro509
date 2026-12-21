/** Proof Key for Code Exchange S256 values. @module */

import { randomBytes, sha256 } from '#micro509/crypto/bytes';
import { base64UrlEncode } from '#micro509/internal/shared/base64url';
import { throwMicro509Error } from '#micro509/result/result';

/** An OAuth code verifier and its S256 challenge. Send the verifier only when exchanging the code. */
export interface S256Pkce {
	/** The secret verifier sent during the token exchange. */
	readonly verifier: string;
	/** The S256 challenge sent in the authorization request. */
	readonly challenge: string;
}

/**
 * Derives the S256 challenge from a verifier of 43 through 128 ASCII unreserved characters.
 * Throws a ResultError with code `invalid_verifier` for invalid input.
 */
export async function s256PkceChallenge(verifier: string): Promise<string> {
	if (
		typeof verifier !== 'string' ||
		verifier.length < 43 ||
		verifier.length > 128 ||
		/[^A-Za-z0-9._~-]/u.test(verifier)
	) {
		return throwMicro509Error(
			'invalid_verifier',
			'Expected 43 through 128 unreserved ASCII characters',
		);
	}
	return base64UrlEncode(await sha256(new TextEncoder().encode(verifier)));
}

/** Generates a fresh 32-byte verifier and its S256 challenge for one OAuth authorization request. */
export async function createS256Pkce(): Promise<S256Pkce> {
	const verifier = base64UrlEncode(randomBytes(32));
	return { verifier, challenge: await s256PkceChallenge(verifier) };
}
