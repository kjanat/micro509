import { expect, it } from 'bun:test';
import { createS256Pkce, s256PkceChallenge } from '#micro509/crypto';
import { expectRejectedErrorCode } from '#test/helpers/assertions';

it('matches RFC 7636 Appendix B', async () => {
	const challenge = await s256PkceChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk');
	expect(challenge).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
});

it('generates independent verifiers and their S256 challenges', async () => {
	const first = await createS256Pkce();
	const second = await createS256Pkce();
	expect(first.verifier).toMatch(/^[A-Za-z0-9_-]{43}$/u);
	expect(first.challenge).toMatch(/^[A-Za-z0-9_-]{43}$/u);
	expect(first.challenge).toBe(await s256PkceChallenge(first.verifier));
	expect(second.verifier).not.toBe(first.verifier);
});

it('accepts 43 through 128 unreserved ASCII characters and rejects other input', async () => {
	expect(await s256PkceChallenge('.~_-'.repeat(32))).toHaveLength(43);
	for (const verifier of [
		'a'.repeat(42),
		'a'.repeat(129),
		`${'a'.repeat(43)}\n`,
		`${'a'.repeat(42)}=`,
		`${'a'.repeat(42)}é`,
	]) {
		await expectRejectedErrorCode(s256PkceChallenge(verifier), 'invalid_verifier');
	}
});
