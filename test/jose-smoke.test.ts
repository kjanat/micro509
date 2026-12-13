import { expect, it } from 'bun:test';
import * as micro509 from '#micro509';
import * as jose from '#micro509/jose';
import { generateKeyPair } from 'jose';
import { checkSigned, runMlDsaSmoke } from '../scripts/smoke-ml-dsa.mjs';
import { readMlDsaExamples } from './fixtures/ml-dsa.mjs';

it('requires exactly one smoke fixture per ML-DSA parameter set', async () => {
	const examples = readMlDsaExamples();
	const first = examples[0];
	if (!first) throw new Error('Missing fixture');
	for (const set of [[], examples.slice(1), examples.with(1, first), [...examples, first]]) {
		const error = await runMlDsaSmoke(micro509, jose, set).catch((cause: unknown) => cause);
		expect(error).toBeInstanceOf(Error);
		expect(String(error)).toContain('exactly one fixture');
	}
});

it('identifies the algorithm and source lines of a broken smoke fixture', async () => {
	const examples = readMlDsaExamples();
	const first = examples[0];
	if (!first) throw new Error('Missing fixture');
	const broken = examples.with(0, { ...first, text: '{' });
	const error = await runMlDsaSmoke(micro509, jose, broken).catch((cause: unknown) => cause);
	expect(String(error)).toContain('ML-DSA-44 fixture (RFC 9964 lines 628–821)');
});

it('requires the library and native verifier to agree on a signed JWT', async () => {
	const algorithm = 'ML-DSA-44';
	const signer = await generateKeyPair(algorithm);
	const other = await generateKeyPair(algorithm);
	const token = await jose.signJwt({
		algorithm,
		privateKey: signer.privateKey,
		claims: { iss: 'smoke', aud: 'demo', exp: Math.floor(Date.now() / 1000) + 60 },
	});
	const verify = (key: CryptoKey, native: CryptoKey) =>
		checkSigned(jose, algorithm, token, key, native);
	expect(await verify(signer.publicKey, signer.publicKey)).toBe('ok');
	for (const [key, native] of [
		[signer.publicKey, other.publicKey],
		[other.publicKey, signer.publicKey],
	] as const) {
		const error = await verify(key, native).catch((cause: unknown) => cause);
		expect(error).toBeInstanceOf(Error);
		expect(String(error)).toContain('native=');
	}
});
