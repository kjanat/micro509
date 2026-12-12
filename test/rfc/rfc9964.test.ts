import { describe, expect, it } from 'bun:test';
import { isJsonObject, parseStrictJson } from '#micro509/internal/jose/strict-json';
import { createJwksKeyResolver, selectJwk, validateJwks, verifyCompactJws } from '#micro509/jose';
import { rfcDir } from '#test/helpers';

const lines = (await Bun.file(`${rfcDir}/rfc9964.txt`).text()).split('\n');

// Appendix A.1 wraps the JSON strings onto continuation lines for publication.
function example(first: number, last: number) {
	const text = lines
		.slice(first - 1, last)
		.map((line) => line.trim())
		.join('');
	const parsed = parseStrictJson(text, { maxDepth: 4, maxNodes: 64 });
	if (!parsed.ok || !isJsonObject(parsed.value)) throw new Error(`Bad example at line ${first}`);
	const { jwk, jws } = parsed.value;
	if (!isJsonObject(jwk) || typeof jws !== 'string') throw new Error('Expected a JWK and JWS');
	return { jwk, jws };
}

describe('RFC 9964 §§3–5 and Appendix A.1', () => {
	for (const [algorithm, first, last] of [
		['ML-DSA-44', 628, 821],
		['ML-DSA-65', 825, 1089],
		['ML-DSA-87', 1093, 1448],
	] as const) {
		const { jwk, jws } = example(first, last);

		// §3: "The priv parameter contains private information and MUST NOT be present in public keys."
		it(`excludes the private ${algorithm} JWK from public key selection`, () => {
			const set = validateJwks({ keys: [jwk] });
			if (!set.ok) throw new Error(set.code);
			expect(selectJwk(set.value, { algorithm })).toMatchObject({ code: 'key_unsuitable' });
		});

		// "The ctx parameter MUST be the empty string for ML-DSA-44, ML-DSA-65, and ML-DSA-87."
		it(`verifies the published ${algorithm} JWS with the public AKP key`, async () => {
			const { priv, ...publicKey } = jwk;
			expect(typeof priv).toBe('string');
			const set = validateJwks({ keys: [publicKey] });
			if (!set.ok) throw new Error(set.code);
			const verified = await verifyCompactJws(jws, {
				algorithms: [algorithm],
				key: createJwksKeyResolver(set.value),
				tokenType: { absent: true },
			});
			expect(verified).toMatchObject({ ok: true, value: { header: { alg: algorithm } } });
		});
	}
});
