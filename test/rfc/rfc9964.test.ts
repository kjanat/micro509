import { describe, expect, it } from 'bun:test';
import { isJsonObject, parseStrictJson } from '#micro509/internal/jose/strict-json';
import { createJwksKeyResolver, selectJwk, validateJwks, verifyCompactJws } from '#micro509/jose';
import { rfcDir } from '#test/helpers';
import { readMlDsaExamples } from '../fixtures/ml-dsa.mjs';

function example(text: string) {
	const parsed = parseStrictJson(text, { maxDepth: 4, maxNodes: 64 });
	if (!parsed.ok || !isJsonObject(parsed.value)) throw new Error('Bad ML-DSA example');
	const { jwk, jws } = parsed.value;
	if (!isJsonObject(jwk) || typeof jws !== 'string') throw new Error('Expected a JWK and JWS');
	return { jwk, jws };
}

describe('RFC 9964 §§3–5 and Appendix A.1', () => {
	for (const { algorithm, text } of readMlDsaExamples(`${rfcDir}/rfc9964.txt`)) {
		const { jwk, jws } = example(text);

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
