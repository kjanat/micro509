/** Exercise the installed provider using published RFC 9964 examples. @module */

/** @typedef {ReturnType<typeof import('../test/fixtures/ml-dsa.mjs').readMlDsaExamples>} MlDsaExamples */
/** @typedef {import('#micro509/jose').MlDsaAlgorithm} Algorithm */
/** @typedef {import('#micro509/jose').JwsKeyResolver} Resolver */

/**
 * Only a native refusal makes an operation optional. Bad input or a provider error fails the smoke.
 * @template T
 * @param {() => Promise<T>} operation
 */
async function native(operation) {
	try {
		return await operation();
	} catch (error) {
		if (error instanceof Error && error.name === 'NotSupportedError') return undefined;
		throw error;
	}
}

/**
 * @param {typeof import('#micro509/jose')} joseApi
 * @param {Algorithm} algorithm
 * @param {CryptoKey} publicKey
 * @param {string} jws
 */
async function nativeVerify(joseApi, algorithm, publicKey, jws) {
	const parsed = joseApi.parseCompactJws(jws);
	if (!parsed.ok) throw new Error(`smoke: invalid ${algorithm} JWS: ${parsed.code}`);
	const { signature, signingInput } = parsed.value;
	return await native(() =>
		crypto.subtle.verify(
			algorithm,
			publicKey,
			new Uint8Array(signature),
			new Uint8Array(signingInput),
		),
	);
}

/**
 * Compare the public API with WebCrypto so an unexpected unsupported result fails CI.
 * @param {Algorithm} algorithm
 * @param {JsonWebKey} publicJwk
 * @param {Resolver} key
 */
async function probeImport(algorithm, publicJwk, key) {
	const publicKey = await native(() =>
		crypto.subtle.importKey('jwk', publicJwk, algorithm, false, ['verify']),
	);
	const request = { algorithm, header: { alg: algorithm, members: {} } };
	const imported = await key(request);
	const publicImport = imported.ok ? 'ok' : imported.code;
	if (publicImport !== (publicKey ? 'ok' : 'unsupported_algorithm')) {
		throw new Error(`smoke: unexpected ${algorithm} import result: ${publicImport}`);
	}
	if (!imported.ok && (await key(request)) === imported) {
		throw new Error(`smoke: cached failed ${algorithm} import`);
	}
	return { publicKey, publicImport };
}

/**
 * @param {typeof import('#micro509/jose')} joseApi
 * @param {Algorithm} algorithm
 * @param {CryptoKey | undefined} publicKey
 * @param {Resolver} key
 * @param {string} jws
 */
async function verifyExample(joseApi, algorithm, publicKey, key, jws) {
	const verified = await joseApi.verifyCompactJws(jws, {
		algorithms: [algorithm],
		key,
		tokenType: { absent: true },
	});
	const valid = publicKey && (await nativeVerify(joseApi, algorithm, publicKey, jws));
	const verifyCompactJws = verified.ok ? 'ok' : verified.code;
	if (valid === false || verifyCompactJws !== (valid ? 'ok' : 'unsupported_algorithm')) {
		throw new Error(`smoke: unexpected ${algorithm} verification result: ${verifyCompactJws}`);
	}
	return verifyCompactJws;
}

/**
 * @param {typeof import('#micro509')} micro509
 * @param {typeof import('#micro509/jose')} joseApi
 * @param {Algorithm} algorithm
 * @param {CryptoKey} privateKey
 */
async function signExample(micro509, joseApi, algorithm, privateKey) {
	let token;
	try {
		token = await joseApi.signJwt({
			algorithm,
			privateKey,
			claims: { iss: 'smoke', aud: 'demo', exp: Math.floor(Date.now() / 1000) + 60 },
		});
	} catch (error) {
		if (!micro509.isResultError(error) || error.code !== 'unsupported_algorithm') throw error;
		if (await native(() => crypto.subtle.sign(algorithm, privateKey, new Uint8Array([1])))) {
			throw error;
		}
		return undefined;
	}
	return token;
}

/**
 * Check every path against the same key used by that operation.
 * @param {typeof import('#micro509/jose')} joseApi
 * @param {Algorithm} algorithm
 * @param {string | undefined} token
 * @param {CryptoKey | Resolver} key
 * @param {CryptoKey | undefined} nativeKey
 */
export async function checkSigned(joseApi, algorithm, token, key, nativeKey) {
	if (!token) return 'no-token';
	const result = await joseApi.verifyJwt(token, {
		algorithms: [algorithm],
		key,
		tokenType: 'JWT',
		claims: { issuer: 'smoke', audience: 'demo' },
	});
	const valid = nativeKey && (await nativeVerify(joseApi, algorithm, nativeKey, token));
	const verdict = result.ok ? 'ok' : result.code;
	if (valid === false || verdict !== (valid ? 'ok' : 'unsupported_algorithm')) {
		throw new Error(
			`smoke: ${algorithm} round-trip failed: library=${verdict} native=${valid ?? 'unsupported'}`,
		);
	}
	return verdict;
}

/**
 * @param {typeof import('#micro509')} micro509
 * @param {typeof import('#micro509/jose')} joseApi
 * @param {Algorithm} algorithm
 * @param {(entry: JsonWebKey) => Resolver} resolver
 */
async function checkGeneratedPair(micro509, joseApi, algorithm, resolver) {
	const generated = await native(() =>
		crypto.subtle.generateKey(algorithm, false, ['sign', 'verify']),
	);
	if (!generated) {
		return 'generateKey=unsupported export=no-public-key generatedSign=no-private-key directVerify=no-token generatedImport=no-jwk generatedVerify=no-jwk';
	}
	if (!('publicKey' in generated)) throw new Error(`smoke: expected a ${algorithm} pair`);
	const { privateKey, publicKey } = generated;
	const token = await signExample(micro509, joseApi, algorithm, privateKey);
	const direct = await checkSigned(joseApi, algorithm, token, publicKey, publicKey);
	const exported = await native(() => crypto.subtle.exportKey('jwk', publicKey));
	let generatedImport = 'no-jwk';
	let generatedVerify = 'no-jwk';
	if (exported) {
		const key = resolver(exported);
		const probe = await probeImport(algorithm, exported, key);
		generatedImport = probe.publicImport;
		generatedVerify = await checkSigned(joseApi, algorithm, token, key, probe.publicKey);
	}
	return [
		'generateKey=ok',
		`export=${exported ? 'ok' : 'unsupported'}`,
		`generatedSign=${token ? 'ok' : 'unsupported_algorithm'}`,
		`directVerify=${direct}`,
		`generatedImport=${generatedImport}`,
		`generatedVerify=${generatedVerify}`,
	].join(' ');
}

/** @param {MlDsaExamples[number]} example */
function parseExample({ algorithm, text, first, last }) {
	try {
		/** @type {{ jwk: JsonWebKey & { pub: string, priv: string }, jws: string }} */
		const { jwk, jws } = JSON.parse(text);
		if (
			jwk.alg !== algorithm ||
			typeof jwk.priv !== 'string' ||
			typeof jwk.pub !== 'string' ||
			typeof jws !== 'string'
		) {
			throw new Error('Expected a matching JWK and JWS');
		}
		return { jwk, jws };
	} catch (cause) {
		throw new Error(`smoke: bad ${algorithm} fixture (RFC 9964 lines ${first}–${last})`, { cause });
	}
}

/**
 * @param {typeof import('#micro509')} micro509
 * @param {typeof import('#micro509/jose')} joseApi
 * @param {MlDsaExamples} examples
 */
export async function runMlDsaSmoke(micro509, joseApi, examples) {
	const required = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];
	if (
		examples.length !== required.length ||
		!required.every((alg) => examples.some(({ algorithm }) => algorithm === alg))
	) {
		throw new Error(`smoke: expected exactly one fixture for each of ${required.join(', ')}`);
	}
	const reports = [];
	/** @param {JsonWebKey} entry */
	const resolver = (entry) => {
		// With webcrypto_modern_algorithms, workerd 2026-12-08 includes 15
		// undefined fields in a public AKP export, including priv. Node 24.22.3,
		// Bun 1.4.5, Deno 2.9.9 and Chromium 156.0.8078.79 omit them.
		// Serialize the public key as a JWKS publisher would.
		const document = JSON.stringify({ keys: [entry] });
		const set = micro509.unwrap(joseApi.parseJwks(document));
		return joseApi.createJwksKeyResolver(set);
	};
	for (const example of examples) {
		const { algorithm } = example;
		const { jwk, jws } = parseExample(example);
		const { priv, ...publicJwk } = jwk;
		const key = resolver(publicJwk);
		const { publicImport, publicKey } = await probeImport(algorithm, publicJwk, key);
		const verified = await verifyExample(joseApi, algorithm, publicKey, key, jws);
		const signingKey = await native(() =>
			crypto.subtle.importKey('jwk', jwk, algorithm, false, ['sign']),
		);
		const token = signingKey
			? await signExample(micro509, joseApi, algorithm, signingKey)
			: undefined;
		const fixtureVerify = await checkSigned(joseApi, algorithm, token, key, publicKey);
		const generated = await checkGeneratedPair(micro509, joseApi, algorithm, resolver);
		reports.push(
			[
				algorithm,
				`publicImport=${publicImport}`,
				`verifyCompactJws=${verified}`,
				`privateImport=${signingKey ? 'ok' : 'unsupported'}`,
				`sign=${signingKey ? (token ? 'ok' : 'unsupported_algorithm') : 'no-private-key'}`,
				`fixtureVerify=${fixtureVerify}`,
				generated,
			].join(' '),
		);
	}
	return reports;
}
