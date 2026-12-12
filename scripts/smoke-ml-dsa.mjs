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
 * @param {typeof import('#micro509/jose')} joseApi
 * @param {Algorithm} algorithm
 * @param {JsonWebKey} publicJwk
 * @param {Resolver} key
 * @param {string} jws
 */
async function verifyExample(joseApi, algorithm, publicJwk, key, jws) {
	const publicKey = await native(() =>
		crypto.subtle.importKey('jwk', publicJwk, algorithm, false, ['verify']),
	);
	const request = { algorithm, header: { alg: algorithm, members: {} } };
	const imported = await key(request);
	const verified = await joseApi.verifyCompactJws(jws, {
		algorithms: [algorithm],
		key,
		tokenType: { absent: true },
	});
	const publicImport = imported.ok ? 'ok' : imported.code;
	if (publicImport !== (publicKey ? 'ok' : 'unsupported_algorithm')) {
		throw new Error(`smoke: unexpected ${algorithm} import result: ${publicImport}`);
	}
	if (!imported.ok && (await key(request)) === imported) {
		throw new Error(`smoke: cached failed ${algorithm} import`);
	}
	const valid = publicKey && (await nativeVerify(joseApi, algorithm, publicKey, jws));
	const verifyCompactJws = verified.ok ? 'ok' : verified.code;
	if (valid === false || verifyCompactJws !== (valid ? 'ok' : 'unsupported_algorithm')) {
		throw new Error(`smoke: unexpected ${algorithm} verification result: ${verifyCompactJws}`);
	}
	return { publicImport, verifyCompactJws };
}

/**
 * @param {typeof import('#micro509')} micro509
 * @param {typeof import('#micro509/jose')} joseApi
 * @param {Algorithm} algorithm
 * @param {CryptoKey} privateKey
 * @param {Array<CryptoKey | Resolver>} keys
 */
async function signAndCheck(micro509, joseApi, algorithm, privateKey, keys) {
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
		return { sign: error.code, verify: 'no-token' };
	}
	for (const key of keys) {
		const result = await joseApi.verifyJwt(token, {
			algorithms: [algorithm],
			key,
			tokenType: 'JWT',
			claims: { issuer: 'smoke', audience: 'demo' },
		});
		if (result.ok) continue;
		if (
			result.code === 'unsupported_algorithm' &&
			typeof key !== 'function' &&
			keys.length === 1 &&
			(await nativeVerify(joseApi, algorithm, key, token)) === undefined
		) {
			return { sign: 'ok', verify: result.code };
		}
		throw new Error(`smoke: ${algorithm} round-trip failed: ${result.code}`);
	}
	return { sign: 'ok', verify: keys.length > 0 ? 'ok' : 'no-public-key' };
}

/**
 * Check generation and export separately from the published fixture paths.
 * @param {typeof import('#micro509')} micro509
 * @param {typeof import('#micro509/jose')} joseApi
 * @param {Algorithm} algorithm
 * @param {(entry: JsonWebKey) => Resolver} resolver
 * @param {boolean} canVerifyJwks
 */
async function checkGeneratedPair(micro509, joseApi, algorithm, resolver, canVerifyJwks) {
	const generated = await native(() =>
		crypto.subtle.generateKey(algorithm, false, ['sign', 'verify']),
	);
	if (!generated) {
		return 'generateKey=unsupported export=no-public-key generatedSign=no-private-key directVerify=no-token';
	}
	if (!('publicKey' in generated)) throw new Error(`smoke: expected a ${algorithm} pair`);
	const { privateKey, publicKey } = generated;
	const exported = await native(() => crypto.subtle.exportKey('jwk', publicKey));
	/** @type {Array<CryptoKey | Resolver>} */
	const keys = [publicKey];
	if (canVerifyJwks && exported) keys.push(resolver(exported));
	const { sign, verify } = await signAndCheck(micro509, joseApi, algorithm, privateKey, keys);
	return `generateKey=ok export=${exported ? 'ok' : 'unsupported'} generatedSign=${sign} directVerify=${verify}`;
}

/**
 * @param {typeof import('#micro509')} micro509
 * @param {typeof import('#micro509/jose')} joseApi
 * @param {MlDsaExamples} examples
 */
export async function runMlDsaSmoke(micro509, joseApi, examples) {
	const reports = [];
	/** @param {JsonWebKey} entry */
	const resolver = (entry) =>
		joseApi.createJwksKeyResolver(micro509.unwrap(joseApi.validateJwks({ keys: [entry] })));
	for (const { algorithm, text } of examples) {
		/** @type {{ jwk: JsonWebKey & { pub: string, priv: string }, jws: string }} */
		const { jwk, jws } = JSON.parse(text);
		const { priv, ...publicJwk } = jwk;
		if (jwk.alg !== algorithm || typeof priv !== 'string') {
			throw new Error(`smoke: bad ${algorithm} fixture`);
		}
		const key = resolver(publicJwk);
		const { publicImport, verifyCompactJws } = await verifyExample(
			joseApi,
			algorithm,
			publicJwk,
			key,
			jws,
		);
		const canVerify = verifyCompactJws === 'ok';
		const signingKey = await native(() =>
			crypto.subtle.importKey('jwk', jwk, algorithm, false, ['sign']),
		);
		const { sign } = signingKey
			? await signAndCheck(micro509, joseApi, algorithm, signingKey, canVerify ? [key] : [])
			: { sign: 'no-private-key' };
		const generated = await checkGeneratedPair(micro509, joseApi, algorithm, resolver, canVerify);
		reports.push(
			[
				algorithm,
				`publicImport=${publicImport}`,
				`verifyCompactJws=${verifyCompactJws}`,
				`privateImport=${signingKey ? 'ok' : 'unsupported'}`,
				`sign=${sign}`,
				generated,
			].join(' '),
		);
	}
	return reports;
}
