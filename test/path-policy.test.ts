import { describe, expect, it } from 'bun:test';
import type { CandidatePathPolicy, TrustAnchor } from '#micro509';
import {
	buildCandidatePath,
	createCertificate,
	createSelfSignedCertificate,
	generateKeyPair,
	parseCertificatePem,
	trustAnchorFromCertificate,
	unwrap,
	validateCandidatePath,
	validateForTlsServer,
	verifyCertificateChain,
} from '#micro509';
import { OIDS } from '#micro509/oids';
import { expectRejectedWith } from '#test/helpers/assertions';

const cutoff = new Date('2027-03-15T00:00:00Z');
const before = new Date(cutoff.getTime() - 1);
const validity = {
	notBefore: new Date('2020-01-01T00:00:00Z'),
	notAfter: new Date('2035-01-01T00:00:00Z'),
};
const ca = { basicConstraints: { ca: true }, keyUsage: ['keyCertSign'] } as const;

function isP256(key: TrustAnchor) {
	return (
		key.publicKeyAlgorithmOid === OIDS.ecPublicKey && key.publicKeyParametersOid === OIDS.prime256v1
	);
}

function spki(key: TrustAnchor) {
	return Buffer.from(key.subjectPublicKeyInfoDer).toString('hex');
}

// An application supplies its known-root keys; micro509 ships no browser trust list.
function restrictCaKeys(known: ReadonlySet<string>): CandidatePathPolicy {
	return (path, at) => {
		const anchor = path.anchorCertificateInChain ? path.root : path.trustAnchor;
		if (at < cutoff || !known.has(spki(anchor))) return true;
		return !path.chain.slice(1).some(isP256) && (path.anchorCertificateInChain || !isP256(anchor));
	};
}

async function root(commonName: string, curve: 'P-256' | 'P-384') {
	const subject = { commonName };
	const { certificate, keyPair } = await createSelfSignedCertificate({
		subject,
		keyPair: await generateKeyPair({ kind: 'ecdsa', curve }),
		validity,
		extensions: ca,
	});
	return { subject, keyPair, certificate: unwrap(parseCertificatePem(certificate.pem)) };
}

async function issue(
	issuer: Awaited<ReturnType<typeof root>>,
	intermediateKey?: CryptoKey,
	caName = 'Shared CA',
) {
	const { pem } = await createCertificate({
		issuer: issuer.subject,
		issuerCertificate: issuer.certificate.der,
		signerPrivateKey: issuer.keyPair.privateKey,
		subject: { commonName: intermediateKey ? caName : 'verify.example' },
		publicKey:
			intermediateKey ?? (await generateKeyPair({ kind: 'ecdsa', curve: 'P-256' })).publicKey,
		validity,
		extensions: intermediateKey
			? ca
			: {
					keyUsage: ['digitalSignature'],
					extendedKeyUsage: ['serverAuth'],
					subjectAltNames: [{ type: 'dns', value: 'verify.example' }],
				},
	});
	return unwrap(parseCertificatePem(pem));
}

const rejected = { ok: false, code: 'path_policy_rejected' };

describe('application path policy', () => {
	it('gates a known P-256 CA at the exact cutoff, without changing local or default trust', async () => {
		const caKey = await root('CA', 'P-256');
		const leaf = await issue(caKey);
		const input = { leaf: leaf.der, roots: [caKey.certificate.der], at: cutoff };
		const pathPolicy = restrictCaKeys(new Set([spki(caKey.certificate)]));
		expect((await verifyCertificateChain(input)).ok).toBe(true);
		expect((await verifyCertificateChain({ ...input, pathPolicy, at: before })).ok).toBe(true);
		expect(await verifyCertificateChain({ ...input, pathPolicy })).toMatchObject(rejected);
		for (const at of [before, cutoff]) {
			expect(
				(await verifyCertificateChain({ ...input, at, pathPolicy: restrictCaKeys(new Set()) })).ok,
			).toBe(true);
		}
		expect(
			await validateForTlsServer({
				...input,
				pathPolicy,
				serviceIdentity: { type: 'dns', value: 'verify.example' },
			}),
		).toMatchObject(rejected);
		expect(
			await validateCandidatePath({ chain: [leaf, caKey.certificate], pathPolicy, at: cutoff }),
		).toMatchObject(rejected);
	});

	it('checks a bare anchor separately from its terminal leaf', async () => {
		const caKey = await root('Bare CA', 'P-256');
		const leaf = await issue(caKey);
		const anchor = trustAnchorFromCertificate(caKey.certificate);
		const pathPolicy = restrictCaKeys(new Set([spki(anchor)]));
		const input = { leaf: leaf.der, roots: [], trustAnchors: [anchor], at: cutoff };
		expect(await buildCandidatePath({ ...input, pathPolicy })).toMatchObject(rejected);
		const path = unwrap(await buildCandidatePath(input));
		expect(await validateCandidatePath({ ...path, pathPolicy, at: cutoff })).toMatchObject(
			rejected,
		);
		await expectRejectedWith(
			validateCandidatePath({
				chain: path.chain,
				anchorCertificateInChain: false,
				pathPolicy,
				at: cutoff,
			}),
			RangeError,
		);
	});

	it('allows a P-256 leaf under P-384 but checks a P-256 intermediate on either anchor representation', async () => {
		const strong = await root('Strong', 'P-384');
		const pathPolicy = restrictCaKeys(new Set([spki(strong.certificate)]));
		const input = { roots: [strong.certificate.der], at: cutoff, pathPolicy };
		const direct = await issue(strong);
		expect(isP256(direct)).toBe(true);
		expect((await verifyCertificateChain({ ...input, leaf: direct.der })).ok).toBe(true);
		const keyPair = await generateKeyPair({ kind: 'ecdsa', curve: 'P-256' });
		const certificate = await issue(strong, keyPair.publicKey);
		const leaf = await issue({ subject: { commonName: 'Shared CA' }, certificate, keyPair });
		const viaCa = { ...input, leaf: leaf.der, intermediates: [certificate.der] };
		expect((await verifyCertificateChain({ ...viaCa, at: before })).ok).toBe(true);
		expect(await verifyCertificateChain(viaCa)).toMatchObject(rejected);
		expect(
			await verifyCertificateChain({
				...viaCa,
				roots: [],
				trustAnchors: [trustAnchorFromCertificate(strong.certificate)],
			}),
		).toMatchObject(rejected);
	});

	it('reconsiders a shared upper issuer when the lower certificate changes', async () => {
		const anchor = await root('Root', 'P-384');
		const upperKeys = await generateKeyPair();
		const upper = await issue(anchor, upperKeys.publicKey, 'Upper');
		const issuer = { subject: { commonName: 'Upper' }, certificate: upper, keyPair: upperKeys };
		const keyPair = await generateKeyPair();
		const first = await issue(issuer, keyPair.publicKey);
		const second = await issue(issuer, keyPair.publicKey);
		const leaf = await issue({ subject: { commonName: 'Shared CA' }, certificate: first, keyPair });
		const seen: string[] = [];
		const result = await buildCandidatePath({
			leaf: leaf.der,
			roots: [anchor.certificate.der],
			intermediates: [first.der, second.der, upper.der],
			at: cutoff,
			pathPolicy: ({ chain }) => {
				const serial = chain[1]?.serialNumberHex;
				if (serial === undefined) return false;
				seen.push(serial);
				return serial === second.serialNumberHex;
			},
		});
		expect(result.ok).toBe(true);
		expect(seen).toEqual([first.serialNumberHex, second.serialNumberHex]);
	});

	it('tries a cross-signed alternative once and preserves the search budget and evaluation time', async () => {
		const first = await root('First', 'P-256');
		const second = await root('Second', 'P-384');
		const keyPair = await generateKeyPair({ kind: 'ecdsa', curve: 'P-384' });
		const one = await issue(first, keyPair.publicKey);
		const two = await issue(second, keyPair.publicKey);
		const leaf = await issue({ subject: { commonName: 'Shared CA' }, certificate: one, keyPair });
		const input = {
			leaf: leaf.der,
			roots: [first.certificate.der, second.certificate.der],
			intermediates: [one.der, two.der],
			at: new Date(cutoff),
		};
		const seen: string[] = [];
		const filter = restrictCaKeys(new Set([spki(first.certificate), spki(second.certificate)]));
		const pathPolicy: CandidatePathPolicy = async (path, at) => {
			seen.push(spki(path.root));
			const accepted = await filter(path, at);
			at.setTime(0);
			return accepted;
		};
		const selected = unwrap(await verifyCertificateChain({ ...input, pathPolicy }));
		expect(spki(selected.root)).toBe(spki(second.certificate));
		expect(seen).toEqual([spki(first.certificate), spki(second.certificate)]);
		expect(input.at).toEqual(cutoff);
		expect(
			await buildCandidatePath({ ...input, pathPolicy, maxPathBuildingChecks: 2 }),
		).toMatchObject({ ok: false, code: 'path_building_limit_exceeded' });
		expect(await verifyCertificateChain({ ...input, pathPolicy: () => false })).toMatchObject(
			rejected,
		);
		await expectRejectedWith(
			verifyCertificateChain({
				...input,
				pathPolicy: () => Promise.reject(new TypeError('policy error')),
			}),
			TypeError,
		);
	});
});
