import { describe, it } from 'bun:test';
import {
	buildCandidatePath,
	checkCertificateRevocation,
	checkCertificateRevocationAgainstCrl,
	checkChainRevocation,
	createSelfSignedCertificate,
	importEncryptedPkcs8Der,
	importEncryptedPkcs8DerOrThrow,
	importEncryptedPkcs8Pem,
	parsePfxDer,
	parsePfxPem,
	validateCertificateRevocationList,
	validateForCa,
	validateForCodeSigning,
	validateForTlsClient,
	validateForTlsServer,
	validateOcspResponse,
	verifyCertificateChain,
} from '#micro509';
import { parsePkcs12MacData } from '#micro509/pkcs';
import { expectRejectedWith } from '#test/helpers/assertions';

const garbage = new Uint8Array([0x30, 0x03, 0x02]);

describe('an invalid maxKdfIterations throws before the input is decoded', () => {
	it('importEncryptedPkcs8Der', async () => {
		await expectRejectedWith(
			importEncryptedPkcs8Der(garbage, 'secret', undefined, { maxKdfIterations: 0 }),
			RangeError,
		);
	});

	it('importEncryptedPkcs8DerOrThrow', async () => {
		await expectRejectedWith(
			importEncryptedPkcs8DerOrThrow(garbage, 'secret', undefined, { maxKdfIterations: 0 }),
			RangeError,
		);
	});

	it('importEncryptedPkcs8Pem', async () => {
		await expectRejectedWith(
			importEncryptedPkcs8Pem('not pem', 'secret', undefined, { maxKdfIterations: 0 }),
			RangeError,
		);
	});

	it('parsePkcs12MacData', async () => {
		await expectRejectedWith(
			parsePkcs12MacData(garbage, new Uint8Array(), 'pw', { maxKdfIterations: 0 }),
			RangeError,
		);
		await expectRejectedWith(
			parsePkcs12MacData(garbage, new Uint8Array(), undefined, { maxKdfIterations: 1.5 }),
			RangeError,
		);
	});

	it('parsePfxDer', async () => {
		await expectRejectedWith(
			parsePfxDer(garbage, { password: 'pw', maxKdfIterations: 0 }),
			RangeError,
		);
	});

	it('parsePfxPem', async () => {
		await expectRejectedWith(
			parsePfxPem('not pem', { password: 'pw', maxKdfIterations: -1 }),
			RangeError,
		);
	});
});

describe('an invalid CRL maximum age throws before any evidence is read', () => {
	it('validateCertificateRevocationList', async () => {
		await expectRejectedWith(
			validateCertificateRevocationList({ crl: garbage, issuerCertificate: garbage, maxAgeMs: -1 }),
			RangeError,
		);
	});

	it('checkCertificateRevocationAgainstCrl', async () => {
		await expectRejectedWith(
			checkCertificateRevocationAgainstCrl({
				certificate: garbage,
				issuerCertificate: garbage,
				crl: garbage,
				maxAgeMs: Number.NaN,
			}),
			RangeError,
		);
	});

	it('checkCertificateRevocation', async () => {
		await expectRejectedWith(
			checkCertificateRevocation({
				certificate: garbage,
				issuerCertificate: garbage,
				evidence: [],
				crlMaxAgeMs: -1,
			}),
			RangeError,
		);
	});

	it('checkChainRevocation', async () => {
		await expectRejectedWith(
			checkChainRevocation({ chain: [], policy: { crlMaxAgeMs: -1 } }),
			RangeError,
		);
	});

	it('verifyCertificateChain', async () => {
		const leaf = await createSelfSignedCertificate({ subject: { commonName: 'leaf.example' } });
		const root = await createSelfSignedCertificate({ subject: { commonName: 'Unrelated Root' } });
		await expectRejectedWith(
			verifyCertificateChain({
				leaf: leaf.certificate.pem,
				roots: [root.certificate.pem],
				revocation: { policy: { crlMaxAgeMs: Number.POSITIVE_INFINITY } },
			}),
			RangeError,
		);
	});
});

describe('an invalid clock skew throws before any evidence is read', () => {
	it.each([-1, Number.NaN, Number.POSITIVE_INFINITY])(
		'validateCertificateRevocationList (%p)',
		async (clockSkewMs) => {
			await expectRejectedWith(
				validateCertificateRevocationList({
					crl: garbage,
					issuerCertificate: garbage,
					clockSkewMs,
				}),
				RangeError,
			);
		},
	);

	it.each([-1, Number.NaN, Number.POSITIVE_INFINITY])(
		'checkCertificateRevocationAgainstCrl (%p)',
		async (clockSkewMs) => {
			await expectRejectedWith(
				checkCertificateRevocationAgainstCrl({
					certificate: garbage,
					issuerCertificate: garbage,
					crl: garbage,
					clockSkewMs,
				}),
				RangeError,
			);
		},
	);

	it.each([-1, Number.NaN, Number.POSITIVE_INFINITY])(
		'checkCertificateRevocation (%p)',
		async (clockSkewMs) => {
			await expectRejectedWith(
				checkCertificateRevocation({
					certificate: garbage,
					issuerCertificate: garbage,
					evidence: [],
					clockSkewMs,
				}),
				RangeError,
			);
		},
	);

	it.each([-1, Number.NaN, Number.POSITIVE_INFINITY])(
		'checkChainRevocation (%p)',
		async (clockSkewMs) => {
			await expectRejectedWith(
				checkChainRevocation({ chain: [], policy: { clockSkewMs } }),
				RangeError,
			);
		},
	);

	it.each([-1, Number.NaN, Number.POSITIVE_INFINITY])(
		'validateOcspResponse (%p)',
		async (clockSkewMs) => {
			await expectRejectedWith(
				validateOcspResponse({ response: garbage, issuerCertificate: garbage, clockSkewMs }),
				RangeError,
			);
		},
	);

	it.each([-1, Number.NaN, Number.POSITIVE_INFINITY])(
		'verifyCertificateChain (%p)',
		async (clockSkewMs) => {
			const leaf = await createSelfSignedCertificate({ subject: { commonName: 'leaf.example' } });
			const root = await createSelfSignedCertificate({ subject: { commonName: 'Unrelated Root' } });
			await expectRejectedWith(
				verifyCertificateChain({
					leaf: leaf.certificate.pem,
					roots: [root.certificate.pem],
					revocation: { policy: { clockSkewMs } },
				}),
				RangeError,
			);
		},
	);
});

describe('an invalid maxPathBuildingChecks throws before the input is parsed', () => {
	it('buildCandidatePath', async () => {
		await expectRejectedWith(
			buildCandidatePath({ leaf: garbage, roots: [], maxPathBuildingChecks: 0 }),
			RangeError,
		);
	});

	it('verifyCertificateChain', async () => {
		await expectRejectedWith(
			verifyCertificateChain({ leaf: garbage, roots: [], maxPathBuildingChecks: 1.5 }),
			RangeError,
		);
	});

	it.each([
		['validateForTlsServer', validateForTlsServer],
		['validateForTlsClient', validateForTlsClient],
		['validateForCodeSigning', validateForCodeSigning],
		['validateForCa', validateForCa],
	] as const)('%s', async (_name, validate) => {
		await expectRejectedWith(
			validate({ leaf: garbage, roots: [], maxPathBuildingChecks: 0 }),
			RangeError,
		);
	});
});
