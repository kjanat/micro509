import { describe, expect, it } from 'bun:test';
import type { CertificateExtensionsInput, RevocationEvidenceInput } from '#micro509';
import {
	checkCertificateRevocation,
	createCertificate,
	createCertificateRevocationList,
	createOcspResponse,
	createSelfSignedCertificate,
	generateKeyPair,
	getCertificateOcspResponderUris,
	parseCertificatePem,
	resolveOcspResponderCandidates,
	unwrap,
} from '#micro509';
import {
	addRevokedEntryCertificateIssuers,
	withoutCrlNextUpdate,
	withRevokedEntryReasonCode,
} from '#test/helpers/crl';
import { hexToBytes } from '#test/helpers/der';
import { issueChain } from '#test/helpers/issuance';
import { FAR_FUTURE_NEXT_UPDATE, OCSP_NOCHECK_EXTENSION } from '#test/helpers/revocation';
import { createCertificateWithRawExtensions } from '#test/helpers/x509';

const DAY_MS = 24 * 60 * 60 * 1000;

describe('revocation boundary', () => {
	it('returns unknown when no revocation evidence is provided', async () => {
		const { leaf, intermediate } = await issueChain();
		const certificate = unwrap(parseCertificatePem(leaf.pem));
		const issuerCertificate = unwrap(parseCertificatePem(intermediate.pem));

		expect(
			await checkCertificateRevocation({
				certificate,
				issuerCertificate,
			}),
		).toEqual({
			ok: true,
			value: {
				status: 'indeterminate',
				code: 'revocation_evidence_missing',
				message: 'No CRL or OCSP evidence provided',
				details: {
					checkedSources: [],
					indeterminateEvidence: [],
				},
			},
		});
	});

	it('fails closed for malformed certificate input', async () => {
		const { intermediate } = await issueChain();
		const result = await checkCertificateRevocation({
			certificate: Uint8Array.of(0xff, 0xff),
			issuerCertificate: intermediate.pem,
			evidence: [{ kind: 'crl', crl: intermediate.pem }],
		});
		expect(result).toMatchObject({
			ok: true,
			value: {
				status: 'indeterminate',
				code: 'malformed',
				message: 'Certificate input is malformed',
			},
		});
	});

	it('still reports missing evidence before parsing malformed certificate input', async () => {
		const { intermediate } = await issueChain();
		const result = await checkCertificateRevocation({
			certificate: Uint8Array.of(0xff, 0xff),
			issuerCertificate: intermediate.pem,
			evidence: [],
		});
		expect(result).toMatchObject({
			ok: true,
			value: {
				status: 'indeterminate',
				code: 'revocation_evidence_missing',
			},
		});
	});

	it('returns revoked when CRL evidence revokes the certificate', async () => {
		const { leaf, intermediate, intermediateKeys } = await issueChain();
		const certificate = unwrap(parseCertificatePem(leaf.pem));
		const issuerCertificate = unwrap(parseCertificatePem(intermediate.pem));
		const crl = await createCertificateRevocationList({
			crlNumber: 1,
			issuer: { commonName: 'Verify Intermediate CA' },
			signerPrivateKey: intermediateKeys.privateKey,
			issuerCertificate: intermediate.der,
			revokedCertificates: [
				{
					serialNumber: hexToBytes(certificate.serialNumberHex),
					reasonCode: 'keyCompromise',
				},
			],
			nextUpdate: FAR_FUTURE_NEXT_UPDATE,
		});

		expect(
			await checkCertificateRevocation({
				certificate,
				issuerCertificate,
				evidence: [
					{
						kind: 'crl',
						crl: crl.pem,
					},
				],
			}),
		).toMatchObject({
			ok: true,
			value: {
				status: 'revoked',
				kind: 'crl',
				revocationReason: 'keyCompromise',
			},
		});
	});

	it('returns good when CRL evidence conclusively clears the certificate', async () => {
		const { leaf, intermediate, intermediateKeys } = await issueChain();
		const certificate = unwrap(parseCertificatePem(leaf.pem));
		const issuerCertificate = unwrap(parseCertificatePem(intermediate.pem));
		const crl = await createCertificateRevocationList({
			crlNumber: 1,
			issuer: { commonName: 'Verify Intermediate CA' },
			signerPrivateKey: intermediateKeys.privateKey,
			issuerCertificate: intermediate.der,
			revokedCertificates: [{ serialNumber: Uint8Array.of(0x7f) }],
			nextUpdate: FAR_FUTURE_NEXT_UPDATE,
		});

		expect(
			await checkCertificateRevocation({
				certificate,
				issuerCertificate,
				evidence: [{ kind: 'crl', crl: crl.pem }],
			}),
		).toEqual({
			ok: true,
			value: {
				status: 'good',
				kind: 'crl',
				message: 'Certificate is not revoked according to CRL evidence',
			},
		});
	});

	it('returns revoked when a matching scoped complete CRL covers the certificate', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'Scoped Revocation CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Scoped Revocation CA' },
			subject: { commonName: 'scoped-revoked.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			extensions: {
				crlDistributionPoints: [
					{
						distributionPoint: {
							type: 'fullName',
							fullName: [{ type: 'uri', value: 'http://example.test/revocation-scoped.crl' }],
						},
					},
				],
			},
		});
		const certificate = unwrap(parseCertificatePem(leaf.pem));
		const crl = await createCertificateRevocationList({
			crlNumber: 1,
			issuer: { commonName: 'Scoped Revocation CA' },
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			issuingDistributionPoint: {
				distributionPoint: {
					type: 'fullName',
					fullName: [{ type: 'uri', value: 'http://example.test/revocation-scoped.crl' }],
				},
			},
			revokedCertificates: [
				{
					serialNumber: hexToBytes(certificate.serialNumberHex),
					reasonCode: 'keyCompromise',
				},
			],
			nextUpdate: FAR_FUTURE_NEXT_UPDATE,
		});

		expect(
			await checkCertificateRevocation({
				certificate,
				issuerCertificate: ca.certificate.pem,
				evidence: [{ kind: 'crl', crl: crl.pem }],
			}),
		).toMatchObject({
			ok: true,
			value: {
				status: 'revoked',
				kind: 'crl',
				revocationReason: 'keyCompromise',
			},
		});
	});

	it('does not report good from a single reason-scoped CRL (RFC 5280 §6.3.3 coverage)', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'Partial Coverage CA' },
			extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign', 'cRLSign'] },
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Partial Coverage CA' },
			subject: { commonName: 'partial-coverage.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			extensions: {
				crlDistributionPoints: [
					{
						distributionPoint: {
							type: 'fullName',
							fullName: [{ type: 'uri', value: 'http://example.test/partial.crl' }],
						},
						reasons: ['keyCompromise'],
					},
				],
			},
		});
		const cleanCrl = await createCertificateRevocationList({
			crlNumber: 1,
			issuer: { commonName: 'Partial Coverage CA' },
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			nextUpdate: FAR_FUTURE_NEXT_UPDATE,
		});
		const result = await checkCertificateRevocation({
			certificate: unwrap(parseCertificatePem(leaf.pem)),
			issuerCertificate: ca.certificate.pem,
			evidence: [{ kind: 'crl', crl: cleanCrl.pem }],
		});
		expect(result.ok).toBe(true);
		if (!result.ok) return;
		expect(result.value.status).toBe('indeterminate');
		if (result.value.status !== 'indeterminate') return;
		expect(
			result.value.details.indeterminateEvidence.some(
				(entry) => entry.code === 'reason_coverage_incomplete',
			),
		).toBe(true);
	});

	it('returns revoked when delta CRL evidence overlays the complete CRL', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'Delta Revocation CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Delta Revocation CA' },
			subject: { commonName: 'delta-revoked.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			extensions: {
				crlDistributionPoints: [
					{
						distributionPoint: {
							type: 'fullName',
							fullName: [{ type: 'uri', value: 'http://example.test/delta-revocation.crl' }],
						},
					},
				],
			},
		});
		const certificate = unwrap(parseCertificatePem(leaf.pem));
		const completeCrl = await createCertificateRevocationList({
			issuer: { commonName: 'Delta Revocation CA' },
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			crlNumber: 4,
			issuingDistributionPoint: {
				distributionPoint: {
					type: 'fullName',
					fullName: [{ type: 'uri', value: 'http://example.test/delta-revocation.crl' }],
				},
			},
			nextUpdate: FAR_FUTURE_NEXT_UPDATE,
		});
		const deltaCrl = await createCertificateRevocationList({
			issuer: { commonName: 'Delta Revocation CA' },
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			crlNumber: 5,
			baseCrlNumber: 4,
			issuingDistributionPoint: {
				distributionPoint: {
					type: 'fullName',
					fullName: [{ type: 'uri', value: 'http://example.test/delta-revocation.crl' }],
				},
			},
			revokedCertificates: [
				{
					serialNumber: hexToBytes(certificate.serialNumberHex),
					reasonCode: 'cessationOfOperation',
				},
			],
			nextUpdate: FAR_FUTURE_NEXT_UPDATE,
		});

		expect(
			await checkCertificateRevocation({
				certificate,
				issuerCertificate: ca.certificate.pem,
				evidence: [{ kind: 'crl', crl: completeCrl.pem, deltaCrl: deltaCrl.pem }],
			}),
		).toMatchObject({
			ok: true,
			value: {
				status: 'revoked',
				kind: 'crl',
				revocationReason: 'cessationOfOperation',
			},
		});
	});

	it('returns revoked when indirect CRL evidence names the certificate issuer', async () => {
		const crlIssuer = await createSelfSignedCertificate({
			subject: { commonName: 'Indirect Revocation CRL Issuer' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const certificateIssuer = await createSelfSignedCertificate({
			subject: { commonName: 'Indirect Revocation Leaf Issuer' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const parsedCrlIssuer = unwrap(parseCertificatePem(crlIssuer.certificate.pem));
		const parsedCertificateIssuer = unwrap(parseCertificatePem(certificateIssuer.certificate.pem));
		const leafKeys = await generateKeyPair();
		const serialNumber = Uint8Array.of(0x44);
		const leaf = await createCertificate({
			issuer: { commonName: 'Indirect Revocation Leaf Issuer' },
			subject: { commonName: 'indirect-revoked.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: certificateIssuer.keyPair.privateKey,
			issuerCertificate: certificateIssuer.certificate.der,
			serialNumber,
			extensions: {
				crlDistributionPoints: [
					{
						distributionPoint: {
							type: 'fullName',
							fullName: [{ type: 'uri', value: 'http://example.test/indirect-revocation.crl' }],
						},
						crlIssuer: [{ type: 'directoryName', derHex: parsedCrlIssuer.subject.derHex }],
					},
				],
			},
		});
		const baseCrl = await createCertificateRevocationList({
			crlNumber: 1,
			issuer: { commonName: 'Indirect Revocation CRL Issuer' },
			signerPrivateKey: crlIssuer.keyPair.privateKey,
			issuerCertificate: crlIssuer.certificate.der,
			issuingDistributionPoint: {
				distributionPoint: {
					type: 'fullName',
					fullName: [{ type: 'uri', value: 'http://example.test/indirect-revocation.crl' }],
				},
				indirectCrl: true,
			},
			revokedCertificates: [{ serialNumber, reasonCode: 'keyCompromise' }],
			nextUpdate: FAR_FUTURE_NEXT_UPDATE,
		});
		const indirectCrl = await addRevokedEntryCertificateIssuers(
			baseCrl.der,
			crlIssuer.keyPair.privateKey,
			[
				{
					entryIndex: 0,
					names: [{ type: 'directoryName', derHex: parsedCertificateIssuer.subject.derHex }],
				},
			],
		);

		expect(
			await checkCertificateRevocation({
				certificate: leaf.pem,
				issuerCertificate: crlIssuer.certificate.pem,
				evidence: [{ kind: 'crl', crl: indirectCrl }],
			}),
		).toMatchObject({
			ok: true,
			value: {
				status: 'revoked',
				kind: 'crl',
				revocationReason: 'keyCompromise',
			},
		});
	});

	it('returns unknown when scoped CRL evidence does not match certificate distribution points', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'Scope Mismatch CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Scope Mismatch CA' },
			subject: { commonName: 'scope-mismatch.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			extensions: {
				crlDistributionPoints: [
					{
						distributionPoint: {
							type: 'fullName',
							fullName: [{ type: 'uri', value: 'http://example.test/scope-a.crl' }],
						},
					},
				],
			},
		});
		const certificate = unwrap(parseCertificatePem(leaf.pem));
		const mismatchedCrl = await createCertificateRevocationList({
			crlNumber: 1,
			issuer: { commonName: 'Scope Mismatch CA' },
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			issuingDistributionPoint: {
				distributionPoint: {
					type: 'fullName',
					fullName: [{ type: 'uri', value: 'http://example.test/scope-b.crl' }],
				},
			},
			revokedCertificates: [{ serialNumber: hexToBytes(certificate.serialNumberHex) }],
			nextUpdate: FAR_FUTURE_NEXT_UPDATE,
		});

		expect(
			await checkCertificateRevocation({
				certificate,
				issuerCertificate: ca.certificate.pem,
				evidence: [{ kind: 'crl', crl: mismatchedCrl.pem }],
			}),
		).toEqual({
			ok: true,
			value: {
				status: 'indeterminate',
				code: 'revocation_status_indeterminate',
				message: 'No revocation evidence established certificate status',
				details: {
					checkedSources: ['crl'],
					indeterminateEvidence: [
						{
							kind: 'crl',
							code: 'non_applicable',
							message:
								'certificate distribution points do not match the CRL issuing distribution point',
							reason: 'distribution_point_mismatch',
						},
					],
				},
			},
		});
	});

	it.each([
		{ exemption: 'noRevAvail', listed: false, evidence: true, status: 'skipped' },
		{ exemption: 'noRevAvail', listed: false, evidence: false, status: 'skipped' },
		{ exemption: 'nocheck', listed: true, evidence: true, status: 'revoked' },
		{ exemption: 'nocheck', listed: false, evidence: true, status: 'good' },
	] as const)(
		'checks a $exemption certificate (on the CRL $listed, evidence $evidence) as $status',
		async ({ exemption, listed, evidence, status }) => {
			const ca = await createSelfSignedCertificate({
				subject: { commonName: 'Exemption CA' },
				extensions: {
					basicConstraints: { ca: true, pathLength: 0 },
					keyUsage: ['keyCertSign', 'cRLSign'],
				},
			});
			const keys = await generateKeyPair();
			const leaf = await createCertificate({
				issuer: { commonName: 'Exemption CA' },
				subject: { commonName: 'exemption.example' },
				publicKey: keys.publicKey,
				signerPrivateKey: ca.keyPair.privateKey,
				issuerCertificate: ca.certificate.der,
				extensions:
					exemption === 'noRevAvail'
						? { noRevAvail: true }
						: { customExtensions: [OCSP_NOCHECK_EXTENSION] },
			});
			const serialNumber = hexToBytes(unwrap(parseCertificatePem(leaf.pem)).serialNumberHex);
			const crl = await createCertificateRevocationList({
				crlNumber: 1,
				issuer: { commonName: 'Exemption CA' },
				signerPrivateKey: ca.keyPair.privateKey,
				issuerCertificate: ca.certificate.der,
				...(listed ? { revokedCertificates: [{ serialNumber }] } : {}),
				nextUpdate: FAR_FUTURE_NEXT_UPDATE,
			});
			const result = await checkCertificateRevocation({
				certificate: leaf.pem,
				issuerCertificate: ca.certificate.pem,
				...(evidence ? { evidence: [{ kind: 'crl', crl: crl.der }] } : {}),
			});
			expect(result).toMatchObject({
				ok: true,
				value:
					status === 'skipped' ? { status, skipReason: 'no_rev_avail' } : { status, kind: 'crl' },
			});
		},
	);

	it('returns good when OCSP evidence is conclusive and CRL evidence is non-applicable', async () => {
		const { leaf, intermediate, intermediateKeys } = await issueChain();
		const certificate = unwrap(parseCertificatePem(leaf.pem));
		const issuerCertificate = unwrap(parseCertificatePem(intermediate.pem));
		const nonApplicableCrl = await createCertificateRevocationList({
			crlNumber: 1,
			issuer: { commonName: 'Verify Intermediate CA' },
			signerPrivateKey: intermediateKeys.privateKey,
			issuerCertificate: intermediate.der,
			issuingDistributionPoint: {
				onlyContainsCACerts: true,
			},
			nextUpdate: FAR_FUTURE_NEXT_UPDATE,
		});
		const ocspResponse = await createOcspResponse({
			signerPrivateKey: intermediateKeys.privateKey,
			signerCertificate: intermediate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: intermediate.pem,
					certStatus: 'good',
				},
			],
		});

		expect(
			await checkCertificateRevocation({
				certificate,
				issuerCertificate,
				evidence: [
					{
						kind: 'crl',
						crl: nonApplicableCrl.pem,
					},
					{
						kind: 'ocsp',
						response: ocspResponse.pem,
					},
				],
			}),
		).toEqual({
			ok: true,
			value: {
				status: 'good',
				kind: 'ocsp',
				message: 'Certificate is not revoked according to OCSP evidence',
			},
		});
	});

	it('returns revoked when OCSP evidence revokes the certificate', async () => {
		const { leaf, intermediate, intermediateKeys } = await issueChain();
		const certificate = unwrap(parseCertificatePem(leaf.pem));
		const issuerCertificate = unwrap(parseCertificatePem(intermediate.pem));
		const revokedAt = new Date('2024-02-01T00:00:00Z');
		const ocspResponse = await createOcspResponse({
			signerPrivateKey: intermediateKeys.privateKey,
			signerCertificate: intermediate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: intermediate.pem,
					certStatus: 'revoked',
					revokedAt,
					revocationReasonCode: 1,
				},
			],
		});

		expect(
			await checkCertificateRevocation({
				certificate,
				issuerCertificate,
				evidence: [{ kind: 'ocsp', response: ocspResponse.pem }],
			}),
		).toMatchObject({
			ok: true,
			value: {
				status: 'revoked',
				kind: 'ocsp',
				revocationReasonCode: 1n,
				revokedAt,
			},
		});
	});

	it('applies unrecognizedReasonCode to CRL and OCSP evidence with an unrecognized CRLReason', async () => {
		const { leaf, intermediate, intermediateKeys } = await issueChain();
		const certificate = unwrap(parseCertificatePem(leaf.pem));
		const issuerCertificate = unwrap(parseCertificatePem(intermediate.pem));
		const crl = await createCertificateRevocationList({
			crlNumber: 1,
			issuer: { commonName: 'Verify Intermediate CA' },
			signerPrivateKey: intermediateKeys.privateKey,
			issuerCertificate: intermediate.der,
			revokedCertificates: [
				{ serialNumber: hexToBytes(certificate.serialNumberHex), reasonCode: 'keyCompromise' },
			],
			nextUpdate: FAR_FUTURE_NEXT_UPDATE,
		});
		const unrecognizedCrl = await withRevokedEntryReasonCode(
			crl.der,
			intermediateKeys.privateKey,
			7,
		);
		const ocsp = (certStatus: 'good' | 'revoked') =>
			createOcspResponse({
				signerPrivateKey: intermediateKeys.privateKey,
				signerCertificate: intermediate.pem,
				responses: [
					certStatus === 'good'
						? { certificate: leaf.pem, issuerCertificate: intermediate.pem, certStatus }
						: {
								certificate: leaf.pem,
								issuerCertificate: intermediate.pem,
								certStatus,
								revokedAt: new Date('2024-02-01T00:00:00Z'),
								revocationReasonCode: 11,
							},
				],
			});
		const unrecognizedOcsp = (await ocsp('revoked')).der;
		const goodOcsp = (await ocsp('good')).der;
		const check = (
			evidence: readonly RevocationEvidenceInput[],
			unrecognizedReasonCode?: 'revoked' | 'reject',
		) =>
			checkCertificateRevocation({
				certificate,
				issuerCertificate,
				evidence,
				...(unrecognizedReasonCode === undefined ? {} : { unrecognizedReasonCode }),
			});

		expect(await check([{ kind: 'crl', crl: unrecognizedCrl }])).toMatchObject({
			ok: true,
			value: {
				status: 'revoked',
				kind: 'crl',
				revocationReason: { type: 'unrecognized', code: 7n },
			},
		});
		expect(await check([{ kind: 'ocsp', response: unrecognizedOcsp }])).toMatchObject({
			ok: true,
			value: { status: 'revoked', kind: 'ocsp', revocationReasonCode: 11n },
		});
		const rejectedSets: readonly (readonly RevocationEvidenceInput[])[] = [
			[
				{ kind: 'crl', crl: unrecognizedCrl },
				{ kind: 'ocsp', response: goodOcsp },
			],
			[
				{ kind: 'ocsp', response: unrecognizedOcsp },
				{ kind: 'ocsp', response: goodOcsp },
			],
		];
		for (const evidence of rejectedSets) {
			expect(await check(evidence, 'reject')).toMatchObject({
				ok: true,
				value: {
					status: 'indeterminate',
					code: 'revocation_status_indeterminate',
					details: {
						indeterminateEvidence: [expect.objectContaining({ code: 'reason_code_unrecognized' })],
					},
				},
			});
		}
	});

	it('returns unknown when OCSP validation itself fails', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Revocation OCSP Issuer' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const responderKeys = await generateKeyPair();
		const responder = await createCertificate({
			issuer: { commonName: 'Revocation OCSP Issuer' },
			subject: { commonName: 'Responder Without EKU' },
			publicKey: responderKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Revocation OCSP Issuer' },
			subject: { commonName: 'ocsp-invalid.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const ocspResponse = await createOcspResponse({
			signerPrivateKey: responderKeys.privateKey,
			signerCertificate: responder.pem,
			includedCertificates: [responder.pem],
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});

		expect(
			await checkCertificateRevocation({
				certificate: unwrap(parseCertificatePem(leaf.pem)),
				issuerCertificate: unwrap(parseCertificatePem(issuer.certificate.pem)),
				evidence: [{ kind: 'ocsp', response: ocspResponse.pem }],
			}),
		).toEqual({
			ok: true,
			value: {
				status: 'indeterminate',
				code: 'revocation_status_indeterminate',
				message: 'No revocation evidence established certificate status',
				details: {
					checkedSources: ['ocsp'],
					indeterminateEvidence: [
						{
							kind: 'ocsp',
							code: 'ocsp_signing_missing',
							message: 'Delegated OCSP responder lacks ocspSigning EKU',
						},
					],
				},
			},
		});
	});

	it.each([
		{ crl: 'clean', label: 'defaults', options: {}, status: 'revoked', ocspCode: undefined },
		{
			crl: 'none',
			label: 'defaults',
			options: {},
			status: 'indeterminate',
			ocspCode: 'responder_revocation_unknown',
		},
		{
			crl: 'none',
			label: "ocspResponderRevocation 'skip'",
			options: { ocspResponderRevocation: 'skip' },
			status: 'revoked',
			ocspCode: undefined,
		},
		{
			crl: 'open',
			label: 'defaults',
			options: {},
			status: 'indeterminate',
			ocspCode: 'responder_revocation_unknown',
		},
		{
			crl: 'open',
			label: 'crlMaxAgeMs',
			options: { crlMaxAgeMs: DAY_MS },
			status: 'revoked',
			ocspCode: undefined,
		},
		{
			crl: 'revokes responder',
			label: 'defaults',
			options: {},
			status: 'indeterminate',
			ocspCode: 'responder_revoked',
		},
		{
			crl: 'revokes responder',
			label: "unrecognizedReasonCode 'reject'",
			options: { unrecognizedReasonCode: 'reject' },
			status: 'indeterminate',
			ocspCode: 'responder_revocation_unknown',
		},
	] as const)(
		'checks a delegated responder against $crl CRL evidence under $label',
		async ({ crl, options, status, ocspCode }) => {
			const scoped = crl === 'revokes responder';
			const pointName = (name: string) => ({
				type: 'fullName' as const,
				fullName: [{ type: 'uri' as const, value: `http://example.test/${name}.crl` }],
			});
			const distributionPoint = (name: string) => ({
				crlDistributionPoints: [{ distributionPoint: pointName(name) }],
			});
			const ca = await createSelfSignedCertificate({
				subject: { commonName: 'Responder Evidence CA' },
				extensions: {
					basicConstraints: { ca: true, pathLength: 0 },
					keyUsage: ['keyCertSign', 'cRLSign'],
				},
			});
			const issue = async (commonName: string, extensions: CertificateExtensionsInput) => {
				const keys = await generateKeyPair();
				const built = await createCertificate({
					issuer: { commonName: 'Responder Evidence CA' },
					subject: { commonName },
					publicKey: keys.publicKey,
					signerPrivateKey: ca.keyPair.privateKey,
					issuerCertificate: ca.certificate.der,
					extensions,
				});
				return { keys, built };
			};
			const leaf = await issue(
				'responder-evidence.example',
				scoped ? distributionPoint('leaf') : {},
			);
			const responder = await issue('Responder Evidence responder', {
				extendedKeyUsage: ['ocspSigning'],
				...(scoped ? distributionPoint('responder') : {}),
			});
			const responderSerial = unwrap(parseCertificatePem(responder.built.pem)).serialNumberHex;
			const issued = await createCertificateRevocationList({
				crlNumber: 1,
				issuer: { commonName: 'Responder Evidence CA' },
				signerPrivateKey: ca.keyPair.privateKey,
				issuerCertificate: ca.certificate.der,
				...(scoped
					? {
							issuingDistributionPoint: { distributionPoint: pointName('responder') },
							revokedCertificates: [{ serialNumber: hexToBytes(responderSerial) }],
						}
					: {}),
				nextUpdate: FAR_FUTURE_NEXT_UPDATE,
			});
			const crlDer =
				crl === 'open'
					? await withoutCrlNextUpdate(issued.der, ca.keyPair.privateKey)
					: scoped
						? await withRevokedEntryReasonCode(issued.der, ca.keyPair.privateKey, 7)
						: issued.der;
			const response = await createOcspResponse({
				signerPrivateKey: responder.keys.privateKey,
				signerCertificate: responder.built.pem,
				includedCertificates: [responder.built.pem],
				responses: [
					{
						certificate: leaf.built.pem,
						issuerCertificate: ca.certificate.pem,
						certStatus: 'revoked',
						revokedAt: new Date('2024-02-01T00:00:00Z'),
					},
				],
			});
			const result = await checkCertificateRevocation({
				certificate: leaf.built.pem,
				issuerCertificate: ca.certificate.pem,
				evidence: [
					...(crl === 'none' ? [] : [{ kind: 'crl' as const, crl: crlDer }]),
					{ kind: 'ocsp', response: response.der },
				],
				...options,
			});
			expect(result).toMatchObject(
				ocspCode === undefined
					? { ok: true, value: { status, kind: 'ocsp' } }
					: {
							ok: true,
							value: {
								status,
								details: {
									indeterminateEvidence: expect.arrayContaining([
										expect.objectContaining({ kind: 'ocsp', code: ocspCode }),
									]),
								},
							},
						},
			);
		},
	);

	it.each([
		{ name: 'no delta CRL', base: {}, delta: undefined, expected: 'good' },
		{
			name: 'a delta CRL that revokes it',
			base: {},
			delta: { reason: 'keyCompromise' },
			expected: 'responder_revoked',
		},
		{
			name: 'a forged delta CRL that revokes it',
			base: {},
			delta: { reason: 'keyCompromise', forged: true },
			expected: 'good',
		},
		{
			name: 'a revoking delta CRL with a later base number',
			base: {},
			delta: { reason: 'keyCompromise', baseCrlNumber: 3 },
			expected: 'good',
		},
		{
			name: 'a revoking delta CRL for another scope',
			base: {},
			delta: { reason: 'keyCompromise', scope: 'leaf' },
			expected: 'good',
		},
		{
			name: 'a stale base CRL and a current revoking delta CRL',
			base: { stale: true },
			delta: { reason: 'keyCompromise' },
			expected: 'responder_revoked',
		},
		{
			name: 'a stale base CRL alone',
			base: { stale: true },
			delta: undefined,
			expected: 'responder_revocation_unknown',
		},
		{
			name: 'a stale base CRL that revokes it',
			base: { stale: true, reason: 'keyCompromise' },
			delta: undefined,
			expected: 'responder_revoked',
		},
		{
			name: 'a stale base CRL that holds it',
			base: { stale: true, reason: 'certificateHold' },
			delta: undefined,
			expected: 'responder_revocation_unknown',
		},
		{
			name: 'an expired delta CRL that revokes it',
			base: {},
			delta: { reason: 'keyCompromise', stale: true },
			expected: 'responder_revoked',
		},
		{
			name: 'an expired delta CRL that holds it',
			base: {},
			delta: { reason: 'certificateHold', stale: true },
			expected: 'good',
		},
		{
			name: 'a base CRL holding it',
			base: { reason: 'certificateHold' },
			delta: undefined,
			expected: 'responder_revoked',
		},
		{
			name: 'a base CRL holding it and a delta CRL removing the hold',
			base: { reason: 'certificateHold' },
			delta: { reason: 'removeFromCRL' },
			expected: 'good',
		},
		{
			name: 'a base CRL revoking it and a delta CRL trying to remove it',
			base: { reason: 'keyCompromise' },
			delta: { reason: 'removeFromCRL' },
			expected: 'responder_revoked',
		},
	] as const)('checks a delegated responder with $name', async ({ base, delta, expected }) => {
		const pointName = (name: string) => ({
			type: 'fullName' as const,
			fullName: [{ type: 'uri' as const, value: `http://example.test/${name}.crl` }],
		});
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'Responder Delta CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const issue = async (commonName: string, extensions: CertificateExtensionsInput) => {
			const keys = await generateKeyPair();
			const built = await createCertificate({
				issuer: { commonName: 'Responder Delta CA' },
				subject: { commonName },
				publicKey: keys.publicKey,
				signerPrivateKey: ca.keyPair.privateKey,
				issuerCertificate: ca.certificate.der,
				extensions,
			});
			return { keys, built };
		};
		const leaf = await issue('responder-delta.example', {
			crlDistributionPoints: [{ distributionPoint: pointName('leaf') }],
		});
		const responder = await issue('Responder Delta responder', {
			extendedKeyUsage: ['ocspSigning'],
			crlDistributionPoints: [{ distributionPoint: pointName('responder') }],
		});
		const serialNumber = hexToBytes(
			unwrap(parseCertificatePem(responder.built.pem)).serialNumberHex,
		);
		const now = Date.now();
		const attacker = await generateKeyPair();
		const crl = (fields: {
			readonly crlNumber: number;
			readonly baseCrlNumber?: number;
			readonly reason?: 'keyCompromise' | 'certificateHold' | 'removeFromCRL';
			readonly scope?: string;
			readonly stale?: boolean;
			readonly forged?: boolean;
			readonly thisUpdate: Date;
		}) =>
			createCertificateRevocationList({
				crlNumber: fields.crlNumber,
				...(fields.baseCrlNumber === undefined ? {} : { baseCrlNumber: fields.baseCrlNumber }),
				issuer: { commonName: 'Responder Delta CA' },
				signerPrivateKey: fields.forged === true ? attacker.privateKey : ca.keyPair.privateKey,
				issuerCertificate: ca.certificate.der,
				thisUpdate: fields.thisUpdate,
				nextUpdate: fields.stale === true ? new Date(now - 60 * 60 * 1000) : FAR_FUTURE_NEXT_UPDATE,
				issuingDistributionPoint: { distributionPoint: pointName(fields.scope ?? 'responder') },
				...(fields.reason === undefined
					? {}
					: { revokedCertificates: [{ serialNumber, reasonCode: fields.reason }] }),
			});
		const baseCrl = await crl({
			crlNumber: 1,
			thisUpdate: new Date(now - 3 * 60 * 60 * 1000),
			...base,
		});
		const deltaCrl =
			delta === undefined
				? undefined
				: await crl({
						crlNumber: 4,
						baseCrlNumber: 1,
						thisUpdate: new Date(now - ('stale' in delta ? 2 * 60 : 30) * 60 * 1000),
						...delta,
					});
		const response = await createOcspResponse({
			signerPrivateKey: responder.keys.privateKey,
			signerCertificate: responder.built.pem,
			includedCertificates: [responder.built.pem],
			responses: [
				{ certificate: leaf.built.pem, issuerCertificate: ca.certificate.pem, certStatus: 'good' },
			],
		});
		const result = await checkCertificateRevocation({
			certificate: leaf.built.pem,
			issuerCertificate: ca.certificate.pem,
			evidence: [
				{
					kind: 'crl',
					crl: baseCrl.der,
					...(deltaCrl === undefined ? {} : { deltaCrl: deltaCrl.der }),
				},
				{ kind: 'ocsp', response: response.der },
			],
		});
		expect(result).toMatchObject(
			expected === 'good'
				? { ok: true, value: { status: 'good', kind: 'ocsp' } }
				: {
						ok: true,
						value: {
							status: 'indeterminate',
							details: {
								indeterminateEvidence: expect.arrayContaining([
									expect.objectContaining({ kind: 'ocsp', code: expected }),
								]),
							},
						},
					},
		);
	});

	it('returns unknown when OCSP response omits the target certificate status', async () => {
		const { leaf, intermediate, intermediateKeys } = await issueChain();
		const otherLeafKeys = await generateKeyPair();
		const otherLeaf = await createCertificate({
			issuer: { commonName: 'Verify Intermediate CA' },
			subject: { commonName: 'other-ocsp-status.example' },
			publicKey: otherLeafKeys.publicKey,
			signerPrivateKey: intermediateKeys.privateKey,
			issuerCertificate: intermediate.der,
		});
		const ocspResponse = await createOcspResponse({
			signerPrivateKey: intermediateKeys.privateKey,
			signerCertificate: intermediate.pem,
			responses: [
				{
					certificate: otherLeaf.pem,
					issuerCertificate: intermediate.pem,
					certStatus: 'good',
				},
			],
		});

		expect(
			await checkCertificateRevocation({
				certificate: unwrap(parseCertificatePem(leaf.pem)),
				issuerCertificate: unwrap(parseCertificatePem(intermediate.pem)),
				evidence: [{ kind: 'ocsp', response: ocspResponse.pem }],
			}),
		).toEqual({
			ok: true,
			value: {
				status: 'indeterminate',
				code: 'revocation_status_indeterminate',
				message: 'No revocation evidence established certificate status',
				details: {
					checkedSources: ['ocsp'],
					indeterminateEvidence: [
						{
							kind: 'ocsp',
							code: 'certificate_status_missing',
							message:
								'OCSP response does not include certificate status for the target certificate',
						},
					],
				},
			},
		});
	});

	it('returns unknown with indeterminate evidence details when no source is conclusive', async () => {
		const { leaf, intermediate, intermediateKeys } = await issueChain();
		const certificate = unwrap(parseCertificatePem(leaf.pem));
		const issuerCertificate = unwrap(parseCertificatePem(intermediate.pem));
		const nonApplicableCrl = await createCertificateRevocationList({
			crlNumber: 1,
			issuer: { commonName: 'Verify Intermediate CA' },
			signerPrivateKey: intermediateKeys.privateKey,
			issuerCertificate: intermediate.der,
			issuingDistributionPoint: {
				onlyContainsCACerts: true,
			},
			nextUpdate: FAR_FUTURE_NEXT_UPDATE,
		});
		const unknownOcspResponse = await createOcspResponse({
			signerPrivateKey: intermediateKeys.privateKey,
			signerCertificate: intermediate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: intermediate.pem,
					certStatus: 'unknown',
				},
			],
		});

		expect(
			await checkCertificateRevocation({
				certificate,
				issuerCertificate,
				evidence: [
					{
						kind: 'crl',
						crl: nonApplicableCrl.pem,
					},
					{
						kind: 'ocsp',
						response: unknownOcspResponse.pem,
					},
				],
			}),
		).toEqual({
			ok: true,
			value: {
				status: 'indeterminate',
				code: 'revocation_status_indeterminate',
				message: 'No revocation evidence established certificate status',
				details: {
					checkedSources: ['crl', 'ocsp'],
					indeterminateEvidence: [
						{
							kind: 'crl',
							code: 'non_applicable',
							message: 'CRL only applies to CA certificates',
							reason: 'certificate_scope_mismatch',
						},
						{
							kind: 'ocsp',
							code: 'certificate_status_unknown',
							message: 'OCSP responder returned certificate status unknown',
						},
					],
				},
			},
		});
	});

	it('discovers OCSP responder URIs from certificate AIA metadata', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'AIA OCSP CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'AIA OCSP CA' },
			subject: { commonName: 'aia-ocsp.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			extensions: {
				authorityInfoAccess: [
					{ method: 'ocsp', location: { type: 'uri', value: 'http://ocsp-1.example.test' } },
					{
						method: 'caIssuers',
						location: { type: 'uri', value: 'http://issuer.example.test/ca.der' },
					},
					{ method: 'ocsp', location: { type: 'uri', value: 'http://ocsp-1.example.test' } },
					{ method: 'ocsp', location: { type: 'uri', value: 'http://ocsp-2.example.test' } },
				],
			},
		});

		expect(getCertificateOcspResponderUris(leaf.pem)).toEqual([
			'http://ocsp-1.example.test',
			'http://ocsp-2.example.test',
		]);
	});

	it('drops a non-URI OCSP location parsed from a non-conformant certificate', async () => {
		const { sequence, objectIdentifier, tlv } = await import('#micro509/internal/asn1/der');
		const { OIDS } = await import('#micro509/internal/asn1/oids');
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Raw AIA CA' },
			extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign'] },
		});
		const leafKeys = await generateKeyPair();
		// An OCSP dNSName location is non-conformant (RFC 6960 §3.1). The builder
		// rejects it through both the typed field and customExtensions, so splice the
		// AIA into the signed certificate to exercise the discovery filter.
		const aiaDer = sequence([
			sequence([
				objectIdentifier(OIDS.ocspAccessMethod),
				tlv(0x82, new TextEncoder().encode('ocsp.example.test')),
			]),
			sequence([
				objectIdentifier(OIDS.ocspAccessMethod),
				tlv(0x86, new TextEncoder().encode('http://ocsp.example.test')),
			]),
		]);
		const leaf = await createCertificateWithRawExtensions({
			issuer: { commonName: 'Raw AIA CA' },
			subject: { commonName: 'raw-aia.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			extensions: { customExtensions: [{ oid: OIDS.authorityInfoAccess, value: aiaDer }] },
		});
		expect(getCertificateOcspResponderUris(leaf.pem)).toEqual(['http://ocsp.example.test']);
	});

	it('getCertificateOcspResponderUris fails closed for malformed certificate input', () => {
		expect(getCertificateOcspResponderUris(Uint8Array.of(0xff, 0xff))).toEqual([]);
	});

	it('getCertificateOcspResponderUris ignores tampered parsed certificate AIA fields', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Tampered AIA OCSP CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Tampered AIA OCSP CA' },
			subject: { commonName: 'tampered-aia-ocsp.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			extensions: {
				authorityInfoAccess: [
					{ method: 'ocsp', location: { type: 'uri', value: 'http://real-ocsp.example.test' } },
				],
			},
		});
		const parsedLeaf = unwrap(parseCertificatePem(leaf.pem));
		const tamperedLeaf = {
			...parsedLeaf,
			authorityInfoAccess: [
				{
					method: 'ocsp' as const,
					location: { type: 'uri' as const, value: 'http://attacker.example.test' },
				},
			],
		};

		expect(getCertificateOcspResponderUris(tamperedLeaf)).toEqual([
			'http://real-ocsp.example.test',
		]);
	});

	it('resolves configured responders ahead of AIA discovery', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Configured OCSP CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const responderKeys = await generateKeyPair();
		const responder = await createCertificate({
			issuer: { commonName: 'Configured OCSP CA' },
			subject: { commonName: 'Local OCSP Responder' },
			publicKey: responderKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['ocspSigning'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Configured OCSP CA' },
			subject: { commonName: 'configured-ocsp.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			extensions: {
				authorityInfoAccess: [
					{ method: 'ocsp', location: { type: 'uri', value: 'http://ocsp-aia.example.test' } },
					{
						method: 'ocsp',
						location: { type: 'uri', value: 'http://ocsp-configured.example.test' },
					},
				],
			},
		});

		expect(
			resolveOcspResponderCandidates({
				certificate: unwrap(parseCertificatePem(leaf.pem)),
				configuredResponders: [
					{
						uri: 'http://ocsp-configured.example.test',
						responderCertificate: responder.pem,
					},
					{ uri: 'http://ocsp-local-only.example.test' },
					{ uri: 'http://ocsp-local-only.example.test' },
				],
			}),
		).toEqual([
			{
				source: 'configured',
				uri: 'http://ocsp-configured.example.test',
				responderCertificate: responder.pem,
			},
			{
				source: 'configured',
				uri: 'http://ocsp-local-only.example.test',
			},
			{
				source: 'authorityInfoAccess',
				uri: 'http://ocsp-aia.example.test',
			},
		]);
	});

	it('resolveOcspResponderCandidates preserves configured responders for malformed certificate input', () => {
		expect(
			resolveOcspResponderCandidates({
				certificate: Uint8Array.of(0xff, 0xff),
				configuredResponders: [{ uri: 'http://configured-only.example.test' }],
			}),
		).toEqual([{ source: 'configured', uri: 'http://configured-only.example.test' }]);
	});
});
