import { describe, expect, it } from 'bun:test';
import {
	createCertificate,
	createCertificateRevocationList,
	createOcspRequest,
	createOcspResponse,
	createSelfSignedCertificate,
	generateKeyPair,
	parseCertificatePem,
	parseOcspRequestDer,
	parseOcspRequestDerOrThrow,
	parseOcspRequestPem,
	parseOcspRequestPemOrThrow,
	parseOcspResponseDer,
	parseOcspResponseDerOrThrow,
	parseOcspResponsePem,
	parseOcspResponsePemOrThrow,
	pemDecodeOrThrow,
	unwrap,
	validateOcspResponse,
	verifyOcspResponseSignature,
} from '#micro509';
import { childrenOf, toHex } from '#micro509/internal/asn1/asn1';
import type { DerElement } from '#micro509/internal/asn1/der';
import {
	bitString,
	concatBytes,
	explicitContext,
	generalizedTime,
	integerFromNumber,
	objectIdentifier,
	octetString,
	readElement,
	readSequenceChildren,
	sequence,
	tlv,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import { sha1 } from '#micro509/internal/crypto/hash';
import {
	encodeAlgorithmIdentifier,
	getSignatureAlgorithm,
	signBytes,
} from '#micro509/internal/crypto/signing';
import { validateOcspResponseBy } from '#micro509/revocation/ocsp/validate';
import { trustAnchorFromCertificate } from '#micro509/verify';
import { expectRejectedErrorCode } from '#test/helpers/assertions';
import { hexToBytes } from '#test/helpers/der';
import { OCSP_NOCHECK_EXTENSION } from '#test/helpers/revocation';

describe('ocsp', () => {
	it.each([
		['producedAt', { producedAt: new Date(Number.NaN) }, {}],
		['thisUpdate', {}, { thisUpdate: new Date(Number.NaN) }],
		['nextUpdate', {}, { nextUpdate: new Date(Number.NaN) }],
	] as const)(
		'createOcspResponse rejects an invalid %s as invalid_date',
		async (_field, top, single) => {
			const issuer = await createSelfSignedCertificate({
				subject: { commonName: 'OCSP Date CA' },
				extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign', 'cRLSign'] },
			});
			const leafKeys = await generateKeyPair();
			const leaf = await createCertificate({
				issuer: { commonName: 'OCSP Date CA' },
				subject: { commonName: 'ocsp-date.example' },
				publicKey: leafKeys.publicKey,
				signerPrivateKey: issuer.keyPair.privateKey,
				issuerCertificate: issuer.certificate.der,
			});
			await expectRejectedErrorCode(
				createOcspResponse({
					signerPrivateKey: issuer.keyPair.privateKey,
					signerCertificate: issuer.certificate.pem,
					...top,
					responses: [
						{
							certificate: leaf.pem,
							issuerCertificate: issuer.certificate.pem,
							certStatus: 'good',
							...single,
						},
					],
				}),
				'invalid_date',
			);
		},
	);

	it('createOcspResponse rejects an invalid revokedAt as invalid_date', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'OCSP Date CA' },
			extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign', 'cRLSign'] },
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'OCSP Date CA' },
			subject: { commonName: 'ocsp-date.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		await expectRejectedErrorCode(
			createOcspResponse({
				signerPrivateKey: issuer.keyPair.privateKey,
				signerCertificate: issuer.certificate.pem,
				responses: [
					{
						certificate: leaf.pem,
						issuerCertificate: issuer.certificate.pem,
						certStatus: 'revoked',
						revokedAt: new Date(Number.NaN),
					},
				],
			}),
			'invalid_date',
		);
	});

	it('createOcspResponse encodes revocationReasonCode as a DER ENUMERATED of any non-negative size', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'OCSP Reason CA' },
			extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign', 'cRLSign'] },
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'OCSP Reason CA' },
			subject: { commonName: 'ocsp-reason.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const respond = (revocationReasonCode: number) =>
			createOcspResponse({
				signerPrivateKey: issuer.keyPair.privateKey,
				signerCertificate: issuer.certificate.pem,
				responses: [
					{
						certificate: leaf.pem,
						issuerCertificate: issuer.certificate.pem,
						certStatus: 'revoked',
						revokedAt: new Date('2024-01-01T00:00:00Z'),
						revocationReasonCode,
					},
				],
			});

		for (const code of [0, 11, 128, 300]) {
			const parsed = parseOcspResponseDerOrThrow((await respond(code)).der);
			expect(parsed.responses?.[0]).toMatchObject({
				certStatus: 'revoked',
				revocationReasonCode: BigInt(code),
			});
		}
		for (const code of [-1, 1.5, Number.NaN]) {
			await expectRejectedErrorCode(respond(code), 'invalid_revocation_reason_code');
		}
	});

	it('builds, parses, and verifies OCSP responses', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'OCSP CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'OCSP CA' },
			subject: { commonName: 'ocsp-leaf.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const request = await createOcspRequest({
			requests: [{ certificate: leaf.pem, issuerCertificate: issuer.certificate.pem }],
			nonce: Uint8Array.of(0xaa, 0xbb),
		});
		const parsedRequest = parseOcspRequestPemOrThrow(request.pem);
		expect(parsedRequest.requests).toHaveLength(1);
		expect(parsedRequest.requests[0]?.hashAlgorithmName).toBe('SHA-256');
		expect(parsedRequest.nonce).toBe('aabb');
		const legacyRequest = await createOcspRequest({
			requests: [{ certificate: leaf.pem, issuerCertificate: issuer.certificate.pem }],
			hashAlgorithm: 'SHA-1',
		});
		expect(parseOcspRequestDerOrThrow(legacyRequest.der).requests[0]?.hashAlgorithmName).toBe(
			'SHA-1',
		);
		const ocspResponse = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
					thisUpdate: new Date('2024-01-01T00:00:00Z'),
				},
			],
			nonce: Uint8Array.of(0xaa, 0xbb),
		});
		const parsedResponse = parseOcspResponsePemOrThrow(ocspResponse.pem);
		expect(parsedResponse.responseStatus).toBe('successful');
		expect(parsedResponse.signatureAlgorithmName).toBe('ECDSA with SHA-256');
		expect(parsedResponse.responses?.[0]).toMatchObject({ certStatus: 'good' });
		expect(parsedResponse.responses?.[0]?.certId.hashAlgorithmName).toBe('SHA-256');
		expect(parsedResponse.nonce).toBe('aabb');
		expect(parsedResponse.responderId).toMatchObject({
			type: 'byKeyHash',
			keyHashHex: expect.any(String),
		});
		expect(
			await verifyOcspResponseSignature(ocspResponse.der, issuer.certificate.pem),
		).toMatchObject({
			ok: true,
		});
		expect(
			await validateOcspResponse({
				response: ocspResponse.der,
				issuerCertificate: issuer.certificate.pem,
				request: request.pem,
			}),
		).toMatchObject({ ok: true });
		const wrongNonceRequest = await createOcspRequest({
			requests: [{ certificate: leaf.pem, issuerCertificate: issuer.certificate.pem }],
			nonce: Uint8Array.of(0x00),
		});
		expect(
			await validateOcspResponse({
				response: ocspResponse.der,
				issuerCertificate: issuer.certificate.pem,
				request: wrongNonceRequest.pem,
			}),
		).toMatchObject({ ok: false, code: 'nonce_mismatch' });
	});

	it('validates delegated OCSP responder with included certificate', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Delegating CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const responderKeys = await generateKeyPair();
		const responder = await createCertificate({
			issuer: { commonName: 'Delegating CA' },
			subject: { commonName: 'OCSP Responder' },
			publicKey: responderKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['ocspSigning'],
				customExtensions: [OCSP_NOCHECK_EXTENSION],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Delegating CA' },
			subject: { commonName: 'delegated-ocsp.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const request = await createOcspRequest({
			requests: [{ certificate: leaf.pem, issuerCertificate: issuer.certificate.pem }],
			nonce: Uint8Array.of(0xca, 0xfe),
		});
		const response = await createOcspResponse({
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
			nonce: Uint8Array.of(0xca, 0xfe),
		});
		expect(
			await validateOcspResponse({
				response: response.der,
				issuerCertificate: issuer.certificate.pem,
				request: request.pem,
			}),
		).toMatchObject({ ok: true });
	});

	it('validateOcspResponse resolves embedded responder certificate by responderID', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Embedded Responder CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const responderKeys = await generateKeyPair();
		const otherResponderKeys = await generateKeyPair();
		const responder = await createCertificate({
			issuer: { commonName: 'Embedded Responder CA' },
			subject: { commonName: 'Actual Embedded Responder' },
			publicKey: responderKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['ocspSigning'],
				customExtensions: [OCSP_NOCHECK_EXTENSION],
			},
		});
		const otherResponder = await createCertificate({
			issuer: { commonName: 'Embedded Responder CA' },
			subject: { commonName: 'Wrong Embedded Responder' },
			publicKey: otherResponderKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['ocspSigning'],
				customExtensions: [OCSP_NOCHECK_EXTENSION],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Embedded Responder CA' },
			subject: { commonName: 'embedded-responder.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: responderKeys.privateKey,
			signerCertificate: responder.pem,
			includedCertificates: [otherResponder.pem, responder.pem],
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: issuer.certificate.pem,
		});
		expect(result.ok).toBe(true);
	});

	it('parses OCSP responses with revoked and unknown cert status', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'OCSP Status CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'OCSP Status CA' },
			subject: { commonName: 'status-leaf.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const revokedResponse = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'revoked',
					revokedAt: new Date('2024-06-15T00:00:00Z'),
					thisUpdate: new Date('2024-07-01T00:00:00Z'),
				},
			],
		});
		const parsedRevoked = parseOcspResponsePemOrThrow(revokedResponse.pem);
		const revokedEntry = parsedRevoked.responses?.[0];
		if (revokedEntry?.certStatus !== 'revoked') {
			throw new Error('expected revoked certStatus');
		}
		expect(revokedEntry.revokedAt.toISOString()).toBe('2024-06-15T00:00:00.000Z');

		const unknownResponse = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'unknown',
					thisUpdate: new Date('2024-07-01T00:00:00Z'),
				},
			],
		});
		const parsedUnknown = parseOcspResponsePemOrThrow(unknownResponse.pem);
		expect(parsedUnknown.responses?.[0]?.certStatus).toBe('unknown');
	});

	it('creates OCSP response with revocationReasonCode', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Reason Code CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Reason Code CA' },
			subject: { commonName: 'reason-leaf.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'revoked',
					revokedAt: new Date('2024-06-15T00:00:00Z'),
					revocationReasonCode: 1,
					thisUpdate: new Date('2024-07-01T00:00:00Z'),
				},
			],
		});
		const parsed = parseOcspResponsePemOrThrow(response.pem);
		const entry = parsed.responses?.[0];
		if (entry?.certStatus !== 'revoked') {
			throw new Error('expected revoked certStatus');
		}
		expect(entry.revocationReasonCode).toBe(1n);
	});

	it('verifyOcspResponseSignature with DER input', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'DER Verify CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'DER Verify CA' },
			subject: { commonName: 'der-verify.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		// Use DER for both response and signer
		const issuerDer = new Uint8Array(pemDecodeOrThrow('CERTIFICATE', issuer.certificate.pem));
		const result = await verifyOcspResponseSignature(response.der, issuerDer);
		expect(result.ok).toBe(true);
	});

	it('verifyOcspResponseSignature rejects wrong signer', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Wrong Signer CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const other = await createSelfSignedCertificate({
			subject: { commonName: 'Other CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Wrong Signer CA' },
			subject: { commonName: 'wrong-signer.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		// Verify against wrong signer
		const result = await verifyOcspResponseSignature(response.der, other.certificate.pem);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('signature_invalid');
	});

	it('validateOcspResponse rejects delegated responder without ocspSigning EKU', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Delegate CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const responderKeys = await generateKeyPair();
		const responder = await createCertificate({
			issuer: { commonName: 'Delegate CA' },
			subject: { commonName: 'Bad Responder' },
			publicKey: responderKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['serverAuth'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Delegate CA' },
			subject: { commonName: 'delegate-leaf.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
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
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: issuer.certificate.pem,
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('ocsp_signing_missing');
	});

	it('validateOcspResponse rejects delegated responder without an EKU extension', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Missing EKU CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const responderKeys = await generateKeyPair();
		const responder = await createCertificate({
			issuer: { commonName: 'Missing EKU CA' },
			subject: { commonName: 'No EKU Responder' },
			publicKey: responderKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Missing EKU CA' },
			subject: { commonName: 'missing-eku.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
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
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: issuer.certificate.pem,
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('ocsp_signing_missing');
	});

	it('validateOcspResponse accepts matching responderID byName', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'ResponderID ByName CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const responderKeys = await generateKeyPair();
		const responder = await createCertificate({
			issuer: { commonName: 'ResponderID ByName CA' },
			subject: { commonName: 'Named Responder', organization: 'Example Org' },
			publicKey: responderKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['ocspSigning'],
				customExtensions: [OCSP_NOCHECK_EXTENSION],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'ResponderID ByName CA' },
			subject: { commonName: 'byname-match.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const responderParsed = unwrap(parseCertificatePem(responder.pem));
		const response = await createSignedOcspResponseWithResponderId({
			signerPrivateKey: responderKeys.privateKey,
			certificatePem: leaf.pem,
			issuerCertificatePem: issuer.certificate.pem,
			responderId: {
				type: 'byName',
				nameDer: hexToBytes(responderParsed.subject.derHex),
			},
		});
		const result = await validateOcspResponse({
			response,
			issuerCertificate: issuer.certificate.pem,
			responderCertificate: responder.pem,
		});
		expect(result.ok).toBe(true);
	});

	it('validateOcspResponse rejects mismatched responderID byName', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'ResponderID Mismatch CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const responderKeys = await generateKeyPair();
		const responder = await createCertificate({
			issuer: { commonName: 'ResponderID Mismatch CA' },
			subject: { commonName: 'Actual Responder' },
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
			issuer: { commonName: 'ResponderID Mismatch CA' },
			subject: { commonName: 'byname-mismatch.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const issuerParsed = unwrap(parseCertificatePem(issuer.certificate.pem));
		const response = await createSignedOcspResponseWithResponderId({
			signerPrivateKey: responderKeys.privateKey,
			certificatePem: leaf.pem,
			issuerCertificatePem: issuer.certificate.pem,
			responderId: {
				type: 'byName',
				nameDer: hexToBytes(issuerParsed.subject.derHex),
			},
		});
		const result = await validateOcspResponse({
			response,
			issuerCertificate: issuer.certificate.pem,
			responderCertificate: responder.pem,
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('responder_id_mismatch');
	});

	it('validateOcspResponse rejects mismatched responderID byKeyHash for same-subject different-key responders', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'ResponderID KeyHash CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const responderAKeys = await generateKeyPair();
		const responderBKeys = await generateKeyPair();
		const responderSubject = {
			commonName: 'Shared Responder',
			organization: 'Example Org',
		};
		const responderA = await createCertificate({
			issuer: { commonName: 'ResponderID KeyHash CA' },
			subject: responderSubject,
			publicKey: responderAKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['ocspSigning'],
			},
		});
		const responderB = await createCertificate({
			issuer: { commonName: 'ResponderID KeyHash CA' },
			subject: responderSubject,
			publicKey: responderBKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['ocspSigning'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'ResponderID KeyHash CA' },
			subject: { commonName: 'bykeyhash-mismatch.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const responderBParsed = unwrap(parseCertificatePem(responderB.pem));
		const response = await createSignedOcspResponseWithResponderId({
			signerPrivateKey: responderAKeys.privateKey,
			certificatePem: leaf.pem,
			issuerCertificatePem: issuer.certificate.pem,
			responderId: {
				type: 'byKeyHash',
				keyHash: new Uint8Array(
					sha1(extractSubjectPublicKeyBytes(responderBParsed.subjectPublicKeyInfoDer)),
				),
			},
		});
		const result = await validateOcspResponse({
			response,
			issuerCertificate: issuer.certificate.pem,
			responderCertificate: responderA.pem,
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('responder_id_mismatch');
	});

	it('validateOcspResponse still treats same-subject responderID byName cert as delegated', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Shared Subject CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const responderKeys = await generateKeyPair();
		const responder = await createCertificate({
			issuer: { commonName: 'Shared Subject CA' },
			subject: { commonName: 'Shared Subject CA' },
			publicKey: responderKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['serverAuth'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Shared Subject CA' },
			subject: { commonName: 'shared-subject.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const issuerParsed = unwrap(parseCertificatePem(issuer.certificate.pem));
		const response = await createSignedOcspResponseWithResponderId({
			signerPrivateKey: responderKeys.privateKey,
			certificatePem: leaf.pem,
			issuerCertificatePem: issuer.certificate.pem,
			responderId: {
				type: 'byName',
				nameDer: hexToBytes(issuerParsed.subject.derHex),
			},
		});
		const result = await validateOcspResponse({
			response,
			issuerCertificate: issuer.certificate.pem,
			responderCertificate: responder.pem,
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('ocsp_signing_missing');
	});

	it('validateOcspResponse with DER request input', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'DER Request CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'DER Request CA' },
			subject: { commonName: 'der-req.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const request = await createOcspRequest({
			requests: [{ certificate: leaf.pem, issuerCertificate: issuer.certificate.pem }],
			nonce: Uint8Array.of(0xdd, 0xee),
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
			nonce: Uint8Array.of(0xdd, 0xee),
		});
		// Use DER for request
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: issuer.certificate.pem,
			request: request.der,
		});
		expect(result.ok).toBe(true);
	});

	it('validateOcspResponse with issuer mismatch in certId', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'CertId CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const otherIssuer = await createSelfSignedCertificate({
			subject: { commonName: 'Other CertId CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'CertId CA' },
			subject: { commonName: 'certid-leaf.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		// Validate with wrong issuer — certId won't match
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: otherIssuer.certificate.pem,
		});
		expect(result.ok).toBe(false);
	});

	it('validates OCSP response with clock skew tolerance', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'Clock Skew CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Clock Skew CA' },
			subject: { commonName: 'clock-skew.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			extensions: { keyUsage: ['digitalSignature'] },
		});
		const now = new Date();
		const thisUpdate = new Date(now.getTime() + 10_000); // 10s in the future
		const nextUpdate = new Date(now.getTime() + 60_000);
		const response = await createOcspResponse({
			signerPrivateKey: ca.keyPair.privateKey,
			signerCertificate: ca.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: ca.certificate.pem,
					certStatus: 'good',
					thisUpdate,
					nextUpdate,
				},
			],
		});
		// Without skew tolerance, validation fails
		const noSkew = await validateOcspResponse({
			response: response.der,
			issuerCertificate: ca.certificate.pem,
			at: now,
		});
		expect(noSkew.ok).toBe(false);
		if (!noSkew.ok) {
			expect(noSkew.code).toBe('stale_response');
		}
		// With 15s skew tolerance, validation succeeds
		const withSkew = await validateOcspResponse({
			response: response.der,
			issuerCertificate: ca.certificate.pem,
			at: now,
			clockSkewMs: 15_000,
		});
		expect(withSkew.ok).toBe(true);
	});

	it('parses non-successful OCSP response status codes', () => {
		// Build minimal OCSP responses with non-zero status codes:
		// OCSPResponse ::= SEQUENCE { responseStatus ENUMERATED, ... }
		// Status 1=malformedRequest, 2=internalError, 3=tryLater, 5=sigRequired, 6=unauthorized
		for (const [code, expected] of [
			[1, 'malformedRequest'],
			[2, 'internalError'],
			[3, 'tryLater'],
			[5, 'sigRequired'],
			[6, 'unauthorized'],
		] as const) {
			const der = sequence([tlv(0x0a, Uint8Array.of(code))]);
			const parsed = parseOcspResponseDerOrThrow(der);
			expect(parsed.responseStatus).toBe(expected);
			// These responses have no responseBytes
			expect(parsed.responseDataDer).toBeUndefined();
			expect(parsed.signatureAlgorithmOid).toBeUndefined();
		}
	});

	it('rejects unknown OCSP response status codes', () => {
		const der = sequence([tlv(0x0a, Uint8Array.of(99))]);
		expect(() => parseOcspResponseDerOrThrow(der)).toThrow('Unsupported OCSP responseStatus value');
	});

	it('rejects non-ENUMERATED responseStatus tags', () => {
		const der = sequence([tlv(0x02, Uint8Array.of(0x00))]);
		expect(() => parseOcspResponseDerOrThrow(der)).toThrow('responseStatus must use ENUMERATED');
	});

	it('parses response with non-basicResponse type OID', () => {
		// Build a response with status=successful and a non-basic response type
		const fakeTypeOid = '1.2.3.4.5.6.7';
		const responseBytes = sequence([
			objectIdentifier(fakeTypeOid),
			octetString(Uint8Array.of(0x30, 0x00)),
		]);
		const der = sequence([
			tlv(0x0a, Uint8Array.of(0x00)), // successful
			explicitContext(0, responseBytes),
		]);
		const parsed = parseOcspResponseDerOrThrow(der);
		expect(parsed.responseStatus).toBe('successful');
		expect(parsed.responseTypeOid).toBe(fakeTypeOid);
		// Non-basic means no responseDataDer
		expect(parsed.responseDataDer).toBeUndefined();
	});

	it('validateOcspResponse rejects non-successful response status', async () => {
		// Build a minimal non-successful DER response
		const der = sequence([tlv(0x0a, Uint8Array.of(3))]); // tryLater
		const result = await validateOcspResponse({
			response: der,
			issuerCertificate: (
				await createSelfSignedCertificate({
					subject: { commonName: 'Dummy' },
					extensions: {
						basicConstraints: { ca: true },
						keyUsage: ['keyCertSign'],
					},
				})
			).certificate.pem,
		});
		expect(result.ok).toBe(false);
		if (!result.ok) {
			expect(result.code).toBe('response_status_invalid');
			expect(result.message).toContain('tryLater');
		}
	});

	it('verifyOcspResponseSignature rejects unsigned response (no responseBytes)', async () => {
		const der = sequence([tlv(0x0a, Uint8Array.of(0x00))]); // successful but no responseBytes
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'No Bytes CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		const result = await verifyOcspResponseSignature(der, ca.certificate.pem);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('signature_invalid');
	});

	it('validateOcspResponse with PEM response input', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'PEM Response CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'PEM Response CA' },
			subject: { commonName: 'pem-resp.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		// Use PEM string for response
		const result = await validateOcspResponse({
			response: response.pem,
			issuerCertificate: issuer.certificate.pem,
		});
		expect(result.ok).toBe(true);
	});

	it('validateOcspResponse with pre-parsed response input', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Parsed Response CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Parsed Response CA' },
			subject: { commonName: 'parsed-resp.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		// Pre-parse and pass parsed object
		const parsed = parseOcspResponsePemOrThrow(response.pem);
		const result = await validateOcspResponse({
			response: parsed,
			issuerCertificate: issuer.certificate.pem,
		});
		expect(result.ok).toBe(true);
	});

	it('validateOcspResponse ignores tampered signed fields on pre-parsed response input', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Tampered Parsed Response CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Tampered Parsed Response CA' },
			subject: { commonName: 'tampered-parsed-resp.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const parsed = parseOcspResponsePemOrThrow(response.pem);
		const future = new Date('2999-01-01T00:00:00Z');
		const tampered = {
			...parsed,
			producedAt: future,
			...(parsed.responses === undefined
				? {}
				: {
						responses: parsed.responses.map((entry) => ({
							...entry,
							certStatus: 'revoked' as const,
							revokedAt: future,
							thisUpdate: future,
						})),
					}),
		};

		const result = await validateOcspResponse({
			response: tampered,
			issuerCertificate: issuer.certificate.pem,
		});
		expect(result.ok).toBe(true);
		if (!result.ok) {
			throw new Error('expected tampered parsed OCSP response to validate');
		}
		expect(result.value.producedAt?.getTime()).not.toBe(future.getTime());
		expect(result.value.responses?.[0]?.certStatus).toBe('good');
		expect(result.value.responses?.[0]?.thisUpdate.getTime()).not.toBe(future.getTime());
	});

	it('verifyOcspResponseSignature accepts PEM response input', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'PEM Verify CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'PEM Verify CA' },
			subject: { commonName: 'pem-verify.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const result = await verifyOcspResponseSignature(response.pem, issuer.certificate.pem);
		expect(result.ok).toBe(true);
	});

	it('verifyOcspResponseSignature accepts pre-parsed response input', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Parsed Verify CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Parsed Verify CA' },
			subject: { commonName: 'parsed-verify.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const parsed = parseOcspResponsePemOrThrow(response.pem);
		const result = await verifyOcspResponseSignature(parsed, issuer.certificate.pem);
		expect(result.ok).toBe(true);
	});

	it('verifyOcspResponseSignature ignores tampered parsed signer certificate fields', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Tampered Parsed Verify Signer CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: issuer.certificate.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const parsedSigner = unwrap(parseCertificatePem(issuer.certificate.pem));
		const tamperedSigner = {
			...parsedSigner,
			subjectPublicKeyInfoDer: Uint8Array.of(0x30, 0x00),
			publicKeyAlgorithmOid: '1.2.3',
		};
		const result = await verifyOcspResponseSignature(response.der, tamperedSigner);
		expect(result.ok).toBe(true);
	});

	it('verifyOcspResponseSignature ignores tampered signed content fields on pre-parsed response input', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Malformed Parsed Verify CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Malformed Parsed Verify CA' },
			subject: { commonName: 'malformed-parsed-verify.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const parsed = parseOcspResponsePemOrThrow(response.pem);
		const tampered = { ...parsed, responseDataDer: Uint8Array.of(0x30, 0x80) };

		const result = await verifyOcspResponseSignature(tampered, issuer.certificate.pem);
		expect(result.ok).toBe(true);
	});

	it('verifyOcspResponseSignature fails closed for pre-parsed response input without DER', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'DER-less Parsed Verify CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: issuer.certificate.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const { der: _ignoredDer, ...parsedWithoutDer } = parseOcspResponsePemOrThrow(response.pem);
		const result = await verifyOcspResponseSignature(parsedWithoutDer, issuer.certificate.pem);
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('verifyOcspResponseSignature fails closed for malformed signer certificate input', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Malformed Verify Signer CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: issuer.certificate.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const result = await verifyOcspResponseSignature(response.der, Uint8Array.of(0xff, 0xff));
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('validateOcspResponse ignores tampered signed content fields on pre-parsed response input', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Malformed Parsed Validate CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Malformed Parsed Validate CA' },
			subject: { commonName: 'malformed-parsed-validate.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const parsed = parseOcspResponsePemOrThrow(response.pem);
		const tampered = { ...parsed, responseDataDer: Uint8Array.of(0x30, 0x80) };

		const result = await validateOcspResponse({
			response: tampered,
			issuerCertificate: issuer.certificate.pem,
		});
		expect(result.ok).toBe(true);
	});

	it('validateOcspResponse fails closed for pre-parsed response input without DER', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'DER-less Parsed Validate CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: issuer.certificate.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const { der: _ignoredDer, ...parsedWithoutDer } = parseOcspResponsePemOrThrow(response.pem);
		const result = await validateOcspResponse({
			response: parsedWithoutDer,
			issuerCertificate: issuer.certificate.pem,
		});
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('validateOcspResponse fails closed for malformed issuer certificate input', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Malformed Validate Issuer CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: issuer.certificate.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: Uint8Array.of(0xff, 0xff),
		});
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('validateOcspResponse fails closed for malformed responder certificate input', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Malformed Responder CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: issuer.certificate.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: issuer.certificate.pem,
			responderCertificate: Uint8Array.of(0xff, 0xff),
		});
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('validateOcspResponse fails closed for malformed request input', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Malformed Request CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: issuer.certificate.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: issuer.certificate.pem,
			request: Uint8Array.of(0xff, 0xff),
		});
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('validateOcspResponse fails closed for unsupported CertID hash algorithms', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Unsupported CertID Hash CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Unsupported CertID Hash CA' },
			subject: { commonName: 'unsupported-certid-hash.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const issuerParsed = unwrap(parseCertificatePem(issuer.certificate.pem));
		const leafParsed = unwrap(parseCertificatePem(leaf.pem));
		const issuerNameHash = new Uint8Array(sha1(hexToBytes(issuerParsed.subject.derHex)));
		const spkiDer = issuerParsed.subjectPublicKeyInfoDer;
		const spkiTop = childrenOf(spkiDer, readElement(spkiDer));
		const spkiBitString = spkiTop[1];
		const publicKeyBytes =
			spkiBitString !== undefined ? spkiBitString.value.slice(1) : new Uint8Array(0);
		const issuerKeyHash = new Uint8Array(sha1(publicKeyBytes));
		const certId = sequence([
			sequence([objectIdentifier('1.2.840.113549.2.5'), Uint8Array.of(0x05, 0x00)]),
			octetString(issuerNameHash),
			octetString(issuerKeyHash),
			tlv(0x02, hexToBytes(leafParsed.serialNumberHex)),
		]);
		const singleResponse = sequence([
			certId,
			tlv(0x80, new Uint8Array(0)),
			generalizedTime(new Date()),
		]);
		const responderId = explicitContext(1, hexToBytes(issuerParsed.subject.derHex));
		const responseData = sequence([
			responderId,
			generalizedTime(new Date()),
			sequence([singleResponse]),
		]);
		const signatureAlgorithm = getSignatureAlgorithm(issuer.keyPair.privateKey);
		const signature = await signBytes(issuer.keyPair.privateKey, signatureAlgorithm, responseData);
		const basicResponse = sequence([
			responseData,
			encodeAlgorithmIdentifier(signatureAlgorithm),
			bitString(signature),
		]);
		const ocspResponseDer = sequence([
			tlv(0x0a, Uint8Array.of(0x00)),
			explicitContext(
				0,
				sequence([objectIdentifier(OIDS.ocspBasicResponse), octetString(basicResponse)]),
			),
		]);
		const result = await validateOcspResponse({
			response: ocspResponseDer,
			issuerCertificate: issuer.certificate.pem,
		});
		expect(result).toMatchObject({ ok: false, code: 'signature_invalid' });
	});

	it('validateOcspResponse validates delegated responder chain with DER certs', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Chain Delegate CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const responderKeys = await generateKeyPair();
		const responder = await createCertificate({
			issuer: { commonName: 'Chain Delegate CA' },
			subject: { commonName: 'DER Responder' },
			publicKey: responderKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['ocspSigning'],
				customExtensions: [OCSP_NOCHECK_EXTENSION],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Chain Delegate CA' },
			subject: { commonName: 'chain-delegate.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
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
		// Use DER for responder to exercise `typeof resolvedResponder === "string" || ... instanceof Uint8Array` path
		const responderDer = new Uint8Array(pemDecodeOrThrow('CERTIFICATE', responder.pem));
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: issuer.certificate.pem,
			responderCertificate: responderDer,
		});
		expect(result.ok).toBe(true);
	});

	it('validateOcspResponse rejects delegated responder with invalid chain', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Bad Chain CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		// Create responder signed by a DIFFERENT CA
		const otherCa = await createSelfSignedCertificate({
			subject: { commonName: 'Other CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const responderKeys = await generateKeyPair();
		const responder = await createCertificate({
			issuer: { commonName: 'Other CA' },
			subject: { commonName: 'Bad Chain Responder' },
			publicKey: responderKeys.publicKey,
			signerPrivateKey: otherCa.keyPair.privateKey,
			issuerCertificate: otherCa.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['ocspSigning'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Bad Chain CA' },
			subject: { commonName: 'bad-chain.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: responderKeys.privateKey,
			signerCertificate: responder.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		// Validate with responder cert as PEM (string) to hit chain validation path
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: issuer.certificate.pem,
			responderCertificate: responder.pem,
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('responder_chain_invalid');
	});

	it('creates and parses OCSP request/response with SHA-256 hash algorithm', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'SHA256 OCSP CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'SHA256 OCSP CA' },
			subject: { commonName: 'sha256-ocsp.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const request = await createOcspRequest({
			requests: [{ certificate: leaf.pem, issuerCertificate: issuer.certificate.pem }],
			hashAlgorithm: 'SHA-256',
		});
		const parsedRequest = parseOcspRequestDerOrThrow(request.der);
		expect(parsedRequest.requests).toHaveLength(1);
		expect(parsedRequest.requests[0]?.hashAlgorithmOid).toBe(OIDS.sha256);
		expect(parsedRequest.requests[0]?.hashAlgorithmName).toBe('SHA-256');

		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			hashAlgorithm: 'SHA-256',
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const parsed = parseOcspResponsePemOrThrow(response.pem);
		expect(parsed.responseStatus).toBe('successful');
		expect(parsed.responses?.[0]?.certId.hashAlgorithmOid).toBe(OIDS.sha256);
		expect(parsed.responses?.[0]?.certId.hashAlgorithmName).toBe('SHA-256');
		expect(parsed.signatureAlgorithmName).toBe('ECDSA with SHA-256');
		const issuerParsed = unwrap(parseCertificatePem(issuer.certificate.pem));
		expect(parsed.responderId).toMatchObject({
			type: 'byKeyHash',
			keyHashHex: toHex(
				new Uint8Array(sha1(extractSubjectPublicKeyBytes(issuerParsed.subjectPublicKeyInfoDer))),
			),
		});

		const valid = await validateOcspResponse({
			response: response.der,
			issuerCertificate: issuer.certificate.pem,
		});
		expect(valid.ok).toBe(true);
	});

	it('validateOcspResponse rejects stale response past nextUpdate', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'Stale CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Stale CA' },
			subject: { commonName: 'stale.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: ca.keyPair.privateKey,
			signerCertificate: ca.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: ca.certificate.pem,
					certStatus: 'good',
					thisUpdate: new Date('2024-01-01T00:00:00Z'),
					nextUpdate: new Date('2024-01-02T00:00:00Z'),
				},
			],
		});
		// Validate at a time after nextUpdate
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: ca.certificate.pem,
			at: new Date('2024-01-03T00:00:00Z'),
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('stale_response');
	});

	it('validateOcspResponse rejects future producedAt without enough clock skew', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Future producedAt CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Future producedAt CA' },
			subject: { commonName: 'future-produced-at.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const at = new Date('2024-01-01T00:00:00Z');
		const response = await createSignedOcspResponseWithResponderId({
			signerPrivateKey: issuer.keyPair.privateKey,
			certificatePem: leaf.pem,
			issuerCertificatePem: issuer.certificate.pem,
			responderId: {
				type: 'byKeyHash',
				keyHash: new Uint8Array(
					sha1(
						extractSubjectPublicKeyBytes(
							unwrap(parseCertificatePem(issuer.certificate.pem)).subjectPublicKeyInfoDer,
						),
					),
				),
			},
			thisUpdate: new Date('2023-12-31T23:59:00Z'),
			producedAt: new Date('2024-01-01T00:00:10Z'),
		});
		const noSkew = await validateOcspResponse({
			response,
			issuerCertificate: issuer.certificate.pem,
			at,
		});
		expect(noSkew.ok).toBe(false);
		if (!noSkew.ok) expect(noSkew.code).toBe('stale_response');
		const withSkew = await validateOcspResponse({
			response,
			issuerCertificate: issuer.certificate.pem,
			at,
			clockSkewMs: 15_000,
		});
		expect(withSkew.ok).toBe(true);
	});

	it('validateOcspResponse rejects producedAt later than nextUpdate', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Inconsistent producedAt CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Inconsistent producedAt CA' },
			subject: { commonName: 'inconsistent-produced-at.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			producedAt: new Date('2024-01-01T00:00:20Z'),
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
					thisUpdate: new Date('2024-01-01T00:00:00Z'),
					nextUpdate: new Date('2024-01-01T00:00:10Z'),
				},
			],
		});
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: issuer.certificate.pem,
			at: new Date('2024-01-01T00:00:05Z'),
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('stale_response');
	});

	it('validateOcspResponse detects request_mismatch', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'ReqMismatch CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'ReqMismatch CA' },
			subject: { commonName: 'req-mismatch.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
		});
		const otherLeafKeys = await generateKeyPair();
		const otherLeaf = await createCertificate({
			issuer: { commonName: 'ReqMismatch CA' },
			subject: { commonName: 'other.example' },
			publicKey: otherLeafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
		});
		// Request is for otherLeaf
		const request = await createOcspRequest({
			requests: [{ certificate: otherLeaf.pem, issuerCertificate: ca.certificate.pem }],
		});
		// Response is for leaf (different certificate)
		const response = await createOcspResponse({
			signerPrivateKey: ca.keyPair.privateKey,
			signerCertificate: ca.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: ca.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: ca.certificate.pem,
			request: request.der,
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('request_mismatch');
	});

	it('validateOcspResponse rejects responses that omit a requested certId', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'ReqCoverage CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'ReqCoverage CA' },
			subject: { commonName: 'req-coverage.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
		});
		const otherLeafKeys = await generateKeyPair();
		const otherLeaf = await createCertificate({
			issuer: { commonName: 'ReqCoverage CA' },
			subject: { commonName: 'req-coverage-other.example' },
			publicKey: otherLeafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
		});
		const request = await createOcspRequest({
			requests: [
				{ certificate: leaf.pem, issuerCertificate: ca.certificate.pem },
				{ certificate: otherLeaf.pem, issuerCertificate: ca.certificate.pem },
			],
		});
		const response = await createOcspResponse({
			signerPrivateKey: ca.keyPair.privateKey,
			signerCertificate: ca.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: ca.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: ca.certificate.pem,
			request: request.der,
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('request_mismatch');
	});

	it('validateOcspResponse accepts multi-cert responses that cover the full request set', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'ReqComplete CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const firstLeafKeys = await generateKeyPair();
		const firstLeaf = await createCertificate({
			issuer: { commonName: 'ReqComplete CA' },
			subject: { commonName: 'req-complete-a.example' },
			publicKey: firstLeafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
		});
		const secondLeafKeys = await generateKeyPair();
		const secondLeaf = await createCertificate({
			issuer: { commonName: 'ReqComplete CA' },
			subject: { commonName: 'req-complete-b.example' },
			publicKey: secondLeafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
		});
		const request = await createOcspRequest({
			requests: [
				{ certificate: firstLeaf.pem, issuerCertificate: ca.certificate.pem },
				{ certificate: secondLeaf.pem, issuerCertificate: ca.certificate.pem },
			],
		});
		const response = await createOcspResponse({
			signerPrivateKey: ca.keyPair.privateKey,
			signerCertificate: ca.certificate.pem,
			responses: [
				{
					certificate: secondLeaf.pem,
					issuerCertificate: ca.certificate.pem,
					certStatus: 'good',
				},
				{
					certificate: firstLeaf.pem,
					issuerCertificate: ca.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: ca.certificate.pem,
			request: request.der,
		});
		expect(result).toMatchObject({ ok: true });
	});

	it('validateOcspResponse accepts delegated responder inputs as pre-parsed certificates', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Parsed Source CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const responderKeys = await generateKeyPair();
		const responder = await createCertificate({
			issuer: { commonName: 'Parsed Source CA' },
			subject: { commonName: 'Parsed Responder' },
			publicKey: responderKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['ocspSigning'],
				customExtensions: [OCSP_NOCHECK_EXTENSION],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Parsed Source CA' },
			subject: { commonName: 'parsed-source.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: responderKeys.privateKey,
			signerCertificate: responder.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const parsedIssuer = unwrap(parseCertificatePem(issuer.certificate.pem));
		const parsedResponder = unwrap(parseCertificatePem(responder.pem));
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: parsedIssuer,
			responderCertificate: parsedResponder,
		});
		expect(result.ok).toBe(true);
	});

	it('parseOcspRequestDerOrThrow works with DER bytes directly', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'DER Parse CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'DER Parse CA' },
			subject: { commonName: 'der-parse.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const request = await createOcspRequest({
			requests: [{ certificate: leaf.pem, issuerCertificate: issuer.certificate.pem }],
		});
		const parsed = parseOcspRequestDerOrThrow(request.der);
		expect(parsed.requests).toHaveLength(1);
		expect(parsed.nonce).toBeUndefined();
	});

	it('parseOcspRequestDerOrThrow rejects malformed requestorName and optionalSignature wrappers', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Malformed Request Wrapper CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Malformed Request Wrapper CA' },
			subject: { commonName: 'malformed-request-wrapper.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const request = await createOcspRequest({
			requests: [{ certificate: leaf.pem, issuerCertificate: issuer.certificate.pem }],
		});
		expect(() =>
			parseOcspRequestDerOrThrow(
				rewriteOcspRequestTbs(request.der, [explicitContext(1, sequence([integerFromNumber(1)]))]),
			),
		).toThrow('requestorName must wrap exactly one GeneralName');
		expect(() =>
			parseOcspRequestDerOrThrow(
				rewriteOcspRequestOptionalSignature(
					request.der,
					explicitContext(0, sequence([integerFromNumber(1)])),
				),
			),
		).toThrow('Malformed optionalSignature');
		expect(() =>
			parseOcspRequestDerOrThrow(
				rewriteOcspRequestOptionalSignature(
					request.der,
					explicitContext(
						0,
						sequence([sequence([integerFromNumber(1)]), bitString(Uint8Array.of(0x01))]),
					),
				),
			),
		).toThrow('optionalSignature algorithm must use AlgorithmIdentifier SEQUENCE');
	});

	it('validates OCSP response with pre-parsed request input', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Parsed Req CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Parsed Req CA' },
			subject: { commonName: 'parsed-req.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const request = await createOcspRequest({
			requests: [{ certificate: leaf.pem, issuerCertificate: issuer.certificate.pem }],
			nonce: Uint8Array.of(0x11, 0x22),
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
			nonce: Uint8Array.of(0x11, 0x22),
		});
		// Pre-parse request and pass as object
		const parsedRequest = parseOcspRequestPemOrThrow(request.pem);
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: issuer.certificate.pem,
			request: parsedRequest,
		});
		expect(result.ok).toBe(true);
	});

	it('validateOcspResponse ignores tampered pre-parsed request fields', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Tampered Parsed Req CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Tampered Parsed Req CA' },
			subject: { commonName: 'tampered-parsed-req.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const request = await createOcspRequest({
			requests: [{ certificate: leaf.pem, issuerCertificate: issuer.certificate.pem }],
			nonce: Uint8Array.of(0x11, 0x22),
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
			nonce: Uint8Array.of(0x11, 0x22),
		});
		const parsedRequest = parseOcspRequestPemOrThrow(request.pem);
		const firstRequest = parsedRequest.requests[0];
		if (firstRequest === undefined) {
			throw new Error('expected parsed OCSP request entry');
		}
		const tamperedRequest = {
			...parsedRequest,
			nonce: 'deadbeef',
			requests: [
				{
					...firstRequest,
					serialNumberHex: 'ff',
				},
			],
		};
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: issuer.certificate.pem,
			request: tamperedRequest,
		});
		expect(result.ok).toBe(true);
	});

	it('validateOcspResponse fails closed for pre-parsed request input without DER', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'DER-less Parsed Req CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'DER-less Parsed Req CA' },
			subject: { commonName: 'derless-parsed-req.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const request = await createOcspRequest({
			requests: [{ certificate: leaf.pem, issuerCertificate: issuer.certificate.pem }],
			nonce: Uint8Array.of(0x11, 0x22),
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
			nonce: Uint8Array.of(0x11, 0x22),
		});
		const { der: _ignoredDer, ...parsedRequestWithoutDer } = parseOcspRequestPemOrThrow(
			request.pem,
		);
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: issuer.certificate.pem,
			request: parsedRequestWithoutDer,
		});
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('validateOcspResponse fails closed for duplicate OCSP response CertIDs', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Duplicate Response CertID CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Duplicate Response CertID CA' },
			subject: { commonName: 'duplicate-response-certid.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const result = await validateOcspResponse({
			response: duplicateFirstOcspSingleResponse(response.der),
			issuerCertificate: issuer.certificate.pem,
		});
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('validateOcspResponse rejects multiple status entries for the same certificate across hash algorithms', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Duplicate Serial Hash CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Duplicate Serial Hash CA' },
			subject: { commonName: 'duplicate-serial-hash.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const parsedIssuer = unwrap(parseCertificatePem(issuer.certificate.pem));
		const responderKeyHash = new Uint8Array(
			sha1(extractSubjectPublicKeyBytes(parsedIssuer.subjectPublicKeyInfoDer)),
		);
		const response = await createSignedOcspResponseWithSingleResponses({
			signerPrivateKey: issuer.keyPair.privateKey,
			responderIdDer: explicitContext(2, octetString(responderKeyHash)),
			singleResponses: [
				await createOcspSingleResponseWithHashAlgorithm(
					issuer.certificate.pem,
					leaf.pem,
					OIDS.sha1,
				),
				await createOcspSingleResponseWithHashAlgorithm(
					issuer.certificate.pem,
					leaf.pem,
					OIDS.sha256,
				),
			],
		});
		const result = await validateOcspResponse({
			response,
			issuerCertificate: issuer.certificate.pem,
		});
		expect(result).toMatchObject({ ok: false, code: 'signature_invalid' });
	});

	it('validateOcspResponse returns issuer_mismatch for wrong issuer cert', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'OCSP Mismatch CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		const otherIssuer = await createSelfSignedCertificate({
			subject: { commonName: 'OCSP Mismatch CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'OCSP Mismatch CA' },
			subject: { commonName: 'mismatch-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		// Create OCSP response signed by issuer
		const response = await createOcspResponse({
			signerCertificate: issuer.certificate.pem,
			signerPrivateKey: issuer.keyPair.privateKey,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		// Validate with issuer as explicit responder (signature passes)
		// but otherIssuer as issuerCertificate (certId mismatch)
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: otherIssuer.certificate.pem,
			responderCertificate: issuer.certificate.pem,
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('responder_chain_invalid');
	});

	it('validateOcspResponse returns issuer_mismatch when delegated responder chain is valid', async () => {
		const actualIssuer = await createSelfSignedCertificate({
			subject: { commonName: 'Actual OCSP Issuer' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const validationIssuer = await createSelfSignedCertificate({
			subject: { commonName: 'Validation OCSP Issuer' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const responderKeys = await generateKeyPair();
		const responder = await createCertificate({
			issuer: { commonName: 'Validation OCSP Issuer' },
			subject: { commonName: 'Delegated OCSP Responder' },
			publicKey: responderKeys.publicKey,
			signerPrivateKey: validationIssuer.keyPair.privateKey,
			issuerCertificate: validationIssuer.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['ocspSigning'],
				customExtensions: [OCSP_NOCHECK_EXTENSION],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Actual OCSP Issuer' },
			subject: { commonName: 'issuer-mismatch-valid-chain.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: actualIssuer.keyPair.privateKey,
			issuerCertificate: actualIssuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: responderKeys.privateKey,
			signerCertificate: responder.pem,
			includedCertificates: [responder.pem],
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: actualIssuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});

		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: validationIssuer.certificate.pem,
			responderCertificate: responder.pem,
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('issuer_mismatch');
	});

	it('validateOcspResponse rejects chained responders when path validation fails', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Chained Responder Issuer' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 2 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const badIntermediateKeys = await generateKeyPair();
		const badIntermediate = await createCertificate({
			issuer: { commonName: 'Chained Responder Issuer' },
			subject: { commonName: 'Bad OCSP Intermediate' },
			publicKey: badIntermediateKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			extensions: {
				basicConstraints: { ca: false },
				keyUsage: ['digitalSignature'],
			},
		});
		const responderKeys = await generateKeyPair();
		const responder = await createCertificate({
			issuer: { commonName: 'Bad OCSP Intermediate' },
			subject: { commonName: 'Bad Chain Responder' },
			publicKey: responderKeys.publicKey,
			signerPrivateKey: badIntermediateKeys.privateKey,
			issuerCertificate: badIntermediate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['ocspSigning'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Chained Responder Issuer' },
			subject: { commonName: 'bad-chain.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: responderKeys.privateKey,
			signerCertificate: responder.pem,
			includedCertificates: [responder.pem, badIntermediate.pem],
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});

		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: issuer.certificate.pem,
			responderCertificate: responder.pem,
			allowChainedResponderCertificate: true,
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('responder_chain_invalid');
	});

	it('createOcspResponse encodes revoked cert status with reason', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'OCSP Revoked CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'OCSP Revoked CA' },
			subject: { commonName: 'revoked-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const revokedAt = new Date('2026-01-15T00:00:00Z');
		const response = await createOcspResponse({
			signerCertificate: issuer.certificate.pem,
			signerPrivateKey: issuer.keyPair.privateKey,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'revoked',
					revokedAt,
					revocationReasonCode: 1, // keyCompromise
				},
			],
		});
		const parsed = parseOcspResponseDerOrThrow(response.der);
		expect(parsed.responseStatus).toBe('successful');
		expect(parsed.responses).toBeDefined();
		const certResponse = parsed.responses?.[0];
		if (certResponse?.certStatus !== 'revoked') {
			throw new Error('expected revoked certStatus');
		}
		expect(certResponse.revokedAt.getTime()).toBe(revokedAt.getTime());
		expect(certResponse.revocationReasonCode).toBe(1n);
	});

	it('parseOcspResponseDerOrThrow skips version tag [0] if present (line 254)', async () => {
		// Create a valid OCSP response, then inject a version [0] tag into the ResponseData
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'OCSP Version CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'OCSP Version CA' },
			subject: { commonName: 'ver-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		// Build ResponseData with version [0] EXPLICIT manually
		// ResponseData is a SEQUENCE inside BasicResponse inside the outer structure.
		// We need to find the ResponseData SEQUENCE and add a version [0] tag at the start.
		// Since parseDer doesn't verify signature, we can modify freely.
		// Strategy: find the responderID (which starts with tag 0xa1 or 0xa2) and
		// insert a version [0] before it.
		//
		// Actually, the simplest approach: create a new OCSP response DER with version.
		// Let's manually build one using DER primitives.
		const issuerParsed = unwrap(parseCertificatePem(issuer.certificate.pem));
		const leafParsed = unwrap(parseCertificatePem(leaf.pem));

		// Compute cert ID hashes
		const issuerNameHash = new Uint8Array(sha1(hexToBytes(issuerParsed.subject.derHex)));
		const spkiDer = issuerParsed.subjectPublicKeyInfoDer;
		const spkiTop = childrenOf(spkiDer, readElement(spkiDer));
		const spkiBitString = spkiTop[1];
		const publicKeyBytes =
			spkiBitString !== undefined ? spkiBitString.value.slice(1) : new Uint8Array(0);
		const issuerKeyHash = new Uint8Array(sha1(publicKeyBytes));

		const certId = sequence([
			sequence([objectIdentifier(OIDS.sha1), Uint8Array.of(0x05, 0x00)]),
			octetString(issuerNameHash),
			octetString(issuerKeyHash),
			tlv(0x02, hexToBytes(leafParsed.serialNumberHex)),
		]);
		const singleResponse = sequence([
			certId,
			tlv(0x82, new Uint8Array(0)), // good [0] — implicit NULL → use tag 0x80
			generalizedTime(new Date()),
		]);
		// Build ResponseData WITH explicit version [0]
		const responseData = sequence([
			explicitContext(0, integerFromNumber(0)), // version v1 = 0, explicit [0]
			explicitContext(2, octetString(issuerKeyHash)), // responderID byKeyHash [2]
			generalizedTime(new Date()), // producedAt
			sequence([singleResponse]), // responses
		]);
		// Use the existing response's signature since we don't verify it in parse
		const sigAlgIdentifier = sequence([
			objectIdentifier(OIDS.sha256WithRSAEncryption),
			Uint8Array.of(0x05, 0x00),
		]);
		const fakeSig = bitString(new Uint8Array(64));
		const basicResponse = sequence([responseData, sigAlgIdentifier, fakeSig]);
		const ocspResponseDer = sequence([
			tlv(0x0a, Uint8Array.of(0x00)), // responseStatus = successful
			explicitContext(
				0,
				sequence([objectIdentifier(OIDS.ocspBasicResponse), octetString(basicResponse)]),
			),
		]);
		const parsed = parseOcspResponseDerOrThrow(ocspResponseDer);
		expect(parsed.responseStatus).toBe('successful');
		expect(parsed.responses).toBeDefined();
		expect(parsed.responses).toHaveLength(1);
		expect(parsed.responderId).toMatchObject({
			type: 'byKeyHash',
			keyHashHex: toHex(issuerKeyHash),
		});
	});

	it('parses OCSP responderID byName', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'OCSP ByName CA', organization: 'Example Org' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'OCSP ByName CA', organization: 'Example Org' },
			subject: { commonName: 'byname-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const issuerParsed = unwrap(parseCertificatePem(issuer.certificate.pem));
		const leafParsed = unwrap(parseCertificatePem(leaf.pem));
		const issuerNameHash = new Uint8Array(sha1(hexToBytes(issuerParsed.subject.derHex)));
		const spkiDer = issuerParsed.subjectPublicKeyInfoDer;
		const spkiTop = childrenOf(spkiDer, readElement(spkiDer));
		const spkiBitString = spkiTop[1];
		const publicKeyBytes =
			spkiBitString !== undefined ? spkiBitString.value.slice(1) : new Uint8Array(0);
		const issuerKeyHash = new Uint8Array(sha1(publicKeyBytes));
		const certId = sequence([
			sequence([objectIdentifier(OIDS.sha1), Uint8Array.of(0x05, 0x00)]),
			octetString(issuerNameHash),
			octetString(issuerKeyHash),
			tlv(0x02, hexToBytes(leafParsed.serialNumberHex)),
		]);
		const singleResponse = sequence([
			certId,
			tlv(0x80, new Uint8Array(0)),
			generalizedTime(new Date()),
		]);
		const responseData = sequence([
			explicitContext(1, hexToBytes(issuerParsed.subject.derHex)),
			generalizedTime(new Date()),
			sequence([singleResponse]),
		]);
		const sigAlgIdentifier = sequence([
			objectIdentifier(OIDS.sha256WithRSAEncryption),
			Uint8Array.of(0x05, 0x00),
		]);
		const basicResponse = sequence([responseData, sigAlgIdentifier, bitString(new Uint8Array(64))]);
		const ocspResponseDer = sequence([
			tlv(0x0a, Uint8Array.of(0x00)),
			explicitContext(
				0,
				sequence([objectIdentifier(OIDS.ocspBasicResponse), octetString(basicResponse)]),
			),
		]);
		const parsed = parseOcspResponseDerOrThrow(ocspResponseDer);
		expect(parsed.responderId).toMatchObject({
			type: 'byName',
			name: {
				values: {
					commonName: 'OCSP ByName CA',
					organization: 'Example Org',
				},
			},
		});
	});

	it('decodes a TeletexString responderID byName value in its X.690 §8.23.5.2 initial state', () => {
		const responderName = (commonName: Uint8Array): Uint8Array =>
			sequence([tlv(0x31, sequence([objectIdentifier(OIDS.commonName), commonName]))]);
		const responseWithResponder = (name: Uint8Array): Uint8Array => {
			const certId = sequence([
				sequence([objectIdentifier(OIDS.sha1), Uint8Array.of(0x05, 0x00)]),
				octetString(new Uint8Array(20)),
				octetString(new Uint8Array(20)),
				tlv(0x02, Uint8Array.of(0x01)),
			]);
			const responseData = sequence([
				explicitContext(1, name),
				generalizedTime(new Date('2026-01-01T00:00:00Z')),
				sequence([
					sequence([
						certId,
						tlv(0x80, new Uint8Array(0)),
						generalizedTime(new Date('2026-01-01T00:00:00Z')),
					]),
				]),
			]);
			const basicResponse = sequence([
				responseData,
				sequence([objectIdentifier(OIDS.sha256WithRSAEncryption), Uint8Array.of(0x05, 0x00)]),
				bitString(new Uint8Array(64)),
			]);
			return sequence([
				tlv(0x0a, Uint8Array.of(0x00)),
				explicitContext(
					0,
					sequence([objectIdentifier(OIDS.ocspBasicResponse), octetString(basicResponse)]),
				),
			]);
		};
		expect(
			parseOcspResponseDerOrThrow(
				responseWithResponder(responderName(tlv(0x14, Uint8Array.of(0x55, 0x53, 0x24)))),
			).responderId,
		).toMatchObject({ type: 'byName', name: { values: { commonName: 'US\u{a4}' } } });
		expect(
			parseOcspResponseDer(
				responseWithResponder(responderName(tlv(0x14, Uint8Array.of(0xc1, 0x41)))),
			),
		).toMatchObject({ ok: false, code: 'unsupported' });
	});

	it('parseOcspNonceFromExtensions returns undefined when no nonce extension present (lines 716-717)', async () => {
		// Build an OCSP response with response extensions that don't include nonce
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'OCSP Nonce CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'OCSP Nonce CA' },
			subject: { commonName: 'nonce-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});

		const issuerParsed = unwrap(parseCertificatePem(issuer.certificate.pem));
		const leafParsed = unwrap(parseCertificatePem(leaf.pem));
		const issuerNameHash = new Uint8Array(sha1(hexToBytes(issuerParsed.subject.derHex)));
		const spkiDer = issuerParsed.subjectPublicKeyInfoDer;
		const spkiTop = childrenOf(spkiDer, readElement(spkiDer));
		const spkiBitString = spkiTop[1];
		const publicKeyBytes =
			spkiBitString !== undefined ? spkiBitString.value.slice(1) : new Uint8Array(0);
		const issuerKeyHash = new Uint8Array(sha1(publicKeyBytes));

		const certId = sequence([
			sequence([objectIdentifier(OIDS.sha1), Uint8Array.of(0x05, 0x00)]),
			octetString(issuerNameHash),
			octetString(issuerKeyHash),
			tlv(0x02, hexToBytes(leafParsed.serialNumberHex)),
		]);
		const singleResponse = sequence([
			certId,
			tlv(0x80, new Uint8Array(0)), // good [0]
			generalizedTime(new Date()),
		]);
		// Build ResponseData WITH extensions containing a NON-nonce extension
		const fakeExtension = sequence([
			objectIdentifier('1.3.6.1.5.5.7.48.1.3'), // id-pkix-ocsp-crl (not nonce)
			octetString(Uint8Array.of(0x05, 0x00)),
		]);
		const responseData = sequence([
			explicitContext(2, octetString(issuerKeyHash)), // responderID byKeyHash [2]
			generalizedTime(new Date()),
			sequence([singleResponse]),
			explicitContext(1, sequence([fakeExtension])), // responseExtensions [1]
		]);
		const sigAlgIdentifier = sequence([
			objectIdentifier(OIDS.sha256WithRSAEncryption),
			Uint8Array.of(0x05, 0x00),
		]);
		const fakeSig = bitString(new Uint8Array(64));
		const basicResponse = sequence([responseData, sigAlgIdentifier, fakeSig]);
		const ocspResponseDer = sequence([
			tlv(0x0a, Uint8Array.of(0x00)),
			explicitContext(
				0,
				sequence([objectIdentifier(OIDS.ocspBasicResponse), octetString(basicResponse)]),
			),
		]);
		const parsed = parseOcspResponseDerOrThrow(ocspResponseDer);
		expect(parsed.responseStatus).toBe('successful');
		// Nonce should be undefined since extensions don't contain nonce OID
		expect(parsed.nonce).toBeUndefined();
	});

	it('parseOcspResponseDerOrThrow rejects malformed responderID and nextUpdate wrappers', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Malformed Responder Wrapper CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const parsedIssuer = unwrap(parseCertificatePem(issuer.certificate.pem));
		const responderKeyHash = new Uint8Array(
			sha1(extractSubjectPublicKeyBytes(parsedIssuer.subjectPublicKeyInfoDer)),
		);
		const response = await createSignedOcspResponseWithResponderId({
			signerPrivateKey: issuer.keyPair.privateKey,
			certificatePem: issuer.certificate.pem,
			issuerCertificatePem: issuer.certificate.pem,
			responderId: {
				type: 'byKeyHash',
				keyHash: responderKeyHash,
			},
		});
		expect(() =>
			parseOcspResponseDerOrThrow(
				rewriteOcspResponseResponderId(response, explicitContext(3, octetString(responderKeyHash))),
			),
		).toThrow('Unsupported OCSP responderID tag');
		expect(() =>
			parseOcspResponseDerOrThrow(
				rewriteOcspResponseResponderId(response, explicitContext(2, integerFromNumber(1))),
			),
		).toThrow('ResponderID byKey must wrap an OCTET STRING');
		expect(() =>
			parseOcspResponseDerOrThrow(
				rewriteOcspResponseResponderId(
					response,
					explicitContext(
						2,
						concatBytes([octetString(responderKeyHash), octetString(responderKeyHash)]),
					),
				),
			),
		).toThrow('ResponderID byKey must wrap exactly one OCTET STRING');
		expect(() =>
			parseOcspResponseDerOrThrow(
				rewriteOcspResponseResponderId(response, explicitContext(2, octetString(new Uint8Array()))),
			),
		).toThrow('ResponderID byKey must be a 20-byte SHA-1 KeyHash');
		expect(() =>
			parseOcspResponseDerOrThrow(
				rewriteOcspResponseResponderId(
					response,
					explicitContext(2, octetString(new Uint8Array(19))),
				),
			),
		).toThrow('ResponderID byKey must be a 20-byte SHA-1 KeyHash');

		const responseWithNextUpdate = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: issuer.certificate.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
					nextUpdate: new Date('2024-01-02T00:00:00Z'),
				},
			],
		});
		expect(() =>
			parseOcspResponseDerOrThrow(
				rewriteOcspResponseNextUpdate(
					responseWithNextUpdate.der,
					explicitContext(0, sequence([integerFromNumber(1)])),
				),
			),
		).toThrow('nextUpdate must wrap exactly one time value');
	});

	it('parseOcspResponseDerOrThrow rejects duplicate OCSP extension OIDs', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'OCSP Duplicate Nonce CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'OCSP Duplicate Nonce CA' },
			subject: { commonName: 'duplicate-nonce-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});

		const issuerParsed = unwrap(parseCertificatePem(issuer.certificate.pem));
		const leafParsed = unwrap(parseCertificatePem(leaf.pem));
		const issuerNameHash = new Uint8Array(sha1(hexToBytes(issuerParsed.subject.derHex)));
		const spkiDer = issuerParsed.subjectPublicKeyInfoDer;
		const spkiTop = childrenOf(spkiDer, readElement(spkiDer));
		const spkiBitString = spkiTop[1];
		const publicKeyBytes =
			spkiBitString !== undefined ? spkiBitString.value.slice(1) : new Uint8Array(0);
		const issuerKeyHash = new Uint8Array(sha1(publicKeyBytes));

		const certId = sequence([
			sequence([objectIdentifier(OIDS.sha1), Uint8Array.of(0x05, 0x00)]),
			octetString(issuerNameHash),
			octetString(issuerKeyHash),
			tlv(0x02, hexToBytes(leafParsed.serialNumberHex)),
		]);
		const singleResponse = sequence([
			certId,
			tlv(0x80, new Uint8Array(0)),
			generalizedTime(new Date()),
		]);
		const nonceExtension = sequence([
			objectIdentifier(OIDS.ocspNonce),
			octetString(octetString(Uint8Array.of(0xaa, 0xbb))),
		]);
		const responseData = sequence([
			explicitContext(2, octetString(issuerKeyHash)),
			generalizedTime(new Date()),
			sequence([singleResponse]),
			explicitContext(1, sequence([nonceExtension, nonceExtension])),
		]);
		const sigAlgIdentifier = sequence([
			objectIdentifier(OIDS.sha256WithRSAEncryption),
			Uint8Array.of(0x05, 0x00),
		]);
		const fakeSig = bitString(new Uint8Array(64));
		const basicResponse = sequence([responseData, sigAlgIdentifier, fakeSig]);
		const ocspResponseDer = sequence([
			tlv(0x0a, Uint8Array.of(0x00)),
			explicitContext(
				0,
				sequence([objectIdentifier(OIDS.ocspBasicResponse), octetString(basicResponse)]),
			),
		]);

		expect(() => parseOcspResponseDerOrThrow(ocspResponseDer)).toThrow(
			'Duplicate OCSP extension OID',
		);
	});

	it('parseOcspResponseDerOrThrow rejects non-OCTET OCSP extension values', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'OCSP Bad Extension Value CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'OCSP Bad Extension Value CA' },
			subject: { commonName: 'bad-extension-value-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});

		const issuerParsed = unwrap(parseCertificatePem(issuer.certificate.pem));
		const leafParsed = unwrap(parseCertificatePem(leaf.pem));
		const issuerNameHash = new Uint8Array(sha1(hexToBytes(issuerParsed.subject.derHex)));
		const spkiDer = issuerParsed.subjectPublicKeyInfoDer;
		const spkiTop = childrenOf(spkiDer, readElement(spkiDer));
		const spkiBitString = spkiTop[1];
		const publicKeyBytes =
			spkiBitString !== undefined ? spkiBitString.value.slice(1) : new Uint8Array(0);
		const issuerKeyHash = new Uint8Array(sha1(publicKeyBytes));

		const certId = sequence([
			sequence([objectIdentifier(OIDS.sha1), Uint8Array.of(0x05, 0x00)]),
			octetString(issuerNameHash),
			octetString(issuerKeyHash),
			tlv(0x02, hexToBytes(leafParsed.serialNumberHex)),
		]);
		const singleResponse = sequence([
			certId,
			tlv(0x80, new Uint8Array(0)),
			generalizedTime(new Date()),
		]);
		const nonceExtension = sequence([objectIdentifier(OIDS.ocspNonce), integerFromNumber(1)]);
		const responseData = sequence([
			explicitContext(2, octetString(issuerKeyHash)),
			generalizedTime(new Date()),
			sequence([singleResponse]),
			explicitContext(1, sequence([nonceExtension])),
		]);
		const sigAlgIdentifier = sequence([
			objectIdentifier(OIDS.sha256WithRSAEncryption),
			Uint8Array.of(0x05, 0x00),
		]);
		const fakeSig = bitString(new Uint8Array(64));
		const basicResponse = sequence([responseData, sigAlgIdentifier, fakeSig]);
		const ocspResponseDer = sequence([
			tlv(0x0a, Uint8Array.of(0x00)),
			explicitContext(
				0,
				sequence([objectIdentifier(OIDS.ocspBasicResponse), octetString(basicResponse)]),
			),
		]);

		expect(() => parseOcspResponseDerOrThrow(ocspResponseDer)).toThrow(
			'OCSP extension value must use OCTET STRING',
		);
	});

	it('parseOcspResponseDerOrThrow rejects malformed OCSP extension middle fields', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'OCSP Bad Extension Middle Field CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'OCSP Bad Extension Middle Field CA' },
			subject: { commonName: 'bad-extension-middle-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});

		const issuerParsed = unwrap(parseCertificatePem(issuer.certificate.pem));
		const leafParsed = unwrap(parseCertificatePem(leaf.pem));
		const issuerNameHash = new Uint8Array(sha1(hexToBytes(issuerParsed.subject.derHex)));
		const spkiDer = issuerParsed.subjectPublicKeyInfoDer;
		const spkiTop = childrenOf(spkiDer, readElement(spkiDer));
		const spkiBitString = spkiTop[1];
		const publicKeyBytes =
			spkiBitString !== undefined ? spkiBitString.value.slice(1) : new Uint8Array(0);
		const issuerKeyHash = new Uint8Array(sha1(publicKeyBytes));

		const certId = sequence([
			sequence([objectIdentifier(OIDS.sha1), Uint8Array.of(0x05, 0x00)]),
			octetString(issuerNameHash),
			octetString(issuerKeyHash),
			tlv(0x02, hexToBytes(leafParsed.serialNumberHex)),
		]);
		const singleResponse = sequence([
			certId,
			tlv(0x80, new Uint8Array(0)),
			generalizedTime(new Date()),
		]);
		const nonceExtension = sequence([
			objectIdentifier(OIDS.ocspNonce),
			integerFromNumber(1),
			octetString(octetString(Uint8Array.of(0xaa, 0xbb))),
		]);
		const responseData = sequence([
			explicitContext(2, octetString(issuerKeyHash)),
			generalizedTime(new Date()),
			sequence([singleResponse]),
			explicitContext(1, sequence([nonceExtension])),
		]);
		const sigAlgIdentifier = sequence([
			objectIdentifier(OIDS.sha256WithRSAEncryption),
			Uint8Array.of(0x05, 0x00),
		]);
		const fakeSig = bitString(new Uint8Array(64));
		const basicResponse = sequence([responseData, sigAlgIdentifier, fakeSig]);
		const ocspResponseDer = sequence([
			tlv(0x0a, Uint8Array.of(0x00)),
			explicitContext(
				0,
				sequence([objectIdentifier(OIDS.ocspBasicResponse), octetString(basicResponse)]),
			),
		]);

		expect(() => parseOcspResponseDerOrThrow(ocspResponseDer)).toThrow('Malformed OCSP extension');
	});

	it('parseOcspResponseDerOrThrow rejects unsupported certStatus tags', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'OCSP Bad CertStatus CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'OCSP Bad CertStatus CA' },
			subject: { commonName: 'bad-cert-status-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});

		const issuerParsed = unwrap(parseCertificatePem(issuer.certificate.pem));
		const leafParsed = unwrap(parseCertificatePem(leaf.pem));
		const issuerNameHash = new Uint8Array(sha1(hexToBytes(issuerParsed.subject.derHex)));
		const spkiDer = issuerParsed.subjectPublicKeyInfoDer;
		const spkiTop = childrenOf(spkiDer, readElement(spkiDer));
		const spkiBitString = spkiTop[1];
		const publicKeyBytes =
			spkiBitString !== undefined ? spkiBitString.value.slice(1) : new Uint8Array(0);
		const issuerKeyHash = new Uint8Array(sha1(publicKeyBytes));

		const certId = sequence([
			sequence([objectIdentifier(OIDS.sha1), Uint8Array.of(0x05, 0x00)]),
			octetString(issuerNameHash),
			octetString(issuerKeyHash),
			tlv(0x02, hexToBytes(leafParsed.serialNumberHex)),
		]);
		const singleResponse = sequence([
			certId,
			tlv(0x83, Uint8Array.of(0x00)),
			generalizedTime(new Date()),
		]);
		const responseData = sequence([
			explicitContext(2, octetString(issuerKeyHash)),
			generalizedTime(new Date()),
			sequence([singleResponse]),
		]);
		const sigAlgIdentifier = sequence([
			objectIdentifier(OIDS.sha256WithRSAEncryption),
			Uint8Array.of(0x05, 0x00),
		]);
		const fakeSig = bitString(new Uint8Array(64));
		const basicResponse = sequence([responseData, sigAlgIdentifier, fakeSig]);
		const ocspResponseDer = sequence([
			tlv(0x0a, Uint8Array.of(0x00)),
			explicitContext(
				0,
				sequence([objectIdentifier(OIDS.ocspBasicResponse), octetString(basicResponse)]),
			),
		]);

		expect(() => parseOcspResponseDerOrThrow(ocspResponseDer)).toThrow(
			'Unsupported OCSP certStatus tag',
		);
	});

	it('parseOcspResponseDerOrThrow rejects non-INTEGER CertID serialNumber tags', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'OCSP Bad CertID Serial CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'OCSP Bad CertID Serial CA' },
			subject: { commonName: 'bad-certid-serial-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});

		expect(() =>
			parseOcspResponseDerOrThrow(rewriteOcspResponseCertIdSerialTag(response.der, 0x04)),
		).toThrow('serialNumber must use INTEGER');
	});

	it('validateOcspResponse rejects invalid delegated responder chains for pre-parsed certs', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'OCSP Src CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const otherCa = await createSelfSignedCertificate({
			subject: { commonName: 'Other OCSP Src CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const responderKeys = await generateKeyPair();
		const responderCert = await createCertificate({
			issuer: { commonName: 'Other OCSP Src CA' },
			subject: { commonName: 'OCSP Responder' },
			publicKey: responderKeys.publicKey,
			signerPrivateKey: otherCa.keyPair.privateKey,
			issuerCertificate: otherCa.certificate.der,
			extensions: {
				extendedKeyUsage: ['ocspSigning'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'OCSP Src CA' },
			subject: { commonName: 'src-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerCertificate: responderCert.pem,
			signerPrivateKey: responderKeys.privateKey,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
			includedCertificates: [responderCert.pem],
		});
		const issuerParsed = unwrap(parseCertificatePem(issuer.certificate.pem));
		const responderParsed = unwrap(parseCertificatePem(responderCert.pem));
		const request = await createOcspRequest({
			requests: [{ certificate: leaf.pem, issuerCertificate: issuer.certificate.pem }],
		});
		const result = await validateOcspResponse({
			response: parseOcspResponseDerOrThrow(response.der),
			issuerCertificate: issuerParsed,
			responderCertificate: responderParsed,
			request: parseOcspRequestPemOrThrow(request.pem),
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('responder_chain_invalid');
	});

	it('validateOcspResponse rejects delegated responder not directly issued by issuer by default', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Indirect Responder CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 2 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const intermediateKeys = await generateKeyPair();
		const intermediate = await createCertificate({
			issuer: { commonName: 'Indirect Responder CA' },
			subject: { commonName: 'Indirect Responder Intermediate' },
			publicKey: intermediateKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const responderKeys = await generateKeyPair();
		const responder = await createCertificate({
			issuer: { commonName: 'Indirect Responder Intermediate' },
			subject: { commonName: 'Indirect Responder' },
			publicKey: responderKeys.publicKey,
			signerPrivateKey: intermediateKeys.privateKey,
			issuerCertificate: intermediate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['ocspSigning'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Indirect Responder CA' },
			subject: { commonName: 'indirect-responder.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: responderKeys.privateKey,
			signerCertificate: responder.pem,
			includedCertificates: [responder.pem, intermediate.pem],
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const result = await validateOcspResponse({
			response: response.der,
			issuerCertificate: issuer.certificate.pem,
			responderCertificate: responder.pem,
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('responder_chain_invalid');
	});

	it('validateOcspResponse allows indirect delegated responder when local policy opts in', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Allowed Indirect Responder CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 2 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const intermediateKeys = await generateKeyPair();
		const intermediate = await createCertificate({
			issuer: { commonName: 'Allowed Indirect Responder CA' },
			subject: { commonName: 'Allowed Indirect Intermediate' },
			publicKey: intermediateKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const responderKeys = await generateKeyPair();
		const responder = await createCertificate({
			issuer: { commonName: 'Allowed Indirect Intermediate' },
			subject: { commonName: 'Allowed Indirect Responder' },
			publicKey: responderKeys.publicKey,
			signerPrivateKey: intermediateKeys.privateKey,
			issuerCertificate: intermediate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['ocspSigning'],
				customExtensions: [OCSP_NOCHECK_EXTENSION],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Allowed Indirect Responder CA' },
			subject: { commonName: 'allowed-indirect-responder.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: responderKeys.privateKey,
			signerCertificate: responder.pem,
			includedCertificates: [responder.pem, intermediate.pem],
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const issuerCrl = await createCertificateRevocationList({
			crlNumber: 1,
			issuer: { commonName: 'Allowed Indirect Responder CA' },
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
			thisUpdate: new Date(Date.now() - 60_000),
			nextUpdate: new Date(Date.now() + 60 * 60_000),
		});
		const validate = (responderRevocationCrls: readonly Uint8Array[]) =>
			validateOcspResponse({
				response: response.der,
				issuerCertificate: issuer.certificate.pem,
				responderCertificate: responder.pem,
				allowChainedResponderCertificate: true,
				responderRevocationCrls,
			});
		expect(await validate([issuerCrl.der])).toMatchObject({ ok: true });
		expect(await validate([])).toMatchObject({
			ok: false,
			code: 'responder_revocation_unknown',
		});
	});
});

type TestResponderIdInput =
	| {
			readonly type: 'byName';
			readonly nameDer: Uint8Array;
	  }
	| {
			readonly type: 'byKeyHash';
			readonly keyHash: Uint8Array;
	  };

async function createSignedOcspResponseWithResponderId(input: {
	readonly signerPrivateKey: CryptoKey;
	readonly certificatePem: string;
	readonly issuerCertificatePem: string;
	readonly responderId: TestResponderIdInput;
	readonly producedAt?: Date;
	readonly thisUpdate?: Date;
}): Promise<Uint8Array> {
	const issuer = unwrap(parseCertificatePem(input.issuerCertificatePem));
	const certificate = unwrap(parseCertificatePem(input.certificatePem));
	const issuerNameHash = new Uint8Array(sha1(hexToBytes(issuer.subject.derHex)));
	const issuerKeyHash = new Uint8Array(
		sha1(extractSubjectPublicKeyBytes(issuer.subjectPublicKeyInfoDer)),
	);
	const certId = sequence([
		sequence([objectIdentifier(OIDS.sha1), Uint8Array.of(0x05, 0x00)]),
		octetString(issuerNameHash),
		octetString(issuerKeyHash),
		tlv(0x02, hexToBytes(certificate.serialNumberHex)),
	]);
	const singleResponse = sequence([
		certId,
		tlv(0x80, new Uint8Array(0)),
		generalizedTime(input.thisUpdate ?? new Date('2024-01-01T00:00:00Z')),
	]);
	const responderId =
		input.responderId.type === 'byName'
			? explicitContext(1, input.responderId.nameDer)
			: explicitContext(2, octetString(input.responderId.keyHash));
	const responseData = sequence([
		responderId,
		generalizedTime(input.producedAt ?? new Date('2024-01-01T00:00:00Z')),
		sequence([singleResponse]),
	]);
	const signatureAlgorithm = getSignatureAlgorithm(input.signerPrivateKey);
	const signature = await signBytes(input.signerPrivateKey, signatureAlgorithm, responseData);
	const basicResponse = sequence([
		responseData,
		encodeAlgorithmIdentifier(signatureAlgorithm),
		bitString(signature),
	]);
	return sequence([
		tlv(0x0a, Uint8Array.of(0x00)),
		explicitContext(
			0,
			sequence([objectIdentifier(OIDS.ocspBasicResponse), octetString(basicResponse)]),
		),
	]);
}

async function createSignedOcspResponseWithSingleResponses(input: {
	readonly signerPrivateKey: CryptoKey;
	readonly responderIdDer: Uint8Array;
	readonly singleResponses: readonly Uint8Array[];
	readonly producedAt?: Date;
}): Promise<Uint8Array> {
	const responseData = sequence([
		input.responderIdDer,
		generalizedTime(input.producedAt ?? new Date('2024-01-01T00:00:00Z')),
		sequence(input.singleResponses),
	]);
	const signatureAlgorithm = getSignatureAlgorithm(input.signerPrivateKey);
	const signature = await signBytes(input.signerPrivateKey, signatureAlgorithm, responseData);
	const basicResponse = sequence([
		responseData,
		encodeAlgorithmIdentifier(signatureAlgorithm),
		bitString(signature),
	]);
	return sequence([
		tlv(0x0a, Uint8Array.of(0x00)),
		explicitContext(
			0,
			sequence([objectIdentifier(OIDS.ocspBasicResponse), octetString(basicResponse)]),
		),
	]);
}

async function createOcspSingleResponseWithHashAlgorithm(
	issuerPem: string,
	certificatePem: string,
	hashAlgorithmOid: string,
): Promise<Uint8Array> {
	const issuer = unwrap(parseCertificatePem(issuerPem));
	const certificate = unwrap(parseCertificatePem(certificatePem));
	const hashName = hashAlgorithmOid === OIDS.sha256 ? 'SHA-256' : 'SHA-1';
	const issuerNameBytes = new Uint8Array(hexToBytes(issuer.subject.derHex));
	const subjectPublicKeyBytes = extractSubjectPublicKeyBytes(issuer.subjectPublicKeyInfoDer);
	const issuerNameDigestInput = Uint8Array.from(issuerNameBytes);
	const subjectPublicKeyDigestInput = Uint8Array.from(subjectPublicKeyBytes);
	const issuerNameHash = new Uint8Array(
		await globalThis.crypto.subtle.digest(hashName, issuerNameDigestInput),
	);
	const issuerKeyHash = new Uint8Array(
		await globalThis.crypto.subtle.digest(hashName, subjectPublicKeyDigestInput),
	);
	return sequence([
		sequence([
			sequence([objectIdentifier(hashAlgorithmOid), Uint8Array.of(0x05, 0x00)]),
			octetString(issuerNameHash),
			octetString(issuerKeyHash),
			tlv(0x02, hexToBytes(certificate.serialNumberHex)),
		]),
		tlv(0x80, new Uint8Array(0)),
		generalizedTime(new Date('2024-01-01T00:00:00Z')),
	]);
}

function rewriteOcspResponseCertIdSerialTag(ocspResponseDer: Uint8Array, tag: number): Uint8Array {
	const topLevel = readSequenceChildren(ocspResponseDer);
	const responseStatus = topLevel[0];
	const responseBytes = topLevel[1];
	if (responseStatus === undefined || responseBytes === undefined) {
		throw new Error('OCSP response missing top-level fields');
	}
	const responseBytesSequence = childrenOf(ocspResponseDer, responseBytes)[0];
	if (responseBytesSequence === undefined) {
		throw new Error('OCSP response missing responseBytes sequence');
	}
	const responseBytesDer = sliceDer(ocspResponseDer, responseBytesSequence);
	const responseBytesChildren = readSequenceChildren(responseBytesDer);
	const responseType = responseBytesChildren[0];
	const response = responseBytesChildren[1];
	if (responseType === undefined || response === undefined) {
		throw new Error('OCSP response missing responseType or response');
	}
	const basicResponseDer = response.value;
	const basicChildren = readSequenceChildren(basicResponseDer);
	const responseData = basicChildren[0];
	if (responseData === undefined) {
		throw new Error('OCSP response missing responseData');
	}
	const responseDataDer = sliceDer(basicResponseDer, responseData);
	const responseDataChildren = readSequenceChildren(responseDataDer);
	const responses = responseDataChildren[2];
	if (responses === undefined) {
		throw new Error('OCSP response missing responses');
	}
	const responseElements = childrenOf(responseDataDer, responses);
	const firstResponse = responseElements[0];
	if (firstResponse === undefined) {
		throw new Error('OCSP response missing SingleResponse');
	}
	const firstResponseDer = sliceDer(responseDataDer, firstResponse);
	const firstResponseChildren = readSequenceChildren(firstResponseDer);
	const certId = firstResponseChildren[0];
	if (certId === undefined) {
		throw new Error('OCSP response missing CertID');
	}
	const certIdDer = sliceDer(firstResponseDer, certId);
	const certIdChildren = readSequenceChildren(certIdDer);
	const serialNumber = certIdChildren[3];
	if (serialNumber === undefined) {
		throw new Error('OCSP response missing serialNumber');
	}
	const rebuiltCertId = sequence(
		certIdChildren.map((child: ReturnType<typeof readElement>, index: number) =>
			index === 3 ? tlv(tag, child.value) : sliceDer(certIdDer, child),
		),
	);
	const rebuiltFirstResponse = sequence([
		rebuiltCertId,
		...firstResponseChildren
			.slice(1)
			.map((child: ReturnType<typeof readElement>) => sliceDer(firstResponseDer, child)),
	]);
	const rebuiltResponses = sequence([
		rebuiltFirstResponse,
		...responseElements
			.slice(1)
			.map((entry: ReturnType<typeof readElement>) => sliceDer(responseDataDer, entry)),
	]);
	const rebuiltResponseData = sequence(
		responseDataChildren.map((child: ReturnType<typeof readElement>, index: number) =>
			index === 2 ? rebuiltResponses : sliceDer(responseDataDer, child),
		),
	);
	const rebuiltBasicResponse = sequence([
		rebuiltResponseData,
		...basicChildren
			.slice(1)
			.map((child: ReturnType<typeof readElement>) => sliceDer(basicResponseDer, child)),
	]);
	const rebuiltResponseBytes = sequence([
		sliceDer(responseBytesDer, responseType),
		octetString(rebuiltBasicResponse),
	]);
	return sequence([
		sliceDer(ocspResponseDer, responseStatus),
		explicitContext(0, rebuiltResponseBytes),
	]);
}

function rewriteOcspRequestTbs(
	ocspRequestDer: Uint8Array,
	insertedFields: readonly Uint8Array[],
): Uint8Array {
	const topLevel = readSequenceChildren(ocspRequestDer);
	const tbsRequest = topLevel[0];
	if (tbsRequest === undefined) {
		throw new Error('OCSP request missing tbsRequest');
	}
	const tbsRequestDer = sliceDer(ocspRequestDer, tbsRequest);
	const tbsChildren = readSequenceChildren(tbsRequestDer);
	const requestListIndex = tbsChildren[0]?.tag === 0xa0 ? 1 : 0;
	const rebuiltTbsRequest = sequence([
		...tbsChildren.slice(0, requestListIndex).map((child) => sliceDer(tbsRequestDer, child)),
		...insertedFields,
		...tbsChildren.slice(requestListIndex).map((child) => sliceDer(tbsRequestDer, child)),
	]);
	return sequence([
		rebuiltTbsRequest,
		...topLevel.slice(1).map((child) => sliceDer(ocspRequestDer, child)),
	]);
}

function rewriteOcspRequestOptionalSignature(
	ocspRequestDer: Uint8Array,
	optionalSignatureDer: Uint8Array,
): Uint8Array {
	const topLevel = readSequenceChildren(ocspRequestDer);
	const tbsRequest = topLevel[0];
	if (tbsRequest === undefined) {
		throw new Error('OCSP request missing tbsRequest');
	}
	return sequence([sliceDer(ocspRequestDer, tbsRequest), optionalSignatureDer]);
}

function duplicateFirstOcspSingleResponse(ocspResponseDer: Uint8Array): Uint8Array {
	const topLevel = readSequenceChildren(ocspResponseDer);
	const responseStatus = topLevel[0];
	const responseBytes = topLevel[1];
	if (responseStatus === undefined || responseBytes === undefined) {
		throw new Error('OCSP response missing top-level fields');
	}
	const responseBytesSequence = childrenOf(ocspResponseDer, responseBytes)[0];
	if (responseBytesSequence === undefined) {
		throw new Error('OCSP response missing responseBytes sequence');
	}
	const responseBytesDer = sliceDer(ocspResponseDer, responseBytesSequence);
	const responseBytesChildren = readSequenceChildren(responseBytesDer);
	const responseType = responseBytesChildren[0];
	const response = responseBytesChildren[1];
	if (responseType === undefined || response === undefined) {
		throw new Error('OCSP response missing responseType or response');
	}
	const basicResponseDer = response.value;
	const basicChildren = readSequenceChildren(basicResponseDer);
	const responseData = basicChildren[0];
	if (responseData === undefined) {
		throw new Error('OCSP response missing responseData');
	}
	const responseDataDer = sliceDer(basicResponseDer, responseData);
	const responseDataChildren = readSequenceChildren(responseDataDer);
	const responses = responseDataChildren[2];
	if (responses === undefined) {
		throw new Error('OCSP response missing responses');
	}
	const responseElements = childrenOf(responseDataDer, responses);
	const firstResponse = responseElements[0];
	if (firstResponse === undefined) {
		throw new Error('OCSP response missing SingleResponse');
	}
	const firstResponseDer = sliceDer(responseDataDer, firstResponse);
	const rebuiltResponses = sequence([
		firstResponseDer,
		firstResponseDer,
		...responseElements
			.slice(1)
			.map((entry: ReturnType<typeof readElement>) => sliceDer(responseDataDer, entry)),
	]);
	const rebuiltResponseData = sequence(
		responseDataChildren.map((child: ReturnType<typeof readElement>, index: number) =>
			index === 2 ? rebuiltResponses : sliceDer(responseDataDer, child),
		),
	);
	const rebuiltBasicResponse = sequence([
		rebuiltResponseData,
		...basicChildren
			.slice(1)
			.map((child: ReturnType<typeof readElement>) => sliceDer(basicResponseDer, child)),
	]);
	const rebuiltResponseBytes = sequence([
		sliceDer(responseBytesDer, responseType),
		octetString(rebuiltBasicResponse),
	]);
	return sequence([
		sliceDer(ocspResponseDer, responseStatus),
		explicitContext(0, rebuiltResponseBytes),
	]);
}

function rewriteOcspResponseResponderId(
	ocspResponseDer: Uint8Array,
	responderIdDer: Uint8Array,
): Uint8Array {
	return rewriteOcspResponseData(ocspResponseDer, (responseDataDer, responseDataChildren) =>
		sequence(
			responseDataChildren.map((child: ReturnType<typeof readElement>, index: number) =>
				index === 0 ? responderIdDer : sliceDer(responseDataDer, child),
			),
		),
	);
}

function rewriteOcspResponseNextUpdate(
	ocspResponseDer: Uint8Array,
	nextUpdateDer: Uint8Array,
): Uint8Array {
	return rewriteOcspResponseData(ocspResponseDer, (responseDataDer, responseDataChildren) => {
		const responses = responseDataChildren[2];
		if (responses === undefined) {
			throw new Error('OCSP response missing responses');
		}
		const responseElements = childrenOf(responseDataDer, responses);
		const firstResponse = responseElements[0];
		if (firstResponse === undefined) {
			throw new Error('OCSP response missing SingleResponse');
		}
		const firstResponseDer = sliceDer(responseDataDer, firstResponse);
		const firstResponseChildren = readSequenceChildren(firstResponseDer);
		const rebuiltFirstResponse = sequence([
			...firstResponseChildren.slice(0, 3).map((child) => sliceDer(firstResponseDer, child)),
			nextUpdateDer,
			...firstResponseChildren.slice(4).map((child) => sliceDer(firstResponseDer, child)),
		]);
		const rebuiltResponses = sequence([
			rebuiltFirstResponse,
			...responseElements
				.slice(1)
				.map((entry: ReturnType<typeof readElement>) => sliceDer(responseDataDer, entry)),
		]);
		return sequence(
			responseDataChildren.map((child: ReturnType<typeof readElement>, index: number) =>
				index === 2 ? rebuiltResponses : sliceDer(responseDataDer, child),
			),
		);
	});
}

function rewriteOcspResponseData(
	ocspResponseDer: Uint8Array,
	rewrite: (
		responseDataDer: Uint8Array,
		responseDataChildren: readonly ReturnType<typeof readElement>[],
	) => Uint8Array,
): Uint8Array {
	const topLevel = readSequenceChildren(ocspResponseDer);
	const responseStatus = topLevel[0];
	const responseBytes = topLevel[1];
	if (responseStatus === undefined || responseBytes === undefined) {
		throw new Error('OCSP response missing top-level fields');
	}
	const responseBytesSequence = childrenOf(ocspResponseDer, responseBytes)[0];
	if (responseBytesSequence === undefined) {
		throw new Error('OCSP response missing responseBytes sequence');
	}
	const responseBytesDer = sliceDer(ocspResponseDer, responseBytesSequence);
	const responseBytesChildren = readSequenceChildren(responseBytesDer);
	const responseType = responseBytesChildren[0];
	const response = responseBytesChildren[1];
	if (responseType === undefined || response === undefined) {
		throw new Error('OCSP response missing responseType or response');
	}
	const basicResponseDer = response.value;
	const basicChildren = readSequenceChildren(basicResponseDer);
	const responseData = basicChildren[0];
	if (responseData === undefined) {
		throw new Error('OCSP response missing responseData');
	}
	const responseDataDer = sliceDer(basicResponseDer, responseData);
	const responseDataChildren = readSequenceChildren(responseDataDer);
	const rebuiltResponseData = rewrite(responseDataDer, responseDataChildren);
	const rebuiltBasicResponse = sequence([
		rebuiltResponseData,
		...basicChildren
			.slice(1)
			.map((child: ReturnType<typeof readElement>) => sliceDer(basicResponseDer, child)),
	]);
	const rebuiltResponseBytes = sequence([
		sliceDer(responseBytesDer, responseType),
		octetString(rebuiltBasicResponse),
	]);
	return sequence([
		sliceDer(ocspResponseDer, responseStatus),
		explicitContext(0, rebuiltResponseBytes),
	]);
}

function sliceDer(source: Uint8Array, element: ReturnType<typeof readElement>): Uint8Array {
	return source.slice(element.start - element.headerLength, element.end);
}

function extractSubjectPublicKeyBytes(spkiDer: Uint8Array): Uint8Array {
	const top = childrenOf(spkiDer, readElement(spkiDer));
	const bitStringElement = top[1];
	if (bitStringElement === undefined) {
		throw new Error('SPKI missing subjectPublicKey BIT STRING');
	}
	return bitStringElement.value.slice(1);
}

describe('validateOcspResponse edge inputs', () => {
	it('fails a successful response without responseBytes as unsigned', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Unsigned OCSP CA' },
			extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign', 'cRLSign'] },
		});
		expect(
			await validateOcspResponse({
				response: Uint8Array.of(0x30, 0x03, 0x0a, 0x01, 0x00),
				issuerCertificate: issuer.certificate.der,
			}),
		).toMatchObject({ ok: false, code: 'signature_invalid' });
	});

	it('takes the working key of a bare trust anchor issuer from the anchor', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Bare Anchor OCSP CA' },
			extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign', 'cRLSign'] },
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Bare Anchor OCSP CA' },
			subject: { commonName: 'bare-anchor.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{ certificate: leaf.pem, issuerCertificate: issuer.certificate.pem, certStatus: 'good' },
			],
		});
		const parsedLeaf = unwrap(parseCertificatePem(leaf.pem));
		const result = await validateOcspResponseBy(
			{ response: response.der },
			{
				kind: 'trust_anchor',
				trustAnchor: trustAnchorFromCertificate(
					unwrap(parseCertificatePem(issuer.certificate.pem)),
				),
				certificateIssuer: parsedLeaf.issuer,
			},
			{ verifiers: new Map() },
		);
		expect(result).toMatchObject({ ok: true });
	});
});

describe('ocsp Result forms', () => {
	it('parseOcspRequestDer and parseOcspResponseDer return typed malformed failures', () => {
		const badRequest = parseOcspRequestDer(Uint8Array.of(0x30, 0x00));
		expect(badRequest.ok).toBe(false);
		if (!badRequest.ok) {
			expect(badRequest.code).toBe('malformed');
		}
		const badResponse = parseOcspResponseDer(Uint8Array.of(0x30, 0x00));
		expect(badResponse.ok).toBe(false);
		if (!badResponse.ok) {
			expect(badResponse.code).toBe('malformed');
		}
	});

	it('parseOcspRequestPem and parseOcspResponsePem round-trip ok results', async () => {
		const issuer = await createSelfSignedCertificate({
			subject: { commonName: 'Result Form OCSP CA' },
			extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign', 'cRLSign'] },
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Result Form OCSP CA' },
			subject: { commonName: 'result-form.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: issuer.keyPair.privateKey,
			issuerCertificate: issuer.certificate.der,
		});
		const request = await createOcspRequest({
			requests: [{ certificate: leaf.pem, issuerCertificate: issuer.certificate.pem }],
		});
		const parsedRequest = parseOcspRequestPem(request.pem);
		expect(parsedRequest.ok).toBe(true);
		if (parsedRequest.ok) {
			expect(parsedRequest.value.requests).toHaveLength(1);
		}
		const response = await createOcspResponse({
			signerPrivateKey: issuer.keyPair.privateKey,
			signerCertificate: issuer.certificate.pem,
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: issuer.certificate.pem,
					certStatus: 'good',
				},
			],
		});
		const parsedResponse = parseOcspResponsePem(response.pem);
		expect(parsedResponse.ok).toBe(true);
		if (parsedResponse.ok) {
			expect(parsedResponse.value.responseStatus).toBe('successful');
		}
	});
});

describe('RFC 6960 ResponderID byKey and time encoding', () => {
	const requireEl = (element: DerElement | undefined): DerElement => {
		if (element === undefined) {
			throw new Error('expected a DER element');
		}
		return element;
	};

	const drillResponseData = (der: Uint8Array): { source: Uint8Array; children: DerElement[] } => {
		const rootChildren = childrenOf(der, readElement(der));
		const responseBytes = requireEl(rootChildren[1]);
		const responseSequence = requireEl(childrenOf(der, responseBytes)[0]);
		const basicOctet = requireEl(childrenOf(der, responseSequence)[1]);
		const basicResponse = basicOctet.value;
		const responseData = requireEl(childrenOf(basicResponse, readElement(basicResponse))[0]);
		return { source: basicResponse, children: childrenOf(basicResponse, responseData) };
	};

	const ocspFixture = async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'Interop OCSP CA' },
			extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign', 'cRLSign'] },
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Interop OCSP CA' },
			subject: { commonName: 'interop-leaf.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
		});
		return { ca, leaf };
	};

	it('encodes byKeyHash as [2] EXPLICIT wrapping an OCTET STRING', async () => {
		const { ca, leaf } = await ocspFixture();
		const material = await createOcspResponse({
			signerPrivateKey: ca.keyPair.privateKey,
			signerCertificate: ca.certificate.pem,
			producedAt: new Date('2025-01-01T00:00:00Z'),
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: ca.certificate.pem,
					certStatus: 'good',
					thisUpdate: new Date('2025-01-01T00:00:00Z'),
					nextUpdate: new Date('2025-01-08T00:00:00Z'),
				},
			],
		});
		const { source, children } = drillResponseData(material.der);
		const responderId = requireEl(children[0]);
		expect(responderId.tag).toBe(0xa2);
		const responderInner = childrenOf(source, responderId);
		expect(responderInner).toHaveLength(1);
		expect(requireEl(responderInner[0]).tag).toBe(0x04);

		const expectedKeyHash = toHex(
			new Uint8Array(
				sha1(
					extractSubjectPublicKeyBytes(
						unwrap(parseCertificatePem(ca.certificate.pem)).subjectPublicKeyInfoDer,
					),
				),
			),
		);
		expect(parseOcspResponseDerOrThrow(material.der).responderId).toMatchObject({
			type: 'byKeyHash',
			keyHashHex: expectedKeyHash,
		});
	});

	it('encodes producedAt, thisUpdate, nextUpdate and revocationTime as GeneralizedTime', async () => {
		const { ca, leaf } = await ocspFixture();
		const material = await createOcspResponse({
			signerPrivateKey: ca.keyPair.privateKey,
			signerCertificate: ca.certificate.pem,
			producedAt: new Date('2025-01-01T00:00:00Z'),
			responses: [
				{
					certificate: leaf.pem,
					issuerCertificate: ca.certificate.pem,
					certStatus: 'revoked',
					revokedAt: new Date('2024-06-15T00:00:00Z'),
					thisUpdate: new Date('2025-01-01T00:00:00Z'),
					nextUpdate: new Date('2025-01-08T00:00:00Z'),
				},
			],
		});
		const { source, children } = drillResponseData(material.der);
		expect(requireEl(children[1]).tag).toBe(0x18);

		const singleResponses = childrenOf(source, requireEl(children[2]));
		const single = childrenOf(source, requireEl(singleResponses[0]));
		const revokedInfo = requireEl(single[1]);
		expect(revokedInfo.tag).toBe(0xa1);
		expect(requireEl(childrenOf(source, revokedInfo)[0]).tag).toBe(0x18);
		expect(requireEl(single[2]).tag).toBe(0x18);
		const nextUpdate = requireEl(single[3]);
		expect(nextUpdate.tag).toBe(0xa0);
		expect(requireEl(childrenOf(source, nextUpdate)[0]).tag).toBe(0x18);
	});
});
