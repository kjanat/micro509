import { describe, expect, it } from 'bun:test';
import { X509Certificate } from 'node:crypto';
import {
	createCertificate,
	createSelfSignedCertificate,
	findExtension,
	generateKeyPair,
	isResultError,
	parseCertificateDer,
	parseCertificatePem,
	parseCertificateSigningRequestPem,
	unwrap,
	verifyCertificateChain,
} from '#micro509';
import { toHex } from '#micro509/internal/asn1/asn1';
import { readElement, sequence } from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import { encodeRsaPssParameters, rsaPssParametersForHash } from '#micro509/internal/crypto/rsa-pss';
import { encodeName, encodeRelativeDistinguishedName, encodeSubjectAltName } from '#micro509/x509';
import { expectRejectedErrorCode } from '#test/helpers/assertions';
import { encodeUncheckedCrlDistributionPoints } from '#test/helpers/crl';
import { childrenOf, decodeObjectIdentifier, hasExtensionOid } from '#test/helpers/der';
import {
	createCertificateWithRawExtensions,
	createCsrWithRawExtensions,
	createSelfSignedCertificateWithRawExtensions,
	reissueSelfSignedCertificateWithName,
} from '#test/helpers/x509';

function expectThrownErrorCode(fn: () => unknown, code: string): void {
	try {
		fn();
	} catch (error) {
		expect(isResultError(error)).toBe(true);
		expect(isResultError(error) ? error.code : undefined).toBe(code);
		return;
	}
	throw new Error(`expected a ResultError with code '${code}', but the call returned`);
}

describe('certificate', () => {
	it.each(['PEM', 'DER', 'parsed'] as const)(
		'copies repeated and multi-valued RDNs in order from a %s issuer',
		async (format) => {
			const ca = await createSelfSignedCertificate({
				subject: { commonName: 'CA' },
				extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign'] },
			});
			const name = sequence([
				encodeRelativeDistinguishedName([{ type: 'organizationalUnit', value: 'First' }]),
				encodeRelativeDistinguishedName([
					{ type: 'commonName', value: 'Example CA' },
					{ type: 'organization', value: 'Example' },
				]),
				encodeRelativeDistinguishedName([{ type: 'organizationalUnit', value: 'Second' }]),
			]);
			const der = await reissueSelfSignedCertificateWithName(
				ca.certificate.der,
				ca.keyPair.privateKey,
				name,
			);
			const parsed = unwrap(parseCertificateDer(der));
			const leaf = await generateKeyPair();
			const input = {
				subject: { commonName: 'leaf.example' },
				publicKey: leaf.publicKey,
				signerPrivateKey: ca.keyPair.privateKey,
			};
			const source = new X509Certificate(der);
			const issuerCertificate = { DER: der, PEM: source.toString(), parsed }[format];
			const cert = await createCertificate({ ...input, issuerCertificate });
			const child = unwrap(parseCertificateDer(cert.der));
			expect(child.issuer.derHex).toBe(toHex(name));
			expect(child.issuer.rdns).toEqual(parsed.subject.rdns);
			expect(child.authorityKeyIdentifier).toBe(parsed.subjectKeyIdentifier);
			expect(new X509Certificate(cert.der).verify(source.publicKey)).toBe(true);
		},
	);

	it('uses an explicit issuer name even when a certificate supplies the authority key identifier', async () => {
		const ca = await createSelfSignedCertificate({ subject: { commonName: 'CA' } });
		const parsed = unwrap(parseCertificateDer(ca.certificate.der));
		const input = {
			subject: { commonName: 'leaf.example' },
			publicKey: (await generateKeyPair()).publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: parsed,
		};
		const explicit = await createCertificate({
			...input,
			issuer: { commonName: 'Explicit' },
		});
		const child = unwrap(parseCertificateDer(explicit.der));
		expect(child.issuer.values.commonName).toBe('Explicit');
		expect(child.authorityKeyIdentifier).toBe(parsed.subjectKeyIdentifier);
		await expectRejectedErrorCode(
			createCertificate({ ...input, issuer: {} }),
			'issuer_distinguished_name_empty',
		);
	});

	it('rejects a non-critical SAN on an empty subject', async () => {
		const keys = await generateKeyPair();
		await expectRejectedErrorCode(
			createCertificate({
				subject: {},
				publicKey: keys.publicKey,
				signerPrivateKey: keys.privateKey,
				issuer: { commonName: 'CA' },
				extensions: {
					subjectAltNames: [{ type: 'dns', value: 'leaf.example' }],
					critical: { subjectAltNames: false },
				},
			}),
			'empty_subject_requires_subject_alt_name',
		);
	});

	it('rejects an empty subject as a derived issuer name', async () => {
		const keys = await generateKeyPair();
		const empty = await createCertificate({
			subject: {},
			publicKey: keys.publicKey,
			signerPrivateKey: keys.privateKey,
			issuer: { commonName: 'CA' },
			extensions: { subjectAltNames: [{ type: 'dns', value: 'leaf.example' }] },
		});
		await expectRejectedErrorCode(
			createCertificate({
				publicKey: keys.publicKey,
				signerPrivateKey: keys.privateKey,
				subject: { commonName: 'leaf.example' },
				issuerCertificate: empty.der,
			}),
			'issuer_distinguished_name_empty',
		);
	});

	it('creates a self-signed certificate with SANs and exportable keys', async () => {
		const result = await createSelfSignedCertificate({
			subject: {
				commonName: 'example.com',
				organization: 'Acme',
				country: 'US',
			},
			validity: { days: 14 },
			extensions: {
				keyUsage: ['digitalSignature', 'keyEncipherment'],
				subjectAltNames: [
					{ type: 'dns', value: 'example.com' },
					{ type: 'ip', value: '127.0.0.1' },
				],
			},
		});

		const certificate = new X509Certificate(result.certificate.pem);
		expect(result.certificate.pem).toContain('BEGIN CERTIFICATE');
		expect(result.certificate.der.byteLength).toBeGreaterThan(0);
		expect(certificate.subject).toContain('CN=example.com');
		expect(certificate.issuer).toContain('CN=example.com');
		expect(certificate.checkHost('example.com')).toBe('example.com');
		expect(certificate.checkIP('127.0.0.1')).toBe('127.0.0.1');
		expect(await result.keyPair.exportPkcs8Pem()).toContain('BEGIN PRIVATE KEY');
		expect(await result.keyPair.exportSpkiPem()).toContain('BEGIN PUBLIC KEY');
		expect(await result.keyPair.exportPublicJwk()).toHaveProperty('kty');
	});

	it('creates a leaf certificate signed by a CA', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'Micro509 Test CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Micro509 Test CA' },
			subject: { commonName: 'leaf.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['serverAuth', { type: 'oid', value: '1.2.3.4.5' }],
				authorityInfoAccess: [
					{ method: 'ocsp', location: { type: 'uri', value: 'http://ocsp.example.test' } },
					{
						method: 'caIssuers',
						location: { type: 'uri', value: 'http://issuer.example.test/ca.der' },
					},
				],
				crlDistributionPoints: [
					{
						distributionPoint: {
							type: 'fullName',
							fullName: [{ type: 'uri', value: 'http://issuer.example.test/ca.crl' }],
						},
					},
				],
				subjectAltNames: [{ type: 'dns', value: 'leaf.example' }],
			},
		});

		const leafCertificate = new X509Certificate(leaf.pem);
		expect(leafCertificate.issuer).toContain('CN=Micro509 Test CA');
		expect(leafCertificate.checkHost('leaf.example')).toBe('leaf.example');
		expect(
			await verifyCertificateChain({
				leaf: leaf.pem,
				roots: [ca.certificate.pem],
				purpose: 'serverAuth',
				serviceIdentity: { type: 'dns', value: 'leaf.example' },
			}),
		).toMatchObject({ ok: true });
		expect(hasExtensionOid(leaf.der, OIDS.extendedKeyUsage)).toBe(true);
		const parsed = unwrap(parseCertificatePem(leaf.pem));
		expect(parsed.subject.values.commonName).toBe('leaf.example');
		expect(parsed.issuer.values.commonName).toBe('Micro509 Test CA');
		expect(parsed.subjectAltNames).toEqual([{ type: 'dns', value: 'leaf.example' }]);
		expect(parsed.extendedKeyUsage).toEqual(['serverAuth', { type: 'oid', value: '1.2.3.4.5' }]);
		expect(parsed.authorityInfoAccess).toEqual([
			{ method: 'ocsp', location: { type: 'uri', value: 'http://ocsp.example.test' } },
			{
				method: 'caIssuers',
				location: { type: 'uri', value: 'http://issuer.example.test/ca.der' },
			},
		]);
		expect(parsed.crlDistributionPoints).toEqual([
			{
				distributionPoint: {
					type: 'fullName',
					fullName: [{ type: 'uri', value: 'http://issuer.example.test/ca.crl' }],
				},
			},
		]);
	});

	it('creates RSA-PSS-signed certificates with explicit parameters', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'RSA-PSS Root CA' },
			algorithm: {
				kind: 'rsa',
				modulusLength: 2048,
				hash: 'SHA-384',
				scheme: 'pss',
			},
			signature: { kind: 'rsa-pss' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'RSA-PSS Root CA' },
			subject: { commonName: 'rsa-pss-leaf.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			signature: { kind: 'rsa-pss', saltLength: 48 },
			extensions: {
				subjectAltNames: [{ type: 'dns', value: 'rsa-pss-leaf.example' }],
			},
		});

		const expectedParameters = encodeRsaPssParameters(rsaPssParametersForHash('SHA-384'));
		expect(unwrap(parseCertificatePem(root.certificate.pem))).toMatchObject({
			signatureAlgorithmOid: OIDS.rsassaPss,
			signatureAlgorithmParametersDer: expectedParameters,
		});
		expect(unwrap(parseCertificatePem(leaf.pem))).toMatchObject({
			signatureAlgorithmOid: OIDS.rsassaPss,
			signatureAlgorithmParametersDer: expectedParameters,
		});
		expect(
			await verifyCertificateChain({
				leaf: leaf.pem,
				roots: [root.certificate.pem],
				purpose: 'serverAuth',
				serviceIdentity: { type: 'dns', value: 'rsa-pss-leaf.example' },
			}),
		).toMatchObject({ ok: true });

		// The raw-extension helpers re-sign what the builder produced, so they carry
		// the same signature profile rather than falling back to the key's default.
		const splicedLeaf = await createCertificateWithRawExtensions({
			issuer: { commonName: 'RSA-PSS Root CA' },
			subject: { commonName: 'rsa-pss-spliced.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			signature: { kind: 'rsa-pss', saltLength: 48 },
			extensions: {
				customExtensions: [
					{
						oid: OIDS.subjectAltName,
						value: sequence([encodeSubjectAltName({ type: 'dns', value: 'spliced.example' })]),
					},
				],
			},
		});
		expect(unwrap(parseCertificatePem(splicedLeaf.pem))).toMatchObject({
			signatureAlgorithmOid: OIDS.rsassaPss,
			signatureAlgorithmParametersDer: expectedParameters,
		});
		const splicedCsr = await createCsrWithRawExtensions({
			subject: { commonName: 'rsa-pss-spliced-csr.example' },
			publicKey: root.keyPair.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			signature: { kind: 'rsa-pss', saltLength: 48 },
			extensions: {
				customExtensions: [
					{
						oid: OIDS.subjectAltName,
						value: sequence([encodeSubjectAltName({ type: 'dns', value: 'spliced-csr.example' })]),
					},
				],
			},
		});
		expect(unwrap(parseCertificateSigningRequestPem(splicedCsr.pem))).toMatchObject({
			signatureAlgorithmOid: OIDS.rsassaPss,
		});
	});

	it('creates P-521-signed certificates with ECDSA SHA-512', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'P-521 Root CA' },
			algorithm: {
				kind: 'ecdsa',
				curve: 'P-521',
			},
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair({
			kind: 'ecdsa',
			curve: 'P-521',
		});
		const leaf = await createCertificate({
			issuer: { commonName: 'P-521 Root CA' },
			subject: { commonName: 'p521-leaf.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				subjectAltNames: [{ type: 'dns', value: 'p521-leaf.example' }],
			},
		});

		expect(unwrap(parseCertificatePem(root.certificate.pem)).signatureAlgorithmOid).toBe(
			OIDS.ecdsaWithSHA512,
		);
		expect(unwrap(parseCertificatePem(leaf.pem))).toMatchObject({
			signatureAlgorithmOid: OIDS.ecdsaWithSHA512,
			publicKeyParametersOid: OIDS.secp521r1,
		});
		expect(
			await verifyCertificateChain({
				leaf: leaf.pem,
				roots: [root.certificate.pem],
				purpose: 'serverAuth',
				serviceIdentity: { type: 'dns', value: 'p521-leaf.example' },
			}),
		).toMatchObject({ ok: true });
	});

	it('parses structured CRL distribution points with full and relative names', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'Structured DP CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const altIssuerDnHex = toHex(encodeName({ commonName: 'Alt CRL Issuer' }));
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Structured DP CA' },
			subject: { commonName: 'structured-dp.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			extensions: {
				crlDistributionPoints: [
					{
						distributionPoint: {
							type: 'relativeName',
							relativeName: [
								{ type: 'organization', value: 'Example PKI' },
								{ type: 'commonName', value: 'leaf-partition' },
							],
						},
						reasons: ['keyCompromise', 'privilegeWithdrawn'],
						crlIssuer: [{ type: 'directoryName', derHex: altIssuerDnHex }],
					},
					{
						distributionPoint: {
							type: 'fullName',
							fullName: [
								{ type: 'uri', value: 'http://issuer.example.test/full.crl' },
								{ type: 'dns', value: 'full-crl.example.test' },
							],
						},
					},
				],
				subjectAltNames: [{ type: 'dns', value: 'structured-dp.example' }],
			},
		});

		const parsed = unwrap(parseCertificatePem(leaf.pem));
		expect(parsed.crlDistributionPoints).toHaveLength(2);
		expect(parsed.crlDistributionPoints?.[0]).toMatchObject({
			distributionPoint: {
				type: 'relativeName',
				relativeName: {
					values: {
						organization: 'Example PKI',
						commonName: 'leaf-partition',
					},
				},
			},
			reasons: { flags: ['keyCompromise', 'privilegeWithdrawn'], nonZeroPadding: false },
			crlIssuer: [{ type: 'directoryName', derHex: altIssuerDnHex }],
		});
		expect(parsed.crlDistributionPoints?.[1]).toEqual({
			distributionPoint: {
				type: 'fullName',
				fullName: [
					{ type: 'uri', value: 'http://issuer.example.test/full.crl' },
					{ type: 'dns', value: 'full-crl.example.test' },
				],
			},
		});
	});

	it('parses issuer-only CRL distribution points that name a non-DN CRL issuer', async () => {
		const { certificate } = await createSelfSignedCertificateWithRawExtensions({
			subject: { commonName: 'issuer-only-dp.example' },
			extensions: {
				customExtensions: [
					{
						oid: OIDS.cRLDistributionPoints,
						value: encodeUncheckedCrlDistributionPoints([
							{
								crlIssuer: [
									{ type: 'dns', value: 'indirect-issuer.example.test' },
									{ type: 'uri', value: 'http://issuer.example.test/indirect.crl' },
								],
							},
						]),
					},
				],
			},
		});

		const parsed = unwrap(parseCertificatePem(certificate.pem));
		expect(parsed.crlDistributionPoints).toEqual([
			{
				crlIssuer: [
					{ type: 'dns', value: 'indirect-issuer.example.test' },
					{ type: 'uri', value: 'http://issuer.example.test/indirect.crl' },
				],
			},
		]);
	});

	it('rejects a non-directoryName cRLIssuer at build (RFC 5280 §4.2.1.13)', async () => {
		await expectRejectedErrorCode(
			createSelfSignedCertificate({
				subject: { commonName: 'nondn-crl-issuer.example' },
				extensions: {
					crlDistributionPoints: [
						{
							distributionPoint: {
								type: 'fullName',
								fullName: [{ type: 'uri', value: 'http://example.test/nondn.crl' }],
							},
							crlIssuer: [{ type: 'uri', value: 'http://example.test/issuer.crl' }],
						},
					],
				},
			}),
			'distribution_point_crl_issuer_not_directory_name',
		);
	});

	it('roundtrips email, URI, and IPv6 SANs through build and parse', async () => {
		const { certificate } = await createSelfSignedCertificate({
			subject: { commonName: 'san-variety' },
			extensions: {
				subjectAltNames: [
					{ type: 'email', value: 'user@example.com' },
					{ type: 'uri', value: 'https://example.com/path' },
					{ type: 'ip', value: 'fe80::1' },
				],
			},
		});
		const parsed = unwrap(parseCertificatePem(certificate.pem));
		expect(parsed.subjectAltNames).toEqual([
			{ type: 'email', value: 'user@example.com' },
			{ type: 'uri', value: 'https://example.com/path' },
			{ type: 'ip', value: 'fe80:0:0:0:0:0:0:1' },
		]);
	});

	it('passes through custom AIA method OIDs', async () => {
		const { certificate } = await createSelfSignedCertificate({
			subject: { commonName: 'aia-custom' },
			extensions: {
				authorityInfoAccess: [
					{
						method: { type: 'oid', value: '1.3.6.1.5.5.7.48.99' },
						location: { type: 'uri', value: 'http://custom.example/aia' },
					},
				],
			},
		});
		const parsed = unwrap(parseCertificatePem(certificate.pem));
		expect(parsed.authorityInfoAccess).toEqual([
			{
				method: { type: 'oid', value: '1.3.6.1.5.5.7.48.99' },
				location: { type: 'uri', value: 'http://custom.example/aia' },
			},
		]);
	});

	it('round-trips policy extensions through certificate create/parse flows', async () => {
		const { certificate } = await createSelfSignedCertificate({
			subject: { commonName: 'policy-cert.example' },
			extensions: {
				certificatePolicies: [
					{
						policyIdentifier: '1.2.3.4.1',
						policyQualifiers: [
							{ type: 'cps', uri: 'https://example.com/cps' },
							{
								type: 'userNotice',
								noticeRef: {
									organization: 'Example PKI',
									noticeNumbers: [7],
								},
								explicitText: 'policy notice',
							},
						],
					},
				],
				policyMappings: [{ issuerDomainPolicy: '1.2.3.4.1', subjectDomainPolicy: '1.2.3.4.2' }],
				policyConstraints: {
					requireExplicitPolicy: 1,
					inhibitPolicyMapping: 2,
				},
				inhibitAnyPolicy: { skipCerts: 3 },
			},
		});

		const parsed = unwrap(parseCertificatePem(certificate.pem));
		const certificatePolicies = findExtension(parsed.extensions, OIDS.certificatePolicies);
		const policyMappings = findExtension(parsed.extensions, OIDS.policyMappings);
		const policyConstraints = findExtension(parsed.extensions, OIDS.policyConstraints);
		const inhibitAnyPolicy = findExtension(parsed.extensions, OIDS.inhibitAnyPolicy);

		expect(parsed.certificatePolicies).toEqual([
			{
				policyIdentifier: '1.2.3.4.1',
				policyQualifiers: [
					{ type: 'cps', uri: 'https://example.com/cps' },
					{
						type: 'userNotice',
						noticeRef: {
							organization: 'Example PKI',
							noticeNumbers: [7],
						},
						explicitText: 'policy notice',
						explicitTextType: 'utf8String',
					},
				],
			},
		]);
		expect(parsed.policyMappings).toEqual([
			{ issuerDomainPolicy: '1.2.3.4.1', subjectDomainPolicy: '1.2.3.4.2' },
		]);
		expect(parsed.policyConstraints).toEqual({
			requireExplicitPolicy: 1,
			inhibitPolicyMapping: 2,
		});
		expect(parsed.inhibitAnyPolicy).toEqual({ skipCerts: 3 });
		expect(certificatePolicies?.critical).toBe(false);
		expect(policyMappings?.critical).toBe(true);
		expect(policyConstraints?.critical).toBe(true);
		expect(inhibitAnyPolicy?.critical).toBe(true);
		expect(readPolicyInformationOids(certificatePolicies?.valueDer)).toEqual(['1.2.3.4.1']);
		expect(readPolicyQualifierOids(certificatePolicies?.valueDer)).toEqual([
			OIDS.cpsPolicyQualifier,
			OIDS.userNoticePolicyQualifier,
		]);
		expect(readPolicyMappings(policyMappings?.valueDer)).toEqual([['1.2.3.4.1', '1.2.3.4.2']]);
		expect(readImplicitIntegerSequence(policyConstraints?.valueDer)).toEqual([1, 2]);
		expect(readDerInteger(inhibitAnyPolicy?.valueDer)).toBe(3);
	});

	it('rejects notAfter <= notBefore', async () => {
		await expectRejectedErrorCode(
			createSelfSignedCertificate({
				subject: { commonName: 'bad-validity' },
				validity: {
					notBefore: new Date('2025-01-02T00:00:00Z'),
					notAfter: new Date('2025-01-01T00:00:00Z'),
				},
			}),
			'validity_not_after_before_not_before',
		);
	});

	it.each([
		['notBefore', { notBefore: new Date(Number.NaN) }],
		['notAfter', { notAfter: new Date(Number.NaN) }],
		['days', { days: Number.NaN }],
	] as const)('rejects an invalid %s as validity_date_invalid', async (_field, validity) => {
		await expectRejectedErrorCode(
			createSelfSignedCertificate({ subject: { commonName: 'bad-date' }, validity }),
			'validity_date_invalid',
		);
	});

	it('allows empty subject DN when SAN is present and marks SAN critical (RFC 5280 §4.2.1.6)', async () => {
		// The issuer must be non-empty (§4.1.2.4), so an empty subject is only valid
		// on a CA-issued leaf, not a self-signed certificate.
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'Empty Subject CA' },
			extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign'] },
		});
		const leafKeys = await generateKeyPair();
		const certificate = await createCertificate({
			issuer: { commonName: 'Empty Subject CA' },
			subject: {},
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			extensions: {
				subjectAltNames: [{ type: 'dns', value: 'example.com' }],
			},
		});
		const parsed = unwrap(parseCertificateDer(certificate.der));
		expect(parsed.subject.rdns).toHaveLength(0);
		expect(parsed.subjectAltNames).toEqual([{ type: 'dns', value: 'example.com' }]);
		// SAN must be critical when subject DN is empty
		const sanExtension = parsed.extensions.find((ext: { oid: string }) => ext.oid === '2.5.29.17');
		expect(sanExtension?.critical).toBe(true);
	});

	it('allows an empty subject DN whose only SAN is a KRB5PrincipalName', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'Empty Subject KRB5 CA' },
			extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign'] },
		});
		const leafKeys = await generateKeyPair();
		const principal = {
			type: 'krb5PrincipalName',
			realm: 'EXAMPLE.TEST',
			nameType: 1,
			nameString: ['user'],
		} as const;
		const certificate = await createCertificate({
			issuer: { commonName: 'Empty Subject KRB5 CA' },
			subject: {},
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			extensions: { subjectAltNames: [principal] },
		});
		const parsed = unwrap(parseCertificateDer(certificate.der));
		expect(parsed.subject.rdns).toHaveLength(0);
		expect(parsed.subjectAltNames).toEqual([principal]);
	});

	it('rejects an empty subject DN without a subjectAltName (RFC 5280 §4.2.1.6)', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'Empty Subject CA 2' },
			extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign'] },
		});
		const leafKeys = await generateKeyPair();
		await expectRejectedErrorCode(
			createCertificate({
				issuer: { commonName: 'Empty Subject CA 2' },
				subject: {},
				publicKey: leafKeys.publicKey,
				signerPrivateKey: ca.keyPair.privateKey,
				issuerCertificate: ca.certificate.der,
			}),
			'empty_subject_requires_subject_alt_name',
		);
		await expectRejectedErrorCode(
			createCertificate({
				issuer: { commonName: 'Empty Subject CA 2' },
				subject: {},
				publicKey: leafKeys.publicKey,
				signerPrivateKey: ca.keyPair.privateKey,
				issuerCertificate: ca.certificate.der,
				extensions: { subjectAltNames: [] },
			}),
			'empty_subject_requires_subject_alt_name',
		);
		const withCriticalCustomSan = await createCertificate({
			issuer: { commonName: 'Empty Subject CA 2' },
			subject: {},
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			extensions: {
				customExtensions: [
					{
						oid: '2.5.29.17',
						critical: true,
						value: sequence([encodeSubjectAltName({ type: 'dns', value: 'custom-san.example' })]),
					},
				],
			},
		});
		expect(unwrap(parseCertificateDer(withCriticalCustomSan.der)).subjectAltNames).toEqual([
			{ type: 'dns', value: 'custom-san.example' },
		]);
	});

	it('rejects pathLenConstraint without keyCertSign (RFC 5280 §4.2.1.9)', async () => {
		await expectRejectedErrorCode(
			createSelfSignedCertificate({
				subject: { commonName: 'PathLen No CertSign' },
				extensions: {
					basicConstraints: { ca: true, pathLength: 0 },
					keyUsage: ['digitalSignature'],
				},
			}),
			'path_length_requires_key_cert_sign',
		);
		await expectRejectedErrorCode(
			createSelfSignedCertificate({
				subject: { commonName: 'PathLen No KeyUsage' },
				extensions: { basicConstraints: { ca: true, pathLength: 0 } },
			}),
			'path_length_requires_key_cert_sign',
		);
		const qualified = await createSelfSignedCertificate({
			subject: { commonName: 'PathLen With CertSign' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign'],
			},
		});
		expect(unwrap(parseCertificateDer(qualified.certificate.der)).basicConstraints).toEqual({
			ca: true,
			pathLength: 0,
		});
	});

	it('rejects invalid country code length', async () => {
		await expectRejectedErrorCode(
			createSelfSignedCertificate({ subject: { country: 'USA' } }),
			'invalid_country_code',
		);
	});

	it('rejects a malformed custom extension OID', async () => {
		await expectRejectedErrorCode(
			createSelfSignedCertificate({
				subject: { commonName: 'bad-oid.example' },
				extensions: {
					customExtensions: [{ oid: 'invalid', value: new Uint8Array([0x05, 0x00]) }],
				},
			}),
			'invalid_oid',
		);
	});

	it('rejects an empty name attribute value (RFC 5280 A.1 SIZE (1..ub))', () => {
		// The NameObject path filters empty values, so exercise the attribute-array path.
		expectThrownErrorCode(
			() => encodeName([{ type: 'commonName', value: '' }]),
			'name_attribute_empty',
		);
	});

	it('rejects a name attribute over its RFC 5280 A.1 upper bound', async () => {
		await expectRejectedErrorCode(
			createSelfSignedCertificate({ subject: { commonName: 'a'.repeat(65) } }),
			'name_attribute_too_long',
		);
	});

	it('refuses a lone surrogate in a UTF8String name attribute and keeps a supplementary character and U+FFFD', async () => {
		for (const value of ['\uD800', 'a\uDC00b', 'x\uD83D']) {
			expectThrownErrorCode(
				() => encodeName([{ type: 'commonName', value }]),
				'name_attribute_lone_surrogate',
			);
		}
		for (const commonName of ['\u{1D4B3}.example', '�.example']) {
			const { certificate } = await createSelfSignedCertificate({ subject: { commonName } });
			expect(unwrap(parseCertificatePem(certificate.pem)).subject.values.commonName).toBe(
				commonName,
			);
		}
	});

	it('refuses a lone surrogate in a user notice explicitText or noticeRef organization', async () => {
		await expectRejectedErrorCode(
			createSelfSignedCertificate({
				subject: { commonName: 'lone-surrogate-notice.example' },
				extensions: {
					certificatePolicies: [
						{
							policyIdentifier: '1.2.3.4.1',
							policyQualifiers: [{ type: 'userNotice', explicitText: 'notice \uD800' }],
						},
					],
				},
			}),
			'display_text_lone_surrogate',
		);
		await expectRejectedErrorCode(
			createSelfSignedCertificate({
				subject: { commonName: 'lone-surrogate-organization.example' },
				extensions: {
					certificatePolicies: [
						{
							policyIdentifier: '1.2.3.4.1',
							policyQualifiers: [
								{
									type: 'userNotice',
									noticeRef: { organization: 'Org \uDFFF', noticeNumbers: [1] },
								},
							],
						},
					],
				},
			}),
			'display_text_lone_surrogate',
		);
		const { certificate } = await createSelfSignedCertificate({
			subject: { commonName: 'supplementary-notice.example' },
			extensions: {
				certificatePolicies: [
					{
						policyIdentifier: '1.2.3.4.1',
						policyQualifiers: [{ type: 'userNotice', explicitText: 'notice \u{1F512}' }],
					},
				],
			},
		});
		expect(unwrap(parseCertificatePem(certificate.pem)).certificatePolicies).toMatchObject([
			{ policyQualifiers: [{ type: 'userNotice', explicitText: 'notice \u{1F512}' }] },
		]);
	});

	it('accepts surname and givenName at the RFC 5280 A.1 ub-name bound (32768)', () => {
		expect(encodeName([{ type: 'surname', value: 'a'.repeat(32768) }])).toBeInstanceOf(Uint8Array);
		expect(encodeName([{ type: 'givenName', value: 'a'.repeat(32768) }])).toBeInstanceOf(
			Uint8Array,
		);
	});

	it('rejects surname and givenName over the RFC 5280 A.1 ub-name bound (32769)', () => {
		expectThrownErrorCode(
			() => encodeName([{ type: 'surname', value: 'a'.repeat(32769) }]),
			'name_attribute_too_long',
		);
		expectThrownErrorCode(
			() => encodeName([{ type: 'givenName', value: 'a'.repeat(32769) }]),
			'name_attribute_too_long',
		);
	});

	it('rejects an empty issuer distinguished name (RFC 5280 §4.1.2.4)', async () => {
		const keys = await generateKeyPair();
		await expectRejectedErrorCode(
			createCertificate({
				issuer: {},
				subject: { commonName: 'empty-issuer-leaf' },
				publicKey: keys.publicKey,
				signerPrivateKey: keys.privateKey,
			}),
			'issuer_distinguished_name_empty',
		);
	});

	it('creates certificates with RSA SHA-384, SHA-512 and ECDSA P-384', async () => {
		const rsaSha384 = await createSelfSignedCertificate({
			subject: { commonName: 'rsa384.example' },
			algorithm: { kind: 'rsa', modulusLength: 2048, hash: 'SHA-384' },
		});
		expect(rsaSha384.certificate.pem).toContain('BEGIN CERTIFICATE');
		const parsed384 = unwrap(parseCertificatePem(rsaSha384.certificate.pem));
		expect(parsed384.signatureAlgorithmOid).toBe('1.2.840.113549.1.1.12');

		const rsaSha512 = await createSelfSignedCertificate({
			subject: { commonName: 'rsa512.example' },
			algorithm: { kind: 'rsa', modulusLength: 2048, hash: 'SHA-512' },
		});
		const parsed512 = unwrap(parseCertificatePem(rsaSha512.certificate.pem));
		expect(parsed512.signatureAlgorithmOid).toBe('1.2.840.113549.1.1.13');

		const ecP384 = await createSelfSignedCertificate({
			subject: { commonName: 'ecp384.example' },
			algorithm: { kind: 'ecdsa', curve: 'P-384' },
		});
		const parsedEc384 = unwrap(parseCertificatePem(ecP384.certificate.pem));
		expect(parsedEc384.signatureAlgorithmOid).toBe('1.2.840.10045.4.3.3');
	});

	it('rejects anyPolicy in policyMappings', async () => {
		await expectRejectedErrorCode(
			createSelfSignedCertificate({
				subject: { commonName: 'bad-policy-mapping.example' },
				extensions: {
					policyMappings: [
						{
							issuerDomainPolicy: OIDS.anyPolicy,
							subjectDomainPolicy: '1.2.3.4.2',
						},
					],
				},
			}),
			'policy_mappings_any_policy',
		);
	});

	it('rejects empty policyConstraints input', async () => {
		await expectRejectedErrorCode(
			createSelfSignedCertificate({
				subject: { commonName: 'bad-policy-constraints.example' },
				extensions: {
					policyConstraints: {},
				},
			}),
			'policy_constraints_empty',
		);
	});

	it('rejects empty structured distribution point names', async () => {
		await expectRejectedErrorCode(
			createSelfSignedCertificate({
				subject: { commonName: 'bad-dp.example' },
				extensions: {
					crlDistributionPoints: [{ distributionPoint: { type: 'fullName', fullName: [] } }],
				},
			}),
			'distribution_point_full_name_empty',
		);
	});

	it('rejects empty structured CRL issuer lists', async () => {
		await expectRejectedErrorCode(
			createSelfSignedCertificate({
				subject: { commonName: 'bad-crl-issuer.example' },
				extensions: {
					crlDistributionPoints: [{ crlIssuer: [] }],
				},
			}),
			'distribution_point_crl_issuer_empty',
		);
	});
});

function readPolicyInformationOids(valueDer: Uint8Array | undefined): readonly string[] {
	const extensionValue = requireElementBytes(valueDer, 'policy extension value');
	return childrenOf(extensionValue, readElement(extensionValue)).map((policyInformation) => {
		const oid = childrenOf(extensionValue, policyInformation)[0];
		if (oid === undefined) {
			throw new Error('Missing policyIdentifier');
		}
		return decodeObjectIdentifier(oid.value);
	});
}

function readPolicyQualifierOids(valueDer: Uint8Array | undefined): readonly string[] {
	const extensionValue = requireElementBytes(valueDer, 'policy extension value');
	const policyInformation = childrenOf(extensionValue, readElement(extensionValue))[0];
	if (policyInformation === undefined) {
		throw new Error('Missing policyInformation');
	}
	const qualifiers = childrenOf(extensionValue, policyInformation)[1];
	if (qualifiers === undefined) {
		throw new Error('Missing policyQualifiers');
	}
	return childrenOf(extensionValue, qualifiers).map((qualifier) => {
		const oid = childrenOf(extensionValue, qualifier)[0];
		if (oid === undefined) {
			throw new Error('Missing policyQualifierId');
		}
		return decodeObjectIdentifier(oid.value);
	});
}

function readPolicyMappings(
	valueDer: Uint8Array | undefined,
): readonly (readonly [string, string])[] {
	const extensionValue = requireElementBytes(valueDer, 'policy mappings value');
	return childrenOf(extensionValue, readElement(extensionValue)).map((mapping) => {
		const fields = childrenOf(extensionValue, mapping);
		const issuer = fields[0];
		const subject = fields[1];
		if (issuer === undefined || subject === undefined) {
			throw new Error('Missing policy mapping field');
		}
		return [decodeObjectIdentifier(issuer.value), decodeObjectIdentifier(subject.value)] as const;
	});
}

function readImplicitIntegerSequence(valueDer: Uint8Array | undefined): readonly number[] {
	const extensionValue = requireElementBytes(valueDer, 'policy constraints value');
	return childrenOf(extensionValue, readElement(extensionValue)).map((field) =>
		readUnsignedInteger(field.value),
	);
}

function readDerInteger(valueDer: Uint8Array | undefined): number {
	const extensionValue = requireElementBytes(valueDer, 'integer extension value');
	return readUnsignedInteger(readElement(extensionValue).value);
}

function readUnsignedInteger(bytes: Uint8Array): number {
	let value = 0;
	for (const byte of bytes) {
		value = value * 256 + byte;
	}
	return value;
}

function requireElementBytes(value: Uint8Array | undefined, label: string): Uint8Array {
	if (value === undefined) {
		throw new Error(`Missing ${label}`);
	}
	return value;
}
