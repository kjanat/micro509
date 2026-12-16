import { describe, expect, it } from 'bun:test';
import type {
	CertificateExtensionsInput,
	CertificatePolicies,
	InhibitAnyPolicy,
	PolicyConstraints,
	PolicyMappings,
	PolicyQualifierInfo,
} from '#micro509';
import { findExtension, generateKeyPair, unwrap } from '#micro509';
import { OIDS } from '#micro509/internal/asn1/oids';
import {
	createCertificateSigningRequest,
	createSelfSignedCertificate,
	decodeExtendedKeyUsage,
	decodeKeyUsage,
	decodeSubjectAltNames,
	encodeAlternativeNames,
	encodeExtendedKeyUsage,
	encodeKeyUsage,
	GENERAL_NAME_TYPE_BY_TAG,
	KEY_USAGES,
	KNOWN_EXTENDED_KEY_USAGES,
	parseCertificateDer,
	parseCertificateSigningRequestPem,
} from '#micro509/x509';
import {
	callUntyped,
	expectBuildErrorCode,
	expectRejectedErrorCode,
} from '#test/helpers/assertions';

async function issueExtensions(
	kind: 'certificate' | 'CSR',
	extensions: CertificateExtensionsInput,
) {
	const subject = { commonName: 'leaf.example' };
	if (kind === 'certificate') {
		const { certificate } = await createSelfSignedCertificate({ subject, extensions });
		return unwrap(parseCertificateDer(certificate.der)).extensions;
	}
	const { publicKey, privateKey } = await generateKeyPair();
	const csr = await createCertificateSigningRequest({
		subject,
		publicKey,
		signerPrivateKey: privateKey,
		extensions,
	});
	return unwrap(parseCertificateSigningRequestPem(csr.pem)).requestedExtensions;
}

describe('typed extensions', () => {
	const usages = {
		keyUsage: ['digitalSignature'],
		extendedKeyUsage: ['serverAuth'],
		subjectAltNames: [{ type: 'dns', value: 'leaf.example' }],
	} as const;

	describe.each(['certificate', 'CSR'] as const)('%s criticality', (kind) => {
		it.each([
			['defaults', {}, [true, false, false]],
			['override EKU only', { extendedKeyUsage: true }, [true, true, false]],
			[
				'all overrides',
				{ keyUsage: false, extendedKeyUsage: true, subjectAltNames: true },
				[false, true, true],
			],
		] as const)('%s', async (_label, critical, expected) => {
			const list = await issueExtensions(kind, { ...usages, critical });
			expect(findExtension(list, OIDS.keyUsage)?.critical).toBe(expected[0]);
			expect(findExtension(list, OIDS.extendedKeyUsage)?.critical).toBe(expected[1]);
			expect(findExtension(list, OIDS.subjectAltName)?.critical).toBe(expected[2]);
		});
	});

	it('still requires keyCertSign for pathLength when key usage is non-critical', async () => {
		await expectRejectedErrorCode(
			createSelfSignedCertificate({
				subject: { commonName: 'CA' },
				extensions: {
					...usages,
					critical: { keyUsage: false },
					basicConstraints: { ca: true, pathLength: 1 },
				},
			}),
			'path_length_requires_key_cert_sign',
		);
	});

	it('round-trips every supported key usage and named extended purpose', () => {
		expect(Object.isFrozen(KEY_USAGES)).toBe(true);
		expect(Object.isFrozen(KNOWN_EXTENDED_KEY_USAGES)).toBe(true);
		expect(KEY_USAGES).toHaveLength(9);
		expect(KNOWN_EXTENDED_KEY_USAGES).toHaveLength(6);
		expect(decodeKeyUsage(encodeKeyUsage(KEY_USAGES)).flags).toEqual(KEY_USAGES);
		expect(decodeExtendedKeyUsage(encodeExtendedKeyUsage(KNOWN_EXTENDED_KEY_USAGES))).toEqual(
			KNOWN_EXTENDED_KEY_USAGES,
		);
	});

	it('rejects registry names outside the supported EKUs while allowing explicit custom OIDs', () => {
		expectBuildErrorCode(
			() => callUntyped(encodeExtendedKeyUsage, ['commonName']),
			'unknown_extended_key_usage',
		);
		const custom = { type: 'oid', value: '1.2.3.4' } as const;
		expect(decodeExtendedKeyUsage(encodeExtendedKeyUsage([custom]))).toEqual([custom]);
	});

	it('encodes a GeneralNames sequence and maps numeric context tags to SAN kinds', () => {
		expect(Object.isFrozen(GENERAL_NAME_TYPE_BY_TAG)).toBe(true);
		expect(GENERAL_NAME_TYPE_BY_TAG).toEqual([
			'otherName',
			'email',
			'dns',
			'x400Address',
			'directoryName',
			'ediPartyName',
			'uri',
			'ip',
			'registeredID',
		]);
		const names = [
			{ type: GENERAL_NAME_TYPE_BY_TAG[1], value: 'user@example.com' },
			{ type: GENERAL_NAME_TYPE_BY_TAG[2], value: 'example.com' },
			{ type: GENERAL_NAME_TYPE_BY_TAG[6], value: 'https://example.com' },
			{ type: GENERAL_NAME_TYPE_BY_TAG[7], value: '192.0.2.1' },
		];
		expect(decodeSubjectAltNames(encodeAlternativeNames(names))).toEqual(names);
	});

	it('rejects an empty GeneralNames sequence', () => {
		expectBuildErrorCode(() => encodeAlternativeNames([]), 'alternative_names_empty');
	});
});

describe('policy extension surface', () => {
	it('exports policy extension OIDs', () => {
		expect(OIDS.certificatePolicies).toBe('2.5.29.32');
		expect(OIDS.policyMappings).toBe('2.5.29.33');
		expect(OIDS.policyConstraints).toBe('2.5.29.36');
		expect(OIDS.inhibitAnyPolicy).toBe('2.5.29.54');
		expect(OIDS.anyPolicy).toBe('2.5.29.32.0');
		expect(OIDS.cpsPolicyQualifier).toBe('1.3.6.1.5.5.7.2.1');
		expect(OIDS.userNoticePolicyQualifier).toBe('1.3.6.1.5.5.7.2.2');
	});

	it('exports stable policy extension types', () => {
		const qualifiers: readonly PolicyQualifierInfo[] = [
			{ type: 'cps', uri: 'https://example.com/cps' },
			{
				type: 'userNotice',
				noticeRef: {
					organization: 'Example PKI',
					noticeNumbers: [1, 2],
				},
				explicitText: 'For testing only',
			},
			{
				type: 'oid',
				oid: '1.2.3.4.5',
				qualifierDer: Uint8Array.of(0x05, 0x00),
			},
		];
		const certificatePolicies: CertificatePolicies = [
			{
				policyIdentifier: OIDS.anyPolicy,
				policyQualifiers: qualifiers,
			},
		];
		const policyMappings: PolicyMappings = [
			{
				issuerDomainPolicy: '1.2.3.4.1',
				subjectDomainPolicy: '1.2.3.4.2',
			},
		];
		const policyConstraints: PolicyConstraints = {
			requireExplicitPolicy: 1,
			inhibitPolicyMapping: 2,
		};
		const inhibitAnyPolicy: InhibitAnyPolicy = { skipCerts: 3 };

		expect(certificatePolicies[0]?.policyIdentifier).toBe(OIDS.anyPolicy);
		expect(policyMappings[0]?.subjectDomainPolicy).toBe('1.2.3.4.2');
		expect(policyConstraints.inhibitPolicyMapping).toBe(2);
		expect(inhibitAnyPolicy.skipCerts).toBe(3);
	});
});
