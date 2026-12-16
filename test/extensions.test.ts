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
import { hexToBytes } from '#test/helpers/der';

async function issueExtensions(
	kind: 'certificate' | 'CSR',
	extensions: CertificateExtensionsInput,
) {
	const subject = { commonName: 'leaf.example' };
	if (kind === 'certificate') {
		const { certificate } = await createSelfSignedCertificate({ subject, extensions });
		return unwrap(parseCertificateDer(certificate.der)).extensions;
	}
	const { publicKey, privateKey } = await generateKeyPair({ kind: 'ed25519' });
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

	describe.each(['certificate', 'CSR'] as const)('%s extensions', (kind) => {
		it.each([
			['defaults', {}, [true, false, false]],
			['only EKU overridden', { extendedKeyUsage: true }, [true, true, false]],
			[
				'all overrides',
				{ keyUsage: false, extendedKeyUsage: true, subjectAltNames: true },
				[false, true, true],
			],
		] as const)('criticality with %s', async (_label, critical, [key, extended, san]) => {
			const list = await issueExtensions(kind, { ...usages, critical });
			expect(findExtension(list, OIDS.keyUsage)?.critical).toBe(key);
			expect(findExtension(list, OIDS.extendedKeyUsage)?.critical).toBe(extended);
			expect(findExtension(list, OIDS.subjectAltName)?.critical).toBe(san);
		});

		// RFC 5280 §4.2.1.9 requires keyCertSign even when pathLength is zero.
		it.each([
			['absent', {}],
			['empty', { keyUsage: [] }],
			['missing keyCertSign', { keyUsage: ['digitalSignature'] }],
			[
				'non-critical and missing keyCertSign',
				{ keyUsage: ['digitalSignature'], critical: { keyUsage: false } },
			],
		] as const)('rejects pathLength when key usage is %s', async (_label, extensions) => {
			await expectRejectedErrorCode(
				issueExtensions(kind, { basicConstraints: { ca: true, pathLength: 0 }, ...extensions }),
				'path_length_requires_key_cert_sign',
			);
		});
	});

	// RFC 5280 §4.2.1.3, one DER BIT STRING per usage in bit order.
	const usageBits = [
		['digitalSignature', '03020780'],
		['nonRepudiation', '03020640'],
		['keyEncipherment', '03020520'],
		['dataEncipherment', '03020410'],
		['keyAgreement', '03020308'],
		['keyCertSign', '03020204'],
		['cRLSign', '03020102'],
		['encipherOnly', '03020001'],
		['decipherOnly', '0303070080'],
	] as const;

	it.each(usageBits)('maps %s to its RFC 5280 bit', (usage, hex) => {
		const der = hexToBytes(hex);
		expect(encodeKeyUsage([usage])).toEqual(der);
		expect(decodeKeyUsage(der).flags).toEqual([usage]);
	});

	it('lists key usages in bit order', () => {
		expect(Object.isFrozen(KEY_USAGES)).toBe(true);
		expect([...KEY_USAGES]).toEqual(usageBits.map(([usage]) => usage));
	});

	// RFC 5280 §4.2.1.12, each SEQUENCE contains one id-kp OID.
	const purposes = [
		['serverAuth', '300a06082b06010505070301'],
		['clientAuth', '300a06082b06010505070302'],
		['codeSigning', '300a06082b06010505070303'],
		['emailProtection', '300a06082b06010505070304'],
		['timeStamping', '300a06082b06010505070308'],
		['ocspSigning', '300a06082b06010505070309'],
	] as const;

	it.each(purposes)('maps %s to its RFC 5280 OID', (purpose, hex) => {
		const der = hexToBytes(hex);
		expect(encodeExtendedKeyUsage([purpose])).toEqual(der);
		expect(decodeExtendedKeyUsage(der)).toEqual([purpose]);
	});

	it('lists the supported extended key purposes', () => {
		expect(Object.isFrozen(KNOWN_EXTENDED_KEY_USAGES)).toBe(true);
		expect([...KNOWN_EXTENDED_KEY_USAGES]).toEqual(purposes.map(([purpose]) => purpose));
	});

	it('rejects registry names outside the supported EKUs while allowing explicit custom OIDs', () => {
		expectBuildErrorCode(
			() => callUntyped(encodeExtendedKeyUsage, ['commonName']),
			'unknown_extended_key_usage',
		);
		const custom = { type: 'oid', value: '1.2.3.4' } as const;
		const der = hexToBytes('300506032a0304');
		expect(encodeExtendedKeyUsage([custom])).toEqual(der);
		expect(decodeExtendedKeyUsage(der)).toEqual([custom]);
	});

	it('maps numeric context tags to SAN kinds', () => {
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
	});

	it('encodes and decodes a complete GeneralNames sequence', () => {
		const names = [
			{ type: 'email', value: 'a@b.test' },
			{ type: 'dns', value: 'b.test' },
			{ type: 'uri', value: 'https://b.test' },
			{ type: 'ip', value: '192.0.2.1' },
		] as const;
		const der = hexToBytes(
			'302881086140622e746573748206622e74657374860e68747470733a2f2f622e746573748704c0000201',
		);
		expect(encodeAlternativeNames(names)).toEqual(der);
		expect(decodeSubjectAltNames(der)).toEqual(names);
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
