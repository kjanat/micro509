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
	GENERAL_NAME_TAGS,
	generalNameTypeByTagNumber,
	generalNameTypeByWireTag,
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
		const configured = {
			...usages,
			basicConstraints: { ca: false },
			certificatePolicies: [{ policyIdentifier: '1.2.3.4' }],
			policyMappings: [{ issuerDomainPolicy: '1.2.3.4', subjectDomainPolicy: '1.2.3.5' }],
			crlDistributionPoints: [
				{
					distributionPoint: {
						type: 'fullName',
						fullName: [{ type: 'uri', value: 'https://ca.test/crl' }],
					},
				},
			],
			customExtensions: [{ oid: '1.2.3.99', critical: true, value: Uint8Array.of(5, 0) }],
		} as const;

		const defaults = [
			['basicConstraints', OIDS.basicConstraints, true],
			['keyUsage', OIDS.keyUsage, true],
			['extendedKeyUsage', OIDS.extendedKeyUsage, false],
			['subjectAltNames', OIDS.subjectAltName, false],
			['certificatePolicies', OIDS.certificatePolicies, false],
			['policyMappings', OIDS.policyMappings, true],
			['crlDistributionPoints', OIDS.cRLDistributionPoints, false],
		] as const;

		it.each(['defaults', 'all', ...defaults.map(([field]) => field)])(
			'independent criticality for %s',
			async (selected) => {
				const changed = defaults.filter(([field]) => selected === 'all' || selected === field);
				const critical = Object.fromEntries(
					changed.map(([field, , defaultValue]) => [field, !defaultValue]),
				);
				const list = await issueExtensions(kind, { ...configured, critical });
				for (const [field, oid, defaultValue] of defaults) {
					expect(findExtension(list, oid)?.critical).toBe(
						selected === 'all' || selected === field ? !defaultValue : defaultValue,
					);
				}
				expect(findExtension(list, '1.2.3.99')?.critical).toBe(true);
			},
		);

		it.each([
			['nameConstraints', false],
			['policyConstraints', false],
			['inhibitAnyPolicy', false],
			['authorityInfoAccess', true],
			['noRevAvail', true],
			['subjectKeyIdentifier', true],
			['authorityKeyIdentifier', true],
			['issuerAltNames', true],
			['keyUsage', 'false'],
		] as const)('rejects invalid criticality for %s from JS', async (field, value) => {
			await expectRejectedErrorCode(
				callUntyped(issueExtensions, kind, { ...configured, critical: { [field]: value } }),
				'invalid_extension_criticality_override',
			);
		});

		it('allows non-critical basicConstraints for a CA restricted to signing CRLs', async () => {
			const list = await issueExtensions(kind, {
				basicConstraints: { ca: true },
				keyUsage: ['cRLSign'],
				critical: { basicConstraints: false },
			});
			expect(findExtension(list, OIDS.basicConstraints)?.critical).toBe(false);
		});
	});

	describe('certificate issuance', () => {
		it.each([
			['omitted', {}],
			['empty', { keyUsage: [] }],
		] as const)('lets the issuer select CA criticality with %s key usage', async (_, input) => {
			const extensions = { basicConstraints: { ca: true }, ...input };
			const defaults = await issueExtensions('certificate', extensions);
			expect(findExtension(defaults, OIDS.basicConstraints)?.critical).toBe(true);
			const otherUse = await issueExtensions('certificate', {
				...extensions,
				critical: { basicConstraints: false },
			});
			expect(findExtension(otherUse, OIDS.basicConstraints)?.critical).toBe(false);
			expect(findExtension(otherUse, OIDS.keyUsage)).toBeUndefined();
		});

		it('requires critical basicConstraints for a certificate-signing CA', async () => {
			await expectRejectedErrorCode(
				issueExtensions('certificate', {
					basicConstraints: { ca: true },
					keyUsage: ['keyCertSign'],
					critical: { basicConstraints: false },
				}),
				'extension_must_be_critical',
			);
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
				issueExtensions('certificate', {
					basicConstraints: { ca: true, pathLength: 0 },
					...extensions,
				}),
				'path_length_requires_key_cert_sign',
			);
		});

		it.each([
			['omitted basic constraints', { keyUsage: ['keyCertSign'] }],
			['explicit end entity', { basicConstraints: { ca: false }, keyUsage: ['keyCertSign'] }],
			[
				'raw key usage',
				{ keyUsage: [], customExtensions: [{ oid: '2.5.029.15', value: hexToBytes('03020204') }] },
			],
		] as const)('rejects keyCertSign without cA (%s)', async (_, extensions) => {
			await expectRejectedErrorCode(
				issueExtensions('certificate', extensions),
				'key_cert_sign_requires_ca',
			);
		});

		it('uses raw basic constraints in place of the implicit end-entity default', async () => {
			const raw = { oid: '2.5.029.19', critical: true, value: hexToBytes('30030101ff') };
			const extensions = await issueExtensions('certificate', {
				keyUsage: ['keyCertSign'],
				customExtensions: [raw],
			});
			expect(findExtension(extensions, OIDS.basicConstraints)?.valueDer).toEqual(raw.value);
			await expectRejectedErrorCode(
				issueExtensions('certificate', {
					basicConstraints: { ca: true },
					customExtensions: [raw],
				}),
				'duplicate_extension_oid',
			);
		});
	});

	it('preserves requested CA extensions until the issuer selects the final profile', async () => {
		const requested = await issueExtensions('CSR', {
			basicConstraints: { ca: true, pathLength: 0 },
			critical: { basicConstraints: false },
		});
		const constraints = findExtension(requested, OIDS.basicConstraints);
		expect(constraints?.critical).toBe(false);
		expect(constraints?.valueDer).toEqual(hexToBytes('30060101ff020100'));
		expect(findExtension(requested, OIDS.keyUsage)).toBeUndefined();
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

	// Independent GeneralNames DER fixtures. Each SEQUENCE contains one GeneralName.
	it.each([
		[
			0,
			0xa0,
			'300ba00906032a0304a0020500',
			{ type: 'otherName', typeId: '1.2.3.4', value: hexToBytes('0500') },
		],
		[1, 0x81, '300a81086140622e74657374', { type: 'email', value: 'a@b.test' }],
		[2, 0x82, '30088206622e74657374', { type: 'dns', value: 'b.test' }],
		[3, 0xa3, '3004a3023000', { type: 'x400Address', value: hexToBytes('3000') }],
		[
			4,
			0xa4,
			'3010a40e300c310a300806035504030c0141',
			{ type: 'directoryName', derHex: '300c310a300806035504030c0141' },
		],
		[5, 0xa5, '3007a505a1030c0141', { type: 'ediPartyName', value: hexToBytes('a1030c0141') }],
		[6, 0x86, '3010860e68747470733a2f2f622e74657374', { type: 'uri', value: 'https://b.test' }],
		[7, 0x87, '30068704c0000201', { type: 'ip', value: '192.0.2.1' }],
		[8, 0x88, '300588032a0304', { type: 'registeredID', value: '1.2.3.4' }],
	] as const)(
		'maps and encodes GeneralName [%i] with its DER wire tag',
		(number, tag, hex, name) => {
			const { type } = name;
			const der = hexToBytes(hex);
			expect(Object.isFrozen(GENERAL_NAME_TAGS)).toBe(true);
			expect(Object.isFrozen(GENERAL_NAME_TAGS[type])).toBe(true);
			expect(GENERAL_NAME_TAGS[type].tagNumber).toBe(number);
			expect(GENERAL_NAME_TAGS[type].wireTag).toBe(tag);
			expect(generalNameTypeByTagNumber(number)).toBe(type);
			expect(generalNameTypeByWireTag(tag)).toBe(type);
			expect(generalNameTypeByTagNumber(tag)).toBeUndefined();
			expect(generalNameTypeByWireTag(number)).toBeUndefined();
			expect(decodeSubjectAltNames(der)).toEqual([name]);
			expect(encodeAlternativeNames([name])).toEqual(der);
			expect(encodeAlternativeNames([{ type: 'unknown', tag, value: der.slice(4) }])).toEqual(der);
		},
	);

	it.each([2, 0xa2, 0x89, 0x42])('rejects invalid GeneralName wire tag %i', (tag) => {
		expect(generalNameTypeByWireTag(tag)).toBeUndefined();
		expectBuildErrorCode(
			() => encodeAlternativeNames([{ type: 'unknown', tag, value: Uint8Array.of(65) }]),
			'invalid_general_name_tag',
		);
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
