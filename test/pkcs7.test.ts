import { describe, expect, it } from 'bun:test';
import { createHash } from 'node:crypto';
import type { ParsedPkcs7SignedData } from '#micro509';
import {
	createCertificate,
	createPkcs7CertBag,
	createSelfSignedCertificate,
	generateKeyPair,
	parseCertificatePem,
	parsePkcs7CertBagDer,
	parsePkcs7CertBagPem,
	parsePkcs7SignedDataDer,
	parsePkcs7SignedDataPem,
	unwrap,
	verifyPkcs7SignedData,
} from '#micro509';
import { toHex } from '#micro509/internal/asn1/asn1';
import {
	concatBytes,
	explicitContext,
	integerFromNumber,
	nullValue,
	objectIdentifier,
	octetString,
	sequence,
	setOf,
	tlv,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import { getSignatureAlgorithm, signBytes } from '#micro509/internal/crypto/signing';
import {
	createCmsSignedDataWithSignedAttrs,
	createSyntheticPkcs7SignedData,
} from '#test/helpers/cms';
import { hexToBytes } from '#test/helpers/der';

describe('pkcs7', () => {
	it('creates and parses PKCS#7 certificate bags', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'PKCS7 Root' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'PKCS7 Root' },
			subject: { commonName: 'pkcs7-leaf.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
		});
		const bag = unwrap(createPkcs7CertBag([leaf.pem, root.certificate.pem]));
		const parsed = parsePkcs7CertBagPem(bag.pem);
		expect(parsed.ok).toBe(true);
		if (!parsed.ok) throw new Error('unreachable');
		// CertificateSet is a DER SET OF: canonically ordered, so compare as a set.
		expect(parsed.value.map((certificate) => certificate.subject.values.commonName).sort()).toEqual(
			['PKCS7 Root', 'pkcs7-leaf.example'],
		);

		// The SET OF ordering is canonical, so input order does not affect the bytes.
		const reversed = unwrap(createPkcs7CertBag([root.certificate.pem, leaf.pem]));
		expect(reversed.der).toEqual(bag.der);
	});

	it('verifies PKCS#7 signedData with signed attributes (CMS digest-then-sign)', async () => {
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'CMS SignedAttrs Signer' },
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const content = new TextEncoder().encode('Hello CMS signed attributes');
		const signedDataDer = await createCmsSignedDataWithSignedAttrs(
			parsedSigner,
			signer.keyPair.privateKey,
			content,
		);
		const result = await verifyPkcs7SignedData(signedDataDer);
		expect(result.ok).toBe(true);
		if (!result.ok) {
			throw new Error(`Verify failed: ${result.code} — ${result.message}`);
		}
		expect(result.value.signerInfos[0]?.hasSignedAttrs).toBe(true);
		expect(result.value.encapsulatedContent).toEqual(content);
	});

	it('rejects PKCS#7 signedData with tampered content (message digest mismatch)', async () => {
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'CMS Tamper Test' },
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const content = new TextEncoder().encode('Original content');
		const signedDataDer = await createCmsSignedDataWithSignedAttrs(
			parsedSigner,
			signer.keyPair.privateKey,
			content,
		);
		// Tamper: replace encapsulated content bytes in the DER
		const tampered = new Uint8Array(signedDataDer);
		// Find "Original content" and change first byte
		const target = new TextEncoder().encode('Original content');
		for (let i = 0; i < tampered.length - target.length; i++) {
			if (
				tampered[i] === target[0] &&
				tampered.slice(i, i + target.length).every((b, j) => b === target[j])
			) {
				tampered[i] = 0xff;
				break;
			}
		}
		const result = await verifyPkcs7SignedData(tampered);
		expect(result.ok).toBe(false);
		if (result.ok) throw new Error('unreachable');
		expect(result.code).toBe('message_digest_mismatch');
		expect(result.error.code).toBe('message_digest_mismatch');
	});

	it('parses generic PKCS#7 signedData signer metadata', async () => {
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'CMS Signer' },
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const signedDataDer = createSyntheticPkcs7SignedData(parsedSigner);
		const parsed = parsePkcs7SignedDataDer(signedDataDer);
		expect(parsed.ok).toBe(true);
		if (!parsed.ok) throw new Error('unreachable');
		expect(parsed.value.contentTypeOid).toBe(OIDS.pkcs7SignedData);
		expect(parsed.value.certificateChoices).toHaveLength(1);
		expect(parsed.value.digestAlgorithmNames).toEqual(['SHA-256']);
		expect(parsed.value.signerInfos[0]).toMatchObject({
			version: 1,
			digestAlgorithmOid: OIDS.sha256,
			digestAlgorithmName: 'SHA-256',
			signatureAlgorithmOid: OIDS.sha256WithRSAEncryption,
			signatureAlgorithmName: 'RSA PKCS#1 v1.5 with SHA-256',
			signerIdentifier: {
				type: 'issuerAndSerialNumber',
				serialNumberHex: parsedSigner.serialNumberHex,
			},
		});
	});

	it('keeps a leading U+FEFF in a UTF8String signer issuer value', async () => {
		const parsed = parsePkcs7SignedDataDer(
			await signedDataWithSignerIssuerCommonName(tlv(0x0c, Uint8Array.of(0xef, 0xbb, 0xbf, 0x41))),
		);
		expect(parsed.ok).toBe(true);
		if (!parsed.ok) throw new Error('unreachable');
		const identifier = parsed.value.signerInfos[0]?.signerIdentifier;
		if (identifier?.type !== 'issuerAndSerialNumber') throw new Error('unreachable');
		expect(identifier.issuer.values.commonName).toBe('\u{FEFF}A');
	});

	it('decodes a TeletexString signer issuer value in its X.690 §8.23.5.2 initial state', async () => {
		const parsed = parsePkcs7SignedDataDer(
			await signedDataWithSignerIssuerCommonName(tlv(0x14, Uint8Array.of(0x55, 0x53, 0x24))),
		);
		expect(parsed.ok).toBe(true);
		if (!parsed.ok) throw new Error('unreachable');
		const identifier = parsed.value.signerInfos[0]?.signerIdentifier;
		if (identifier?.type !== 'issuerAndSerialNumber') throw new Error('unreachable');
		expect(identifier.issuer.values.commonName).toBe('US\u{a4}');
	});

	it.each([
		['invalid UTF-8 in a UTF8String', tlv(0x0c, Uint8Array.of(0x41, 0xff)), 'malformed'],
		['a surrogate in a BMPString', tlv(0x1e, Uint8Array.of(0xd8, 0x00)), 'malformed'],
		[
			'a TeletexString octet from the right half',
			tlv(0x14, Uint8Array.of(0xef, 0xbb, 0xbf, 0x41)),
			'unsupported',
		],
	] as const)('rejects a signer issuer value holding %s as %s', async (_label, value, code) => {
		expect(
			parsePkcs7SignedDataDer(await signedDataWithSignerIssuerCommonName(value)),
		).toMatchObject({ ok: false, code });
	});

	it.each([
		['extendedCertificate', 0xa0],
		['attributeCertificateV1', 0xa1],
		['attributeCertificateV2', 0xa2],
	] as const)('preserves a %s CertificateChoices entry (RFC 5652 §10.2.2)', async (type, tag) => {
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'CMS Signer' },
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const other = tlv(tag, sequence([integerFromNumber(1)]));
		const parsed = parsePkcs7SignedDataDer(createSyntheticPkcs7SignedData(parsedSigner, [other]));
		expect(parsed.ok).toBe(true);
		if (!parsed.ok) throw new Error('unreachable');
		expect(parsed.value.certificateChoices.map((choice) => choice.type)).toEqual([
			'certificate',
			type,
		]);
		const [first, second] = parsed.value.certificateChoices;
		if (first?.type !== 'certificate') throw new Error('unreachable');
		expect(first.certificate.subject.values.commonName).toBe('CMS Signer');
		if (second === undefined || second.type === 'certificate') throw new Error('unreachable');
		expect(second.der).toEqual(other);
	});

	it('decodes the otherCertFormat OID of an other [3] entry (RFC 5652 §10.2.2)', async () => {
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'CMS Signer' },
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		// [3] IMPLICIT OtherCertificateFormat, so the OID and the ANY value are
		// direct children of the tag rather than nested in a SEQUENCE.
		const other = tlv(0xa3, concatBytes([objectIdentifier('1.2.3.4'), integerFromNumber(1)]));
		const parsed = parsePkcs7SignedDataDer(createSyntheticPkcs7SignedData(parsedSigner, [other]));
		expect(parsed.ok).toBe(true);
		if (!parsed.ok) throw new Error('unreachable');
		const [, second] = parsed.value.certificateChoices;
		expect(second).toMatchObject({ type: 'other', formatOid: '1.2.3.4' });
	});

	it('rejects an other [3] entry whose first element is not an OID', async () => {
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'CMS Signer' },
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const other = tlv(0xa3, concatBytes([integerFromNumber(1), integerFromNumber(2)]));
		const parsed = parsePkcs7SignedDataDer(createSyntheticPkcs7SignedData(parsedSigner, [other]));
		expect(parsed.ok).toBe(false);
		if (parsed.ok) throw new Error('unreachable');
		expect(parsed.error.code).toBe('malformed');
	});

	it.each([
		['an INTEGER', integerFromNumber(1)],
		['an unknown context tag [4]', tlv(0xa4, sequence([integerFromNumber(1)]))],
	])('rejects %s in the CertificateSet (RFC 5652 §10.2.2)', async (_label, element) => {
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'CMS Signer' },
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const parsed = parsePkcs7SignedDataDer(createSyntheticPkcs7SignedData(parsedSigner, [element]));
		expect(parsed.ok).toBe(false);
		if (parsed.ok) throw new Error('unreachable');
		expect(parsed.error.code).toBe('malformed');
	});

	it('rejects a CertificateChoices entry that overruns the CertificateSet boundary', () => {
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256)])]),
			sequence([objectIdentifier(OIDS.pkcs7Data)]),
			// The [1] child claims two content bytes, which overlap the following
			// empty signerInfos SET beyond the two-byte CertificateSet contents.
			Uint8Array.of(0xa0, 0x02, 0xa1, 0x02),
			setOf([]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const parsed = parsePkcs7SignedDataDer(der);
		expect(parsed).toMatchObject({ ok: false, code: 'malformed' });
	});

	// -----------------------------------------------------------------------
	// Parse error paths
	// -----------------------------------------------------------------------

	it('parsePkcs7CertBagDer returns failure on malformed DER', () => {
		const result = parsePkcs7CertBagDer(Uint8Array.of(0x00));
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('malformed');
	});

	it('parsePkcs7CertBagPem rejects zero or multiple PKCS7 blocks', () => {
		const noPkcs7 = parsePkcs7CertBagPem('not a PEM');
		expect(noPkcs7.ok).toBe(false);
		if (!noPkcs7.ok) expect(noPkcs7.code).toBe('malformed');
	});

	it('parsePkcs7SignedDataDer rejects non-signedData content type', () => {
		const { objectIdentifier, sequence, octetString, explicitContext } =
			require('#micro509/internal/asn1/der') as typeof import('#micro509/internal/asn1/der');
		const wrong = sequence([
			objectIdentifier(OIDS.pkcs7Data),
			explicitContext(0, octetString(Uint8Array.of(0x01))),
		]);
		const result = parsePkcs7SignedDataDer(wrong);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('not_signed_data');
	});

	it('parsePkcs7SignedDataDer handles malformed content info', () => {
		const { sequence, objectIdentifier } =
			require('#micro509/internal/asn1/der') as typeof import('#micro509/internal/asn1/der');
		const truncated = sequence([objectIdentifier(OIDS.pkcs7SignedData)]);
		const result = parsePkcs7SignedDataDer(truncated);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('malformed');
	});

	it('parsePkcs7SignedDataDer rejects content info wrappers with trailing fields or multiple explicit values', () => {
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256)])]),
			sequence([objectIdentifier(OIDS.pkcs7Data)]),
			setOf([]),
		]);
		const extraField = sequence([
			objectIdentifier(OIDS.pkcs7SignedData),
			explicitContext(0, signedData),
			tlv(0x05, new Uint8Array()),
		]);
		expect(parsePkcs7SignedDataDer(extraField)).toMatchObject({ ok: false, code: 'malformed' });
		const multiValueWrapper = sequence([
			objectIdentifier(OIDS.pkcs7SignedData),
			explicitContext(0, new Uint8Array([0x30, 0x00, 0x30, 0x00])),
		]);
		expect(parsePkcs7SignedDataDer(multiValueWrapper)).toMatchObject({
			ok: false,
			code: 'malformed',
		});
	});

	it('parsePkcs7SignedDataPem parses valid PEM', async () => {
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'PEM Parse Signer' },
		});
		const bag = unwrap(createPkcs7CertBag([signer.certificate.pem]));
		const result = parsePkcs7SignedDataPem(bag.pem);
		expect(result.ok).toBe(true);
	});

	it('parsePkcs7SignedDataPem rejects empty PEM', () => {
		const result = parsePkcs7SignedDataPem('not a PEM');
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('malformed');
	});

	it('parsePkcs7SignedDataPem returns malformed for invalid PEM body text', () => {
		const result = parsePkcs7SignedDataPem('-----BEGIN PKCS7-----\n%%%\n-----END PKCS7-----');
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
		if (!result.ok) {
			expect(result.error.code).toBe('malformed');
		}
	});

	// -----------------------------------------------------------------------
	// verifyPkcs7SignedData input variants
	// -----------------------------------------------------------------------

	it('verifyPkcs7SignedData with PEM string input', async () => {
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'PEM Verify Signer' },
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const content = new TextEncoder().encode('PEM verify test');
		const der = await createCmsSignedDataWithSignedAttrs(
			parsedSigner,
			signer.keyPair.privateKey,
			content,
		);
		const pem = `-----BEGIN PKCS7-----\n${Buffer.from(der).toString('base64')}\n-----END PKCS7-----`;
		const result = await verifyPkcs7SignedData(pem);
		expect(result.ok).toBe(true);
	});

	it('verifyPkcs7SignedData with pre-parsed object input', async () => {
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'Parsed Verify Signer' },
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const content = new TextEncoder().encode('Parsed verify test');
		const der = await createCmsSignedDataWithSignedAttrs(
			parsedSigner,
			signer.keyPair.privateKey,
			content,
		);
		const parsed = parsePkcs7SignedDataDer(der);
		expect(parsed.ok).toBe(true);
		if (!parsed.ok) throw new Error('unreachable');
		const result = await verifyPkcs7SignedData(parsed.value);
		expect(result.ok).toBe(true);
	});

	it('verifyPkcs7SignedData ignores tampered signer lookup fields on pre-parsed input', async () => {
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'SKI Verify Signer' },
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const subjectKeyIdentifier = parsedSigner.subjectKeyIdentifier;
		if (subjectKeyIdentifier === undefined) {
			throw new Error('expected subjectKeyIdentifier');
		}
		const content = new TextEncoder().encode('SKI verify test');
		const der = await createCmsSignedDataWithSignedAttrs(
			parsedSigner,
			signer.keyPair.privateKey,
			content,
		);
		const parsed = parsePkcs7SignedDataDer(der);
		expect(parsed.ok).toBe(true);
		if (!parsed.ok) throw new Error('unreachable');
		const signerInfo = parsed.value.signerInfos[0];
		if (signerInfo === undefined) {
			throw new Error('expected signer info');
		}
		const result = await verifyPkcs7SignedData({
			...parsed.value,
			signerInfos: [
				{
					...signerInfo,
					signerIdentifier: { type: 'subjectKeyIdentifier', subjectKeyIdentifier },
				},
			],
		});
		expect(result.ok).toBe(true);
	});

	it('verifyPkcs7SignedData fails closed for pre-parsed input without DER', async () => {
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'DER-less PKCS7 Signer' },
		});
		const parsed = parsePkcs7SignedDataDer(
			createSyntheticPkcs7SignedData(unwrap(parseCertificatePem(signer.certificate.pem))),
		);
		expect(parsed.ok).toBe(true);
		if (!parsed.ok) throw new Error('unreachable');
		const { der: _ignoredDer, ...parsedWithoutDer } = parsed.value;
		const result = await verifyPkcs7SignedData(parsedWithoutDer);
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
		if (!result.ok) {
			expect(result.error.code).toBe('malformed');
		}
	});

	it('verifyPkcs7SignedData ignores tampered embedded certificates on pre-parsed input', async () => {
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'Signer' },
		});
		const other = await createSelfSignedCertificate({
			subject: { commonName: 'Other' },
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const content = new TextEncoder().encode('PKCS7 parsed certificate trust');
		const signedDataDer = await createCmsSignedDataWithSignedAttrs(
			parsedSigner,
			signer.keyPair.privateKey,
			content,
		);
		const parsed = parsePkcs7SignedDataDer(signedDataDer);
		expect(parsed.ok).toBe(true);
		if (!parsed.ok) throw new Error('unreachable');
		const otherParsed = unwrap(parseCertificatePem(other.certificate.pem));
		const tampered = {
			...parsed.value,
			certificateChoices: [{ type: 'certificate', certificate: otherParsed }],
			encapsulatedContent: new TextEncoder().encode('test'),
		} satisfies ParsedPkcs7SignedData;
		const result = await verifyPkcs7SignedData(tampered);
		expect(result.ok).toBe(true);
	});

	it('verifyPkcs7SignedData ignores tampered signedAttrs on pre-parsed input', async () => {
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'Malformed Attrs Signer' },
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const content = new TextEncoder().encode('Malformed attrs content');
		const der = await createCmsSignedDataWithSignedAttrs(
			parsedSigner,
			signer.keyPair.privateKey,
			content,
		);
		const parsed = parsePkcs7SignedDataDer(der);
		expect(parsed.ok).toBe(true);
		if (!parsed.ok) throw new Error('unreachable');
		const signerInfo = parsed.value.signerInfos[0];
		if (signerInfo === undefined || !signerInfo.hasSignedAttrs) {
			throw new Error('expected signer info with signed attributes');
		}
		const result = await verifyPkcs7SignedData({
			...parsed.value,
			signerInfos: [{ ...signerInfo, signedAttrsDer: Uint8Array.of(0x31, 0x80) }],
		});
		expect(result.ok).toBe(true);
	});

	it('verifyPkcs7SignedData ignores retagged signedAttrs on pre-parsed input', async () => {
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'Retagged Attrs Signer' },
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const content = new TextEncoder().encode('Retagged attrs content');
		const der = await createCmsSignedDataWithSignedAttrs(
			parsedSigner,
			signer.keyPair.privateKey,
			content,
		);
		const parsed = parsePkcs7SignedDataDer(der);
		expect(parsed.ok).toBe(true);
		if (!parsed.ok) throw new Error('unreachable');
		const signerInfo = parsed.value.signerInfos[0];
		if (signerInfo === undefined || signerInfo.signedAttrsDer === undefined) {
			throw new Error('expected signed attrs');
		}
		const retagged = new Uint8Array(signerInfo.signedAttrsDer);
		retagged[0] = 0x31;
		const result = await verifyPkcs7SignedData({
			...parsed.value,
			signerInfos: [{ ...signerInfo, signedAttrsDer: retagged }],
		});
		expect(result.ok).toBe(true);
	});

	it('verifies signedData with SHA-384 signed attrs', async () => {
		const rsaKeys = await generateKeyPair({
			kind: 'rsa',
			modulusLength: 2048,
			hash: 'SHA-384',
		});
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'SHA384 CMS Signer' },
			keyPair: rsaKeys,
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const content = new TextEncoder().encode('SHA-384 signed data');
		// Build CMS with SHA-384 digest
		const contentDigest = createHash('sha384').update(content).digest();
		const signedAttrsContent = concatBytes([
			sequence([objectIdentifier(OIDS.cmsContentType), setOf([objectIdentifier(OIDS.pkcs7Data)])]),
			sequence([
				objectIdentifier(OIDS.cmsMessageDigest),
				setOf([octetString(new Uint8Array(contentDigest))]),
			]),
		]);
		const signedAttrsForSigning = tlv(0x31, signedAttrsContent);
		const signedAttrsImplicit = tlv(0xa0, signedAttrsContent);
		const sigAlgorithm = getSignatureAlgorithm(rsaKeys.privateKey);
		const sig = await signBytes(rsaKeys.privateKey, sigAlgorithm, signedAttrsForSigning);
		const signerInfo = sequence([
			integerFromNumber(1),
			sequence([
				hexToBytes(parsedSigner.issuer.derHex),
				tlv(0x02, hexToBytes(parsedSigner.serialNumberHex)),
			]),
			sequence([objectIdentifier(OIDS.sha384), nullValue()]),
			signedAttrsImplicit,
			sequence([
				objectIdentifier(sigAlgorithm.algorithmOid),
				...(sigAlgorithm.parameters !== undefined ? [sigAlgorithm.parameters] : []),
			]),
			octetString(sig),
		]);
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha384), nullValue()])]),
			sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(content))]),
			explicitContext(0, parsedSigner.der),
			setOf([signerInfo]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = await verifyPkcs7SignedData(der);
		expect(result.ok).toBe(true);
	});

	it('verifies signedData with RSA-PSS signed attrs', async () => {
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'RSA-PSS CMS Signer' },
			algorithm: {
				kind: 'rsa',
				modulusLength: 2048,
				hash: 'SHA-384',
				scheme: 'pss',
			},
			signature: { kind: 'rsa-pss' },
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const content = new TextEncoder().encode('RSA-PSS signed attrs');
		const contentDigest = createHash('sha384').update(content).digest();
		const signedAttrsContent = concatBytes([
			sequence([objectIdentifier(OIDS.cmsContentType), setOf([objectIdentifier(OIDS.pkcs7Data)])]),
			sequence([
				objectIdentifier(OIDS.cmsMessageDigest),
				setOf([octetString(new Uint8Array(contentDigest))]),
			]),
		]);
		const signedAttrsForSigning = tlv(0x31, signedAttrsContent);
		const signedAttrsImplicit = tlv(0xa0, signedAttrsContent);
		const sigAlgorithm = getSignatureAlgorithm(signer.keyPair.privateKey, { kind: 'rsa-pss' });
		const sig = await signBytes(signer.keyPair.privateKey, sigAlgorithm, signedAttrsForSigning);
		const signerInfo = sequence([
			integerFromNumber(1),
			sequence([
				hexToBytes(parsedSigner.issuer.derHex),
				tlv(0x02, hexToBytes(parsedSigner.serialNumberHex)),
			]),
			sequence([objectIdentifier(OIDS.sha384), nullValue()]),
			signedAttrsImplicit,
			sequence([
				objectIdentifier(sigAlgorithm.algorithmOid),
				...(sigAlgorithm.parameters !== undefined ? [sigAlgorithm.parameters] : []),
			]),
			octetString(sig),
		]);
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha384), nullValue()])]),
			sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(content))]),
			explicitContext(0, parsedSigner.der),
			setOf([signerInfo]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = await verifyPkcs7SignedData(der);
		expect(result.ok).toBe(true);
	});

	it('rejects signedData when signedAttrs signature is invalid', async () => {
		const rsaKeys = await generateKeyPair({
			kind: 'rsa',
			modulusLength: 2048,
		});
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'Bad Sig CMS' },
			keyPair: rsaKeys,
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const content = new TextEncoder().encode('content for bad sig test');
		const contentDigest = createHash('sha256').update(content).digest();
		const signedAttrsContent = concatBytes([
			sequence([objectIdentifier(OIDS.cmsContentType), setOf([objectIdentifier(OIDS.pkcs7Data)])]),
			sequence([
				objectIdentifier(OIDS.cmsMessageDigest),
				setOf([octetString(new Uint8Array(contentDigest))]),
			]),
		]);
		const signedAttrsImplicit = tlv(0xa0, signedAttrsContent);
		const sigAlgorithm = getSignatureAlgorithm(rsaKeys.privateKey);
		// Use a WRONG signature (just random bytes)
		const badSig = new Uint8Array(256);
		badSig[0] = 0x01;
		const signerInfo = sequence([
			integerFromNumber(1),
			sequence([
				hexToBytes(parsedSigner.issuer.derHex),
				tlv(0x02, hexToBytes(parsedSigner.serialNumberHex)),
			]),
			sequence([objectIdentifier(OIDS.sha256), nullValue()]),
			signedAttrsImplicit,
			sequence([
				objectIdentifier(sigAlgorithm.algorithmOid),
				...(sigAlgorithm.parameters !== undefined ? [sigAlgorithm.parameters] : []),
			]),
			octetString(badSig),
		]);
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256), nullValue()])]),
			sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(content))]),
			explicitContext(0, parsedSigner.der),
			setOf([signerInfo]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = await verifyPkcs7SignedData(der);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('signature_invalid');
	});

	it('rejects signedData with missing messageDigest attribute', async () => {
		const rsaKeys = await generateKeyPair({
			kind: 'rsa',
			modulusLength: 2048,
		});
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'No Digest CMS' },
			keyPair: rsaKeys,
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const content = new TextEncoder().encode('content for no digest');
		// signedAttrs without messageDigest attribute
		const signedAttrsContent = concatBytes([
			sequence([objectIdentifier(OIDS.cmsContentType), setOf([objectIdentifier(OIDS.pkcs7Data)])]),
		]);
		const signedAttrsForSigning = tlv(0x31, signedAttrsContent);
		const signedAttrsImplicit = tlv(0xa0, signedAttrsContent);
		const sigAlgorithm = getSignatureAlgorithm(rsaKeys.privateKey);
		const sig = await signBytes(rsaKeys.privateKey, sigAlgorithm, signedAttrsForSigning);
		const signerInfo = sequence([
			integerFromNumber(1),
			sequence([
				hexToBytes(parsedSigner.issuer.derHex),
				tlv(0x02, hexToBytes(parsedSigner.serialNumberHex)),
			]),
			sequence([objectIdentifier(OIDS.sha256), nullValue()]),
			signedAttrsImplicit,
			sequence([
				objectIdentifier(sigAlgorithm.algorithmOid),
				...(sigAlgorithm.parameters !== undefined ? [sigAlgorithm.parameters] : []),
			]),
			octetString(sig),
		]);
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256), nullValue()])]),
			sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(content))]),
			explicitContext(0, parsedSigner.der),
			setOf([signerInfo]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = await verifyPkcs7SignedData(der);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('malformed');
	});

	it('rejects signedData with duplicate messageDigest attributes', async () => {
		const rsaKeys = await generateKeyPair({ kind: 'rsa', modulusLength: 2048 });
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'Duplicate Digest CMS' },
			keyPair: rsaKeys,
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const content = new TextEncoder().encode('content for duplicate digest');
		const contentDigest = createHash('sha256').update(content).digest();
		const signedAttrsContent = concatBytes([
			sequence([objectIdentifier(OIDS.cmsContentType), setOf([objectIdentifier(OIDS.pkcs7Data)])]),
			sequence([
				objectIdentifier(OIDS.cmsMessageDigest),
				setOf([octetString(new Uint8Array(contentDigest))]),
			]),
			sequence([
				objectIdentifier(OIDS.cmsMessageDigest),
				setOf([octetString(new Uint8Array(contentDigest))]),
			]),
		]);
		const signedAttrsForSigning = tlv(0x31, signedAttrsContent);
		const signedAttrsImplicit = tlv(0xa0, signedAttrsContent);
		const sigAlgorithm = getSignatureAlgorithm(rsaKeys.privateKey);
		const sig = await signBytes(rsaKeys.privateKey, sigAlgorithm, signedAttrsForSigning);
		const signerInfo = sequence([
			integerFromNumber(1),
			sequence([
				hexToBytes(parsedSigner.issuer.derHex),
				tlv(0x02, hexToBytes(parsedSigner.serialNumberHex)),
			]),
			sequence([objectIdentifier(OIDS.sha256), nullValue()]),
			signedAttrsImplicit,
			sequence([
				objectIdentifier(sigAlgorithm.algorithmOid),
				...(sigAlgorithm.parameters !== undefined ? [sigAlgorithm.parameters] : []),
			]),
			octetString(sig),
		]);
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256), nullValue()])]),
			sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(content))]),
			explicitContext(0, parsedSigner.der),
			setOf([signerInfo]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = await verifyPkcs7SignedData(der);
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('rejects signedData with multi-valued messageDigest attributes', async () => {
		const rsaKeys = await generateKeyPair({ kind: 'rsa', modulusLength: 2048 });
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'Multi Digest CMS' },
			keyPair: rsaKeys,
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const content = new TextEncoder().encode('content for multi digest');
		const contentDigest = createHash('sha256').update(content).digest();
		const signedAttrsContent = concatBytes([
			sequence([objectIdentifier(OIDS.cmsContentType), setOf([objectIdentifier(OIDS.pkcs7Data)])]),
			sequence([
				objectIdentifier(OIDS.cmsMessageDigest),
				setOf([
					octetString(new Uint8Array(contentDigest)),
					octetString(new Uint8Array(contentDigest)),
				]),
			]),
		]);
		const signedAttrsForSigning = tlv(0x31, signedAttrsContent);
		const signedAttrsImplicit = tlv(0xa0, signedAttrsContent);
		const sigAlgorithm = getSignatureAlgorithm(rsaKeys.privateKey);
		const sig = await signBytes(rsaKeys.privateKey, sigAlgorithm, signedAttrsForSigning);
		const signerInfo = sequence([
			integerFromNumber(1),
			sequence([
				hexToBytes(parsedSigner.issuer.derHex),
				tlv(0x02, hexToBytes(parsedSigner.serialNumberHex)),
			]),
			sequence([objectIdentifier(OIDS.sha256), nullValue()]),
			signedAttrsImplicit,
			sequence([
				objectIdentifier(sigAlgorithm.algorithmOid),
				...(sigAlgorithm.parameters !== undefined ? [sigAlgorithm.parameters] : []),
			]),
			octetString(sig),
		]);
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256), nullValue()])]),
			sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(content))]),
			explicitContext(0, parsedSigner.der),
			setOf([signerInfo]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = await verifyPkcs7SignedData(der);
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('rejects signedData with mismatched contentType signed attributes', async () => {
		const rsaKeys = await generateKeyPair({ kind: 'rsa', modulusLength: 2048 });
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'Bad ContentType CMS' },
			keyPair: rsaKeys,
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const content = new TextEncoder().encode('content for bad contentType');
		const contentDigest = createHash('sha256').update(content).digest();
		const signedAttrsContent = concatBytes([
			sequence([
				objectIdentifier(OIDS.cmsContentType),
				setOf([objectIdentifier(OIDS.pkcs7SignedData)]),
			]),
			sequence([
				objectIdentifier(OIDS.cmsMessageDigest),
				setOf([octetString(new Uint8Array(contentDigest))]),
			]),
		]);
		const signedAttrsForSigning = tlv(0x31, signedAttrsContent);
		const signedAttrsImplicit = tlv(0xa0, signedAttrsContent);
		const sigAlgorithm = getSignatureAlgorithm(rsaKeys.privateKey);
		const sig = await signBytes(rsaKeys.privateKey, sigAlgorithm, signedAttrsForSigning);
		const signerInfo = sequence([
			integerFromNumber(1),
			sequence([
				hexToBytes(parsedSigner.issuer.derHex),
				tlv(0x02, hexToBytes(parsedSigner.serialNumberHex)),
			]),
			sequence([objectIdentifier(OIDS.sha256), nullValue()]),
			signedAttrsImplicit,
			sequence([
				objectIdentifier(sigAlgorithm.algorithmOid),
				...(sigAlgorithm.parameters !== undefined ? [sigAlgorithm.parameters] : []),
			]),
			octetString(sig),
		]);
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256), nullValue()])]),
			sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(content))]),
			explicitContext(0, parsedSigner.der),
			setOf([signerInfo]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = await verifyPkcs7SignedData(der);
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('rejects signedData with duplicate contentType attributes', async () => {
		const rsaKeys = await generateKeyPair({ kind: 'rsa', modulusLength: 2048 });
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'Duplicate ContentType CMS' },
			keyPair: rsaKeys,
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const content = new TextEncoder().encode('content for duplicate contentType');
		const contentDigest = createHash('sha256').update(content).digest();
		const signedAttrsContent = concatBytes([
			sequence([objectIdentifier(OIDS.cmsContentType), setOf([objectIdentifier(OIDS.pkcs7Data)])]),
			sequence([objectIdentifier(OIDS.cmsContentType), setOf([objectIdentifier(OIDS.pkcs7Data)])]),
			sequence([
				objectIdentifier(OIDS.cmsMessageDigest),
				setOf([octetString(new Uint8Array(contentDigest))]),
			]),
		]);
		const signedAttrsForSigning = tlv(0x31, signedAttrsContent);
		const signedAttrsImplicit = tlv(0xa0, signedAttrsContent);
		const sigAlgorithm = getSignatureAlgorithm(rsaKeys.privateKey);
		const sig = await signBytes(rsaKeys.privateKey, sigAlgorithm, signedAttrsForSigning);
		const signerInfo = sequence([
			integerFromNumber(1),
			sequence([
				hexToBytes(parsedSigner.issuer.derHex),
				tlv(0x02, hexToBytes(parsedSigner.serialNumberHex)),
			]),
			sequence([objectIdentifier(OIDS.sha256), nullValue()]),
			signedAttrsImplicit,
			sequence([
				objectIdentifier(sigAlgorithm.algorithmOid),
				...(sigAlgorithm.parameters !== undefined ? [sigAlgorithm.parameters] : []),
			]),
			octetString(sig),
		]);
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256), nullValue()])]),
			sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(content))]),
			explicitContext(0, parsedSigner.der),
			setOf([signerInfo]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = await verifyPkcs7SignedData(der);
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('rejects signedData with multi-valued contentType attributes', async () => {
		const rsaKeys = await generateKeyPair({ kind: 'rsa', modulusLength: 2048 });
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'Multi ContentType CMS' },
			keyPair: rsaKeys,
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const content = new TextEncoder().encode('content for multi contentType');
		const contentDigest = createHash('sha256').update(content).digest();
		const signedAttrsContent = concatBytes([
			sequence([
				objectIdentifier(OIDS.cmsContentType),
				setOf([objectIdentifier(OIDS.pkcs7Data), objectIdentifier(OIDS.pkcs7Data)]),
			]),
			sequence([
				objectIdentifier(OIDS.cmsMessageDigest),
				setOf([octetString(new Uint8Array(contentDigest))]),
			]),
		]);
		const signedAttrsForSigning = tlv(0x31, signedAttrsContent);
		const signedAttrsImplicit = tlv(0xa0, signedAttrsContent);
		const sigAlgorithm = getSignatureAlgorithm(rsaKeys.privateKey);
		const sig = await signBytes(rsaKeys.privateKey, sigAlgorithm, signedAttrsForSigning);
		const signerInfo = sequence([
			integerFromNumber(1),
			sequence([
				hexToBytes(parsedSigner.issuer.derHex),
				tlv(0x02, hexToBytes(parsedSigner.serialNumberHex)),
			]),
			sequence([objectIdentifier(OIDS.sha256), nullValue()]),
			signedAttrsImplicit,
			sequence([
				objectIdentifier(sigAlgorithm.algorithmOid),
				...(sigAlgorithm.parameters !== undefined ? [sigAlgorithm.parameters] : []),
			]),
			octetString(sig),
		]);
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256), nullValue()])]),
			sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(content))]),
			explicitContext(0, parsedSigner.der),
			setOf([signerInfo]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = await verifyPkcs7SignedData(der);
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('verifyPkcs7SignedData rejects when encapsulated content missing', async () => {
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'No Content Signer' },
		});
		const bag = unwrap(createPkcs7CertBag([signer.certificate.pem]));
		const result = await verifyPkcs7SignedData(bag.der);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('detached_content_required');
	});

	it('verifyPkcs7SignedData rejects detached content with no signers', async () => {
		const bag = unwrap(createPkcs7CertBag([]));
		const result = await verifyPkcs7SignedData(bag.der, {
			content: new TextEncoder().encode('unsigned content'),
		});
		expect(result).toMatchObject({ ok: false, code: 'no_signers' });
	});

	it('verifyPkcs7SignedData rejects embedded content with no signers', async () => {
		const signedData = sequence([
			integerFromNumber(1),
			setOf([]),
			sequence([
				objectIdentifier(OIDS.pkcs7Data),
				explicitContext(0, octetString(new TextEncoder().encode('unsigned content'))),
			]),
			setOf([]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		expect(unwrap(parsePkcs7SignedDataDer(der)).signerInfos).toEqual([]);

		const result = await verifyPkcs7SignedData(der);
		expect(result).toMatchObject({ ok: false, code: 'no_signers' });
	});

	it('verifyPkcs7SignedData ignores tampered encapsulated content on pre-parsed input', async () => {
		const rsaKeys = await generateKeyPair({ kind: 'rsa', modulusLength: 2048 });
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'Direct Sig Signer' },
			keyPair: rsaKeys,
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const content = new Uint8Array([0x48, 0x65, 0x6c, 0x6c, 0x6f]);
		const sigAlgorithm = getSignatureAlgorithm(rsaKeys.privateKey);
		const badSig = await signBytes(rsaKeys.privateKey, sigAlgorithm, new Uint8Array([0xff]));
		const signerInfo = sequence([
			integerFromNumber(1),
			sequence([
				hexToBytes(parsedSigner.issuer.derHex),
				tlv(0x02, hexToBytes(parsedSigner.serialNumberHex)),
			]),
			sequence([objectIdentifier(OIDS.sha256), nullValue()]),
			sequence([
				objectIdentifier(sigAlgorithm.algorithmOid),
				...(sigAlgorithm.parameters !== undefined ? [sigAlgorithm.parameters] : []),
			]),
			octetString(badSig),
		]);
		const der = sequence([
			objectIdentifier(OIDS.pkcs7SignedData),
			explicitContext(
				0,
				sequence([
					integerFromNumber(1),
					setOf([sequence([objectIdentifier(OIDS.sha256), nullValue()])]),
					sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(content))]),
					explicitContext(0, parsedSigner.der),
					setOf([signerInfo]),
				]),
			),
		]);
		const parsed = parsePkcs7SignedDataDer(der);
		expect(parsed.ok).toBe(true);
		if (!parsed.ok) throw new Error('unreachable');
		const withContent = {
			...parsed.value,
			encapsulatedContent: new TextEncoder().encode('test'),
		};
		const result = await verifyPkcs7SignedData(withContent, { signedAttributes: 'allowed' });
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('signature_invalid');
	});

	// -----------------------------------------------------------------------
	// parsePkcs7SignedDataDer malformed paths
	// -----------------------------------------------------------------------

	it('parsePkcs7SignedDataDer rejects malformed SignedData inner structure', () => {
		// SignedData with only version, missing digestAlgorithms/encapContentInfo/signerInfos
		const signedData = sequence([integerFromNumber(1)]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = parsePkcs7SignedDataDer(der);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('malformed');
	});

	it('parsePkcs7SignedDataDer rejects malformed digest AlgorithmIdentifier entries', () => {
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([integerFromNumber(1)])]),
			sequence([objectIdentifier(OIDS.pkcs7Data)]),
			setOf([]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		expect(parsePkcs7SignedDataDer(der)).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('parsePkcs7SignedDataDer rejects malformed EncapsulatedContentInfo', () => {
		// EncapsulatedContentInfo with no children at all
		const signedData = sequence([
			integerFromNumber(1),
			setOf([]),
			sequence([]), // empty encapContentInfo — no contentType
			setOf([]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = parsePkcs7SignedDataDer(der);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('malformed');
	});

	it('parsePkcs7SignedDataDer handles SignedData without certificates', () => {
		// SignedData without optional certificates [0] IMPLICIT
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256)])]),
			sequence([objectIdentifier(OIDS.pkcs7Data)]),
			// no certificates
			setOf([]), // signerInfos
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = parsePkcs7SignedDataDer(der);
		expect(result.ok).toBe(true);
		if (!result.ok) throw new Error('unreachable');
		expect(result.value.certificateChoices).toHaveLength(0);
	});

	it('parsePkcs7SignedDataDer rejects duplicate certificates fields', async () => {
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'Duplicate PKCS7 Certs' },
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256)])]),
			sequence([objectIdentifier(OIDS.pkcs7Data)]),
			explicitContext(0, parsedSigner.der),
			explicitContext(0, parsedSigner.der),
			setOf([]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = parsePkcs7SignedDataDer(der);
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('parsePkcs7SignedDataDer rejects duplicate crls fields', () => {
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256)])]),
			sequence([objectIdentifier(OIDS.pkcs7Data)]),
			explicitContext(1, setOf([])),
			explicitContext(1, setOf([])),
			setOf([]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = parsePkcs7SignedDataDer(der);
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('parsePkcs7SignedDataDer rejects SignerInfo trailing fields after unauthenticatedAttributes', async () => {
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'Trailing SignerInfo CMS' },
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const signerInfo = sequence([
			integerFromNumber(1),
			sequence([
				hexToBytes(parsedSigner.issuer.derHex),
				tlv(0x02, hexToBytes(parsedSigner.serialNumberHex)),
			]),
			sequence([objectIdentifier(OIDS.sha256), nullValue()]),
			sequence([objectIdentifier(OIDS.sha256WithRSAEncryption), nullValue()]),
			octetString(new Uint8Array(64)),
			explicitContext(1, setOf([])),
			integerFromNumber(1),
		]);
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256)])]),
			sequence([objectIdentifier(OIDS.pkcs7Data)]),
			explicitContext(0, parsedSigner.der),
			setOf([signerInfo]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = parsePkcs7SignedDataDer(der);
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('parsePkcs7SignedDataDer rejects out-of-order certificates after crls', async () => {
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'Out Of Order PKCS7 Certs' },
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256)])]),
			sequence([objectIdentifier(OIDS.pkcs7Data)]),
			explicitContext(1, setOf([])),
			explicitContext(0, parsedSigner.der),
			setOf([]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = parsePkcs7SignedDataDer(der);
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('parsePkcs7SignedDataDer rejects empty SignerIdentifier issuer/serial', async () => {
		// Build a SignerInfo with empty issuerAndSerialNumber (just empty SEQUENCE)
		const content = new Uint8Array([0x01, 0x02, 0x03]);
		const rsaKeys = await generateKeyPair({ kind: 'rsa', modulusLength: 2048 });
		const cert = await createSelfSignedCertificate({
			subject: { commonName: 'EmptySID' },
			keyPair: rsaKeys,
		});
		const parsedSigner = unwrap(parseCertificatePem(cert.certificate.pem));
		// SignerInfo with empty issuerAndSerialNumber SEQUENCE
		const signerInfo = sequence([
			integerFromNumber(1),
			sequence([]), // empty issuerAndSerialNumber — no children
			sequence([objectIdentifier(OIDS.sha256)]),
			sequence([objectIdentifier(OIDS.sha256WithRSAEncryption)]),
			octetString(new Uint8Array(64)),
		]);
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256)])]),
			sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(content))]),
			explicitContext(0, parsedSigner.der),
			setOf([signerInfo]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = parsePkcs7SignedDataDer(der);
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('createPkcs7CertBag with DER certificate source', async () => {
		const cert = await createSelfSignedCertificate({
			subject: { commonName: 'DER source' },
		});
		// Pass Uint8Array (covers normalizeCertificateSource Uint8Array branch)
		const der = unwrap(createPkcs7CertBag([cert.certificate.der])).der;
		const result = parsePkcs7SignedDataDer(der);
		expect(result.ok).toBe(true);
		if (!result.ok) throw new Error('unreachable');
		expect(result.value.certificateChoices).toHaveLength(1);
	});

	it('createPkcs7CertBag rejects a PEM source with no certificate blocks', () => {
		expect(createPkcs7CertBag([''])).toMatchObject({ ok: false, code: 'invalid_certificate' });
	});

	it('createPkcs7CertBag rejects DER that is not an X.509 certificate', () => {
		expect(createPkcs7CertBag([Uint8Array.of(0x30, 0x00)])).toMatchObject({
			ok: false,
			code: 'invalid_certificate',
		});
	});

	it('createPkcs7CertBag accepts an empty certificate set', () => {
		const bag = unwrap(createPkcs7CertBag([]));
		const parsed = parsePkcs7CertBagDer(bag.der);
		expect(parsed.ok).toBe(true);
		if (!parsed.ok) throw new Error('unreachable');
		expect(parsed.value).toHaveLength(0);
	});

	it('createPkcs7CertBag flattens a grouped multi-certificate PEM source', async () => {
		const a = await createSelfSignedCertificate({ subject: { commonName: 'Grouped A' } });
		const b = await createSelfSignedCertificate({ subject: { commonName: 'Grouped B' } });
		const bag = unwrap(createPkcs7CertBag([a.certificate.pem + b.certificate.pem]));
		const parsed = parsePkcs7CertBagDer(bag.der);
		expect(parsed.ok).toBe(true);
		if (!parsed.ok) throw new Error('unreachable');
		expect(parsed.value).toHaveLength(2);
	});

	it('verifyPkcs7SignedData rejects invalid PEM input', async () => {
		const result = await verifyPkcs7SignedData('not a PEM');
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('malformed');
	});

	it('verifyPkcs7SignedData rejects malformed DER input', async () => {
		const result = await verifyPkcs7SignedData(Uint8Array.of(0xff, 0xff));
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('malformed');
	});

	it('parsePkcs7SignedDataDer rejects malformed SignerInfo (missing signature)', () => {
		// SignerInfo with version, sid, digestAlg but missing signatureAlg and signature
		const badSignerInfo = sequence([
			integerFromNumber(1),
			sequence([]), // sid
			sequence([objectIdentifier(OIDS.sha256), nullValue()]),
			// missing signatureAlgorithm and signature
		]);
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256)])]),
			sequence([objectIdentifier(OIDS.pkcs7Data)]),
			setOf([badSignerInfo]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = parsePkcs7SignedDataDer(der);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('malformed');
	});

	it('parsePkcs7SignedDataDer rejects malformed encapsulated content tag', () => {
		// EncapsulatedContentInfo with content that has wrong tag (not [0])
		const signedData = sequence([
			integerFromNumber(1),
			setOf([]),
			sequence([
				objectIdentifier(OIDS.pkcs7Data),
				// Use SEQUENCE (0x30) instead of EXPLICIT [0] (0xa0)
				sequence([octetString(Uint8Array.of(0x01))]),
			]),
			setOf([]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = parsePkcs7SignedDataDer(der);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('malformed');
	});

	it('verifies signedData with SHA-512 signed attrs', async () => {
		const rsaKeys = await generateKeyPair({
			kind: 'rsa',
			modulusLength: 2048,
			hash: 'SHA-512',
		});
		const signer = await createSelfSignedCertificate({
			subject: { commonName: 'SHA512 CMS Signer' },
			keyPair: rsaKeys,
		});
		const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
		const content = new TextEncoder().encode('SHA-512 signed data');
		const contentDigest = createHash('sha512').update(content).digest();
		const signedAttrsContent = concatBytes([
			sequence([objectIdentifier(OIDS.cmsContentType), setOf([objectIdentifier(OIDS.pkcs7Data)])]),
			sequence([
				objectIdentifier(OIDS.cmsMessageDigest),
				setOf([octetString(new Uint8Array(contentDigest))]),
			]),
		]);
		const signedAttrsForSigning = tlv(0x31, signedAttrsContent);
		const signedAttrsImplicit = tlv(0xa0, signedAttrsContent);
		const sigAlgorithm = getSignatureAlgorithm(rsaKeys.privateKey);
		const sig = await signBytes(rsaKeys.privateKey, sigAlgorithm, signedAttrsForSigning);
		const signerInfo = sequence([
			integerFromNumber(1),
			sequence([
				hexToBytes(parsedSigner.issuer.derHex),
				tlv(0x02, hexToBytes(parsedSigner.serialNumberHex)),
			]),
			sequence([objectIdentifier(OIDS.sha512), nullValue()]),
			signedAttrsImplicit,
			sequence([
				objectIdentifier(sigAlgorithm.algorithmOid),
				...(sigAlgorithm.parameters !== undefined ? [sigAlgorithm.parameters] : []),
			]),
			octetString(sig),
		]);
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha512), nullValue()])]),
			sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(content))]),
			explicitContext(0, parsedSigner.der),
			setOf([signerInfo]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = await verifyPkcs7SignedData(der);
		expect(result.ok).toBe(true);
	});
});

describe('pkcs7: coverage — error paths', () => {
	it('verifyPkcs7SignedData returns signature_invalid for wrong signature without signed attrs', async () => {
		// Build a valid-looking SignedData with a bad signature (no signed attrs path → line 299)
		const rsaKeys = await generateKeyPair({ kind: 'rsa', modulusLength: 2048 });
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'PKCS7 Bad Sig CA' },
			keyPair: rsaKeys,
		});
		const parsedSigner = unwrap(parseCertificatePem(ca.certificate.pem));
		const content = new Uint8Array([0x48, 0x65, 0x6c, 0x6c, 0x6f]);
		const { getSignatureAlgorithm: getSigAlgo, signBytes: signB } = await import(
			'#micro509/internal/crypto/signing'
		);
		const sigAlgorithm = getSigAlgo(rsaKeys.privateKey);
		// Sign real content but put DIFFERENT content in encapsulated data
		const badSig = await signB(rsaKeys.privateKey, sigAlgorithm, new Uint8Array([0xff]));
		const signerInfo = sequence([
			integerFromNumber(1),
			sequence([
				hexToBytes(parsedSigner.issuer.derHex),
				tlv(0x02, hexToBytes(parsedSigner.serialNumberHex)),
			]),
			sequence([objectIdentifier(OIDS.sha256), nullValue()]),
			// NO signedAttrs — so it takes the direct verify path
			sequence([
				objectIdentifier(sigAlgorithm.algorithmOid),
				...(sigAlgorithm.parameters !== undefined ? [sigAlgorithm.parameters] : []),
			]),
			octetString(badSig),
		]);
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256), nullValue()])]),
			sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(content))]),
			explicitContext(0, parsedSigner.der),
			setOf([signerInfo]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = await verifyPkcs7SignedData(der, { signedAttributes: 'allowed' });
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('signature_invalid');
	});

	it('verifySignedAttrs returns message_digest_mismatch for wrong-length digest (constantTimeEqual)', async () => {
		// Build CMS with signed attrs but embed a messageDigest of wrong length → line 555
		const rsaKeys = await generateKeyPair({ kind: 'rsa', modulusLength: 2048 });
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'PKCS7 Bad Digest CA' },
			keyPair: rsaKeys,
		});
		const parsedSigner = unwrap(parseCertificatePem(ca.certificate.pem));
		const content = new Uint8Array([0x41, 0x42, 0x43]);
		const { getSignatureAlgorithm: getSigAlgo, signBytes: signB } = await import(
			'#micro509/internal/crypto/signing'
		);
		const sigAlgorithm = getSigAlgo(rsaKeys.privateKey);
		// Build signedAttrs with a WRONG-LENGTH messageDigest (16 bytes instead of 32)
		const wrongDigest = new Uint8Array(16); // SHA-256 should be 32 bytes
		const signedAttrsContent = concatBytes([
			sequence([objectIdentifier(OIDS.cmsContentType), setOf([objectIdentifier(OIDS.pkcs7Data)])]),
			sequence([objectIdentifier(OIDS.cmsMessageDigest), setOf([octetString(wrongDigest)])]),
		]);
		const signedAttrsForSigning = tlv(0x31, signedAttrsContent);
		const signedAttrsImplicit = tlv(0xa0, signedAttrsContent);
		const sig = await signB(rsaKeys.privateKey, sigAlgorithm, signedAttrsForSigning);
		const signerInfo = sequence([
			integerFromNumber(1),
			sequence([
				hexToBytes(parsedSigner.issuer.derHex),
				tlv(0x02, hexToBytes(parsedSigner.serialNumberHex)),
			]),
			sequence([objectIdentifier(OIDS.sha256), nullValue()]),
			signedAttrsImplicit,
			sequence([
				objectIdentifier(sigAlgorithm.algorithmOid),
				...(sigAlgorithm.parameters !== undefined ? [sigAlgorithm.parameters] : []),
			]),
			octetString(sig),
		]);
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256), nullValue()])]),
			sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(content))]),
			explicitContext(0, parsedSigner.der),
			setOf([signerInfo]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = await verifyPkcs7SignedData(der);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('message_digest_mismatch');
	});

	it('parsePkcs7SignedDataDer returns malformed when encapsulated content inner tag is not OCTET STRING', () => {
		// Build SignedData where the encapsulated content context [0] contains a non-OCTET-STRING → line 455
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256), nullValue()])]),
			// EncapsulatedContentInfo: data OID + [0] containing INTEGER instead of OCTET STRING
			sequence([
				objectIdentifier(OIDS.pkcs7Data),
				explicitContext(0, integerFromNumber(99)), // not OCTET STRING
			]),
			setOf([]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = parsePkcs7SignedDataDer(der);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('malformed');
	});

	it('verifyPkcs7SignedData returns malformed for unsupported digest OID', async () => {
		// Build CMS with signed attrs using MD5 digest OID → line 512-514
		const rsaKeys = await generateKeyPair({ kind: 'rsa', modulusLength: 2048 });
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'PKCS7 Bad OID CA' },
			keyPair: rsaKeys,
		});
		const parsedSigner = unwrap(parseCertificatePem(ca.certificate.pem));
		const content = new Uint8Array([0x01]);
		const { getSignatureAlgorithm: getSigAlgo, signBytes: signB } = await import(
			'#micro509/internal/crypto/signing'
		);
		const sigAlgorithm = getSigAlgo(rsaKeys.privateKey);
		// Use MD5 OID (1.2.840.113549.2.5) as digest algorithm — unsupported
		const md5Oid = '1.2.840.113549.2.5';
		const digest = new Uint8Array(16);
		const signedAttrsContent = concatBytes([
			sequence([objectIdentifier(OIDS.cmsContentType), setOf([objectIdentifier(OIDS.pkcs7Data)])]),
			sequence([objectIdentifier(OIDS.cmsMessageDigest), setOf([octetString(digest)])]),
		]);
		const signedAttrsForSigning = tlv(0x31, signedAttrsContent);
		const signedAttrsImplicit = tlv(0xa0, signedAttrsContent);
		const sig = await signB(rsaKeys.privateKey, sigAlgorithm, signedAttrsForSigning);
		const signerInfo = sequence([
			integerFromNumber(1),
			sequence([
				hexToBytes(parsedSigner.issuer.derHex),
				tlv(0x02, hexToBytes(parsedSigner.serialNumberHex)),
			]),
			// Use MD5 as digest algorithm
			sequence([objectIdentifier(md5Oid), nullValue()]),
			signedAttrsImplicit,
			sequence([
				objectIdentifier(sigAlgorithm.algorithmOid),
				...(sigAlgorithm.parameters !== undefined ? [sigAlgorithm.parameters] : []),
			]),
			octetString(sig),
		]);
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(md5Oid), nullValue()])]),
			sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(content))]),
			explicitContext(0, parsedSigner.der),
			setOf([signerInfo]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = await verifyPkcs7SignedData(der);
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
		if (!result.ok) {
			expect(result.error.code).toBe('malformed');
		}
	});

	it('extractMessageDigest returns undefined when digest tag is not OCTET STRING', async () => {
		// Build CMS with signed attrs where messageDigest value is INTEGER instead of OCTET STRING → line 538
		const rsaKeys = await generateKeyPair({ kind: 'rsa', modulusLength: 2048 });
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'PKCS7 Bad Tag CA' },
			keyPair: rsaKeys,
		});
		const parsedSigner = unwrap(parseCertificatePem(ca.certificate.pem));
		const content = new Uint8Array([0x01]);
		const { getSignatureAlgorithm: getSigAlgo, signBytes: signB } = await import(
			'#micro509/internal/crypto/signing'
		);
		const sigAlgorithm = getSigAlgo(rsaKeys.privateKey);
		// messageDigest attribute with INTEGER value instead of OCTET STRING
		const signedAttrsContent = concatBytes([
			sequence([objectIdentifier(OIDS.cmsContentType), setOf([objectIdentifier(OIDS.pkcs7Data)])]),
			sequence([
				objectIdentifier(OIDS.cmsMessageDigest),
				setOf([integerFromNumber(42)]), // INTEGER, not OCTET STRING
			]),
		]);
		const signedAttrsForSigning = tlv(0x31, signedAttrsContent);
		const signedAttrsImplicit = tlv(0xa0, signedAttrsContent);
		const sig = await signB(rsaKeys.privateKey, sigAlgorithm, signedAttrsForSigning);
		const signerInfo = sequence([
			integerFromNumber(1),
			sequence([
				hexToBytes(parsedSigner.issuer.derHex),
				tlv(0x02, hexToBytes(parsedSigner.serialNumberHex)),
			]),
			sequence([objectIdentifier(OIDS.sha256), nullValue()]),
			signedAttrsImplicit,
			sequence([
				objectIdentifier(sigAlgorithm.algorithmOid),
				...(sigAlgorithm.parameters !== undefined ? [sigAlgorithm.parameters] : []),
			]),
			octetString(sig),
		]);
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256), nullValue()])]),
			sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(content))]),
			explicitContext(0, parsedSigner.der),
			setOf([signerInfo]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = await verifyPkcs7SignedData(der);
		expect(result.ok).toBe(false);
		// extractMessageDigest returns undefined → "Missing messageDigest attribute"
		if (!result.ok) expect(result.code).toBe('malformed');
	});

	it('rejects malformed signedAttrs attribute containers', async () => {
		const rsaKeys = await generateKeyPair({ kind: 'rsa', modulusLength: 2048 });
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'PKCS7 Bad Attr Shape CA' },
			keyPair: rsaKeys,
		});
		const parsedSigner = unwrap(parseCertificatePem(ca.certificate.pem));
		const content = new Uint8Array([0x01]);
		const sigAlgorithm = getSignatureAlgorithm(rsaKeys.privateKey);
		const signedAttrsContent = concatBytes([
			sequence([
				objectIdentifier(OIDS.cmsContentType),
				sequence([objectIdentifier(OIDS.pkcs7Data)]),
			]),
			sequence([objectIdentifier(OIDS.cmsMessageDigest), setOf([octetString(new Uint8Array(32))])]),
		]);
		const signedAttrsForSigning = tlv(0x31, signedAttrsContent);
		const signedAttrsImplicit = tlv(0xa0, signedAttrsContent);
		const sig = await signBytes(rsaKeys.privateKey, sigAlgorithm, signedAttrsForSigning);
		const signerInfo = sequence([
			integerFromNumber(1),
			sequence([
				hexToBytes(parsedSigner.issuer.derHex),
				tlv(0x02, hexToBytes(parsedSigner.serialNumberHex)),
			]),
			sequence([objectIdentifier(OIDS.sha256), nullValue()]),
			signedAttrsImplicit,
			sequence([
				objectIdentifier(sigAlgorithm.algorithmOid),
				...(sigAlgorithm.parameters !== undefined ? [sigAlgorithm.parameters] : []),
			]),
			octetString(sig),
		]);
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256), nullValue()])]),
			sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(content))]),
			explicitContext(0, parsedSigner.der),
			setOf([signerInfo]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = await verifyPkcs7SignedData(der);
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('returns limit_exceeded for a signedAttrs attribute type with an OID arc over 64 octets', async () => {
		const rsaKeys = await generateKeyPair({ kind: 'rsa', modulusLength: 2048 });
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'PKCS7 Long Attr OID CA' },
			keyPair: rsaKeys,
		});
		const parsedSigner = unwrap(parseCertificatePem(ca.certificate.pem));
		const content = new Uint8Array([0x01]);
		const sigAlgorithm = getSignatureAlgorithm(rsaKeys.privateKey);
		const overLongOid = tlv(0x06, Uint8Array.of(0x2a, ...new Array<number>(64).fill(0xff), 0x7f));
		const signedAttrsContent = concatBytes([
			sequence([objectIdentifier(OIDS.cmsContentType), setOf([objectIdentifier(OIDS.pkcs7Data)])]),
			sequence([objectIdentifier(OIDS.cmsMessageDigest), setOf([octetString(new Uint8Array(32))])]),
			sequence([overLongOid, setOf([nullValue()])]),
		]);
		const signedAttrsForSigning = tlv(0x31, signedAttrsContent);
		const signedAttrsImplicit = tlv(0xa0, signedAttrsContent);
		const sig = await signBytes(rsaKeys.privateKey, sigAlgorithm, signedAttrsForSigning);
		const signerInfo = sequence([
			integerFromNumber(1),
			sequence([
				hexToBytes(parsedSigner.issuer.derHex),
				tlv(0x02, hexToBytes(parsedSigner.serialNumberHex)),
			]),
			sequence([objectIdentifier(OIDS.sha256), nullValue()]),
			signedAttrsImplicit,
			sequence([
				objectIdentifier(sigAlgorithm.algorithmOid),
				...(sigAlgorithm.parameters !== undefined ? [sigAlgorithm.parameters] : []),
			]),
			octetString(sig),
		]);
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256), nullValue()])]),
			sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(content))]),
			explicitContext(0, parsedSigner.der),
			setOf([signerInfo]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		expect(await verifyPkcs7SignedData(der)).toMatchObject({ ok: false, code: 'limit_exceeded' });
	});

	it('rejects contentType signedAttrs values that are not OIDs', async () => {
		const rsaKeys = await generateKeyPair({ kind: 'rsa', modulusLength: 2048 });
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'PKCS7 Bad ContentType Tag CA' },
			keyPair: rsaKeys,
		});
		const parsedSigner = unwrap(parseCertificatePem(ca.certificate.pem));
		const content = new Uint8Array([0x01]);
		const sigAlgorithm = getSignatureAlgorithm(rsaKeys.privateKey);
		const signedAttrsContent = concatBytes([
			sequence([objectIdentifier(OIDS.cmsContentType), setOf([integerFromNumber(42)])]),
			sequence([objectIdentifier(OIDS.cmsMessageDigest), setOf([octetString(new Uint8Array(32))])]),
		]);
		const signedAttrsForSigning = tlv(0x31, signedAttrsContent);
		const signedAttrsImplicit = tlv(0xa0, signedAttrsContent);
		const sig = await signBytes(rsaKeys.privateKey, sigAlgorithm, signedAttrsForSigning);
		const signerInfo = sequence([
			integerFromNumber(1),
			sequence([
				hexToBytes(parsedSigner.issuer.derHex),
				tlv(0x02, hexToBytes(parsedSigner.serialNumberHex)),
			]),
			sequence([objectIdentifier(OIDS.sha256), nullValue()]),
			signedAttrsImplicit,
			sequence([
				objectIdentifier(sigAlgorithm.algorithmOid),
				...(sigAlgorithm.parameters !== undefined ? [sigAlgorithm.parameters] : []),
			]),
			octetString(sig),
		]);
		const signedData = sequence([
			integerFromNumber(1),
			setOf([sequence([objectIdentifier(OIDS.sha256), nullValue()])]),
			sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(content))]),
			explicitContext(0, parsedSigner.der),
			setOf([signerInfo]),
		]);
		const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
		const result = await verifyPkcs7SignedData(der);
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('returns malformed when [0] content wrapper is empty (childAt throw)', () => {
		// ContentInfo: signedData OID + empty [0] EXPLICIT wrapper
		// childAt(der, content, 0, "signedData") → while loop never enters → throws
		const der = sequence([
			objectIdentifier(OIDS.pkcs7SignedData),
			tlv(0xa0, new Uint8Array(0)), // empty [0] CONSTRUCTED CONTEXT
		]);
		const result = parsePkcs7SignedDataDer(der);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('malformed');
	});
});

async function signedDataWithSignerIssuerCommonName(value: Uint8Array): Promise<Uint8Array> {
	const signer = await createSelfSignedCertificate({
		subject: { commonName: 'CMS Signer' },
	});
	const parsedSigner = unwrap(parseCertificatePem(signer.certificate.pem));
	const issuer = sequence([setOf([sequence([objectIdentifier(OIDS.commonName), value])])]);
	return createSyntheticPkcs7SignedData({
		...parsedSigner,
		issuer: { ...parsedSigner.issuer, derHex: toHex(issuer) },
	});
}
