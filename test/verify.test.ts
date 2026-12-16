import { describe, expect, it } from 'bun:test';
import type { CertificateExtensionsInput } from '#micro509';
import {
	buildCandidatePath,
	checkExtendedKeyUsage,
	createCertificate,
	createCertificateSigningRequest,
	createSelfSignedCertificate,
	DECODE_REFUSAL_CODES,
	generateKeyPair,
	isResultError,
	matchServiceIdentity,
	parseCertificateChainPem,
	parseCertificateDer,
	parseCertificatePem,
	pemDecodeOrThrow,
	trustAnchorFromCertificate,
	unwrap,
	VERIFY_ERROR_CODES,
	validateCandidatePath,
	validateForCa,
	validateForCodeSigning,
	validateForTlsClient,
	validateForTlsServer,
	verifyCertificateChain,
	verifyCertificateSigningRequest,
} from '#micro509';
import {
	concatBytes,
	explicitContext,
	integerFromNumber,
	nullValue,
	objectIdentifier,
	octetString,
	printableString,
	readRootElement,
	readSequenceChildren,
	sequence,
	setOf,
	tlv,
	utf8String,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import {
	createNameConstraintValidationState,
	evaluateNameConstraints,
} from '#micro509/verify/path/constraints';
import { encodeSubjectAltName, findExtension } from '#micro509/x509';
import { parseNameConstraints } from '#micro509/x509/extensions/constraints';
import type { ParsedNameConstraintForm } from '#micro509/x509/extensions/model';
import { callUntyped } from '#test/helpers/assertions';
import { sliceElement } from '#test/helpers/der';
import { issueChain } from '#test/helpers/issuance';
import {
	importRsaPrivateKeyWithScheme,
	replaceCertificateSignatureAlgorithm,
	rewriteCertificateSignatureAsRsaPss,
} from '#test/helpers/rsa-pss';
import {
	appendCertificateExtensions,
	createCertificateWithRawExtensions,
	createSelfSignedCertificateWithRawExtensions,
	legacyMailboxNameConstraints,
	reissueSelfSignedCertificateWithName,
	replaceCertificateExtension,
	rewriteCertificateSubject,
} from '#test/helpers/x509';

const UPN_TYPE_ID = '1.3.6.1.4.1.311.20.2.3';

function upnOtherName(value: string): Uint8Array {
	return tlv(0xa0, concatBytes([objectIdentifier(UPN_TYPE_ID), tlv(0xa0, utf8String(value))]));
}

function buildUnsupportedOtherNameConstraintsDer(): Uint8Array {
	return sequence([tlv(0xa0, sequence([upnOtherName('example.com')]))]);
}

type TestDnStringEncoding = 'printable' | 'utf8';

function encodeTestDnString(value: string, encoding: TestDnStringEncoding): Uint8Array {
	return encoding === 'printable' ? printableString(value) : utf8String(value);
}

function buildDirectoryNameDerHex(
	rdns: readonly (readonly {
		readonly oid: string;
		readonly value: string;
		readonly encoding: TestDnStringEncoding;
	}[])[],
): string {
	const encoded = sequence(
		rdns.map((rdn) =>
			setOf(
				rdn.map((attribute) =>
					sequence([
						objectIdentifier(attribute.oid),
						encodeTestDnString(attribute.value, attribute.encoding),
					]),
				),
			),
		),
	);
	return Buffer.from(encoded).toString('hex');
}

type PathLengthFixture = Awaited<ReturnType<typeof issuePathLengthFixture>>;

async function issuePathLengthFixture(
	keyUsage: readonly ('keyCertSign' | 'cRLSign')[] | undefined,
) {
	const root = await createSelfSignedCertificate({
		subject: { commonName: 'Path Length Root' },
		extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign', 'cRLSign'] },
	});
	const issue = async (
		subject: string,
		issuer: { readonly name: string; readonly der: Uint8Array; readonly key: CryptoKey },
		extensions: Parameters<typeof createCertificate>[0]['extensions'],
	) => {
		const keys = await generateKeyPair();
		const certificate = await createCertificate({
			issuer: { commonName: issuer.name },
			subject: { commonName: subject },
			publicKey: keys.publicKey,
			signerPrivateKey: issuer.key,
			issuerCertificate: issuer.der,
			extensions,
		});
		return { name: subject, der: certificate.der, key: keys.privateKey };
	};
	const anchor = {
		name: 'Path Length Root',
		der: root.certificate.der,
		key: root.keyPair.privateKey,
	};
	const unconstrained = await issue('Constrained CA', anchor, {
		basicConstraints: { ca: true },
		...(keyUsage === undefined ? {} : { keyUsage }),
	});
	const constrained = {
		...unconstrained,
		der: await replaceCertificateExtension(unconstrained.der, anchor.key, {
			oid: OIDS.basicConstraints,
			critical: true,
			value: sequence([tlv(0x01, Uint8Array.of(0xff)), integerFromNumber(0)]),
		}),
	};
	const subordinate = await issue('Subordinate CA', constrained, {
		basicConstraints: { ca: true },
		keyUsage: ['keyCertSign', 'cRLSign'],
	});
	const leafExtensions = { keyUsage: ['digitalSignature'] } as const;
	return {
		root: root.certificate.der,
		constrained,
		subordinate,
		directLeaf: await issue('direct.example', constrained, leafExtensions),
		deepLeaf: await issue('deep.example', subordinate, leafExtensions),
	};
}

function deepPathInput(path: PathLengthFixture) {
	return {
		leaf: path.deepLeaf.der,
		intermediates: [path.subordinate.der, path.constrained.der],
		roots: [path.root],
	};
}

describe('chain verification', () => {
	it('builds across multiple candidate intermediates', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Path Root' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const badIntermediateKeys = await generateKeyPair();
		const goodIntermediateKeys = await generateKeyPair();
		const badIntermediate = await createCertificate({
			issuer: { commonName: 'Path Root' },
			subject: { commonName: 'Shared Intermediate' },
			publicKey: badIntermediateKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['digitalSignature'],
			},
		});
		const goodIntermediate = await createCertificate({
			issuer: { commonName: 'Path Root' },
			subject: { commonName: 'Shared Intermediate' },
			publicKey: goodIntermediateKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Shared Intermediate' },
			subject: { commonName: 'multi-path.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: goodIntermediateKeys.privateKey,
			issuerCertificate: goodIntermediate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['serverAuth'],
				subjectAltNames: [{ type: 'dns', value: 'multi-path.example' }],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			intermediates: [badIntermediate.pem, goodIntermediate.pem],
			roots: [root.certificate.pem],
			purpose: 'serverAuth',
			serviceIdentity: { type: 'dns', value: 'multi-path.example' },
		});
		expect(result).toMatchObject({ ok: true });
		if (result.ok) {
			expect(
				result.value.chain.map((certificate) => certificate.subject.values.commonName),
			).toEqual(['multi-path.example', 'Shared Intermediate', 'Path Root']);
		}
	});

	it('parses PEM bundles and verifies a leaf to root chain', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Root CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const intermediateKeys = await generateKeyPair();
		const intermediate = await createCertificate({
			issuer: { commonName: 'Root CA' },
			subject: { commonName: 'Intermediate CA' },
			publicKey: intermediateKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Intermediate CA' },
			subject: { commonName: 'service.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: intermediateKeys.privateKey,
			issuerCertificate: intermediate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['serverAuth'],
				subjectAltNames: [{ type: 'dns', value: 'service.example' }],
			},
		});

		const bundle = `${leaf.pem}\n${intermediate.pem}\n${root.certificate.pem}`;
		const parsedBundle = unwrap(parseCertificateChainPem(bundle));
		expect(parsedBundle).toHaveLength(3);
		expect(parsedBundle[0]?.subject.values.commonName).toBe('service.example');

		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			intermediates: [intermediate.pem],
			roots: [root.certificate.pem],
			purpose: 'serverAuth',
			serviceIdentity: { type: 'dns', value: 'service.example' },
		});

		expect(result.ok).toBe(true);
		if (!result.ok) {
			throw new Error(result.message);
		}
		expect(result.value.chain).toHaveLength(3);
		expect(result.value.root.subject.values.commonName).toBe('Root CA');
	});

	describe.each([
		['without keyUsage', undefined],
		['with keyUsage', ['keyCertSign', 'cRLSign']],
	] as const)(
		'RFC 5280 §6.1.4 (l)-(m) pathLenConstraint 0 on a non-anchor CA %s (GHSA-h46v-rmh6-fq4f)',
		(_variant, keyUsage) => {
			let pending: Promise<PathLengthFixture> | undefined;
			const fixture = () => (pending ??= issuePathLengthFixture(keyUsage));
			const exceeded = { ok: false, code: 'path_length_exceeded', index: 2 } as const;

			it('parses the constrained CA as cA with pathLenConstraint 0', async () => {
				const parsed = unwrap(parseCertificateDer((await fixture()).constrained.der));
				expect(parsed.basicConstraints).toEqual({ ca: true, pathLength: 0 });
				expect(parsed.keyUsage === undefined).toBe(keyUsage === undefined);
			});

			it.each(['directLeaf', 'subordinate'] as const)(
				'accepts %s as the path target',
				async (target) => {
					const path = await fixture();
					expect(
						await verifyCertificateChain({
							leaf: path[target].der,
							intermediates: [path.constrained.der],
							roots: [path.root],
						}),
					).toMatchObject({ ok: true });
				},
			);

			it.each([
				[
					'buildCandidatePath',
					(path: PathLengthFixture) => buildCandidatePath(deepPathInput(path)),
				],
				[
					'validateCandidatePath',
					(path: PathLengthFixture) =>
						validateCandidatePath({
							chain: [path.deepLeaf.der, path.subordinate.der, path.constrained.der, path.root].map(
								(der) => unwrap(parseCertificateDer(der)),
							),
						}),
				],
				[
					'verifyCertificateChain',
					(path: PathLengthFixture) => verifyCertificateChain(deepPathInput(path)),
				],
			] as const)('%s refuses a CA below the constrained CA', async (_api, run) => {
				expect(await run(await fixture())).toMatchObject(exceeded);
			});
		},
	);

	it('returns structured verification errors', async () => {
		const validChain = await issueChain();

		expect(
			await verifyCertificateChain({
				leaf: validChain.leaf.pem,
				intermediates: [validChain.intermediate.pem],
				roots: [],
			}),
		).toMatchObject({
			ok: false,
			code: 'issuer_not_found',
			index: 1,
			details: { subjectCommonName: 'Verify Intermediate CA' },
		});

		expect(
			await verifyCertificateChain({
				leaf: validChain.leaf.pem,
				intermediates: [validChain.intermediate.pem],
				roots: [validChain.root.certificate.pem],
				purpose: 'clientAuth',
			}),
		).toMatchObject({
			ok: false,
			code: 'extended_key_usage_invalid',
			index: 0,
			details: { expected: 'clientAuth', subjectCommonName: 'verify.example' },
		});

		expect(
			await verifyCertificateChain({
				leaf: validChain.leaf.pem,
				intermediates: [validChain.intermediate.pem],
				roots: [validChain.root.certificate.pem],
				purpose: 'serverAuth',
				serviceIdentity: { type: 'dns', value: 'wrong.example' },
			}),
		).toMatchObject({ ok: false, code: 'subject_alt_name_mismatch', index: 0 });

		for (const serviceIdentity of ['service.example', { type: 'dns', value: 42 }]) {
			expect(
				await callUntyped(verifyCertificateChain, {
					leaf: validChain.leaf.pem,
					intermediates: [validChain.intermediate.pem],
					roots: [validChain.root.certificate.pem],
					serviceIdentity,
				}),
			).toMatchObject({ ok: false, code: 'malformed', index: 0 });
		}

		const expiredChain = await issueChain({
			leafValidity: {
				notBefore: new Date('2020-01-01T00:00:00Z'),
				notAfter: new Date('2020-01-02T00:00:00Z'),
			},
		});
		expect(
			await verifyCertificateChain({
				leaf: expiredChain.leaf.pem,
				intermediates: [expiredChain.intermediate.pem],
				roots: [expiredChain.root.certificate.pem],
			}),
		).toMatchObject({ ok: false, code: 'certificate_expired', index: 0 });

		const nonCaIssuerChain = await issueChain({
			intermediateExtensions: {
				basicConstraints: { ca: false },
				keyUsage: ['digitalSignature'],
			},
		});
		expect(
			await verifyCertificateChain({
				leaf: nonCaIssuerChain.leaf.pem,
				intermediates: [nonCaIssuerChain.intermediate.pem],
				roots: [nonCaIssuerChain.root.certificate.pem],
			}),
		).toMatchObject({ ok: false, code: 'ca_required', index: 1 });

		const noKeyCertSignChain = await issueChain({
			intermediateExtensions: {
				basicConstraints: { ca: true },
				keyUsage: ['digitalSignature'],
			},
		});
		expect(
			await verifyCertificateChain({
				leaf: noKeyCertSignChain.leaf.pem,
				intermediates: [noKeyCertSignChain.intermediate.pem],
				roots: [noKeyCertSignChain.root.certificate.pem],
			}),
		).toMatchObject({ ok: false, code: 'key_cert_sign_required', index: 1 });

		const pathLengthChain = await issueChain({
			rootExtensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		expect(
			await verifyCertificateChain({
				leaf: pathLengthChain.leaf.pem,
				intermediates: [pathLengthChain.intermediate.pem],
				roots: [pathLengthChain.root.certificate.pem],
			}),
		).toMatchObject({ ok: false, code: 'path_length_exceeded', index: 2 });

		const pathLengthLeafCaRoot = await createSelfSignedCertificate({
			subject: { commonName: 'Path Length Leaf CA Root' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const pathLengthLeafCaKeys = await generateKeyPair();
		const pathLengthLeafCa = await createCertificate({
			issuer: { commonName: 'Path Length Leaf CA Root' },
			subject: { commonName: 'Path Length Leaf CA' },
			publicKey: pathLengthLeafCaKeys.publicKey,
			signerPrivateKey: pathLengthLeafCaRoot.keyPair.privateKey,
			issuerCertificate: pathLengthLeafCaRoot.certificate.der,
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		expect(
			await verifyCertificateChain({
				leaf: pathLengthLeafCa.pem,
				roots: [pathLengthLeafCaRoot.certificate.pem],
			}),
		).toMatchObject({ ok: true });

		const wrongAkiIssuer = await createSelfSignedCertificate({
			subject: { commonName: 'Wrong AKI Issuer' },
		});
		const akiMismatchChain = await issueChain({
			leafIssuerCertificate: wrongAkiIssuer.certificate.der,
		});
		expect(
			await verifyCertificateChain({
				leaf: akiMismatchChain.leaf.pem,
				intermediates: [akiMismatchChain.intermediate.pem],
				roots: [akiMismatchChain.root.certificate.pem],
			}),
		).toMatchObject({
			ok: false,
			code: 'authority_key_identifier_mismatch',
			index: 0,
		});

		const wrongSignerKeys = await generateKeyPair();
		const badSignatureChain = await issueChain({
			leafSignerPrivateKey: wrongSignerKeys.privateKey,
		});
		expect(
			await verifyCertificateChain({
				leaf: badSignatureChain.leaf.pem,
				intermediates: [badSignatureChain.intermediate.pem],
				roots: [badSignatureChain.root.certificate.pem],
			}),
		).toMatchObject({ ok: false, code: 'signature_invalid', index: 0 });

		const selfSigned = await createSelfSignedCertificate({
			subject: { commonName: 'solo.example' },
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['serverAuth'],
				subjectAltNames: [{ type: 'dns', value: 'solo.example' }],
			},
		});
		expect(
			await verifyCertificateChain({
				leaf: selfSigned.certificate.pem,
				roots: [],
			}),
		).toMatchObject({ ok: false, code: 'no_trusted_root' });
		expect(
			await verifyCertificateChain({
				leaf: selfSigned.certificate.pem,
				roots: [selfSigned.certificate.pem],
			}),
		).toMatchObject({
			ok: false,
			code: 'self_signed_leaf_not_allowed',
			index: 0,
		});
		expect(
			await verifyCertificateChain({
				leaf: selfSigned.certificate.pem,
				roots: [selfSigned.certificate.pem],
				allowSelfSignedLeaf: true,
			}),
		).toMatchObject({ ok: true });
	});

	// RFC 5280 §7.1: names match after RFC 4518 preparation, whatever
	// DirectoryString alternative each side uses.
	it('chains a UTF8String issuer name to a TeletexString CA subject', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'Teletex CA' },
			extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign', 'cRLSign'] },
		});
		const teletexName = sequence([
			setOf([
				sequence([
					objectIdentifier(OIDS.commonName),
					tlv(0x14, new TextEncoder().encode('TELETEX  CA')),
				]),
			]),
		]);
		const caDer = await reissueSelfSignedCertificateWithName(
			ca.certificate.der,
			ca.keyPair.privateKey,
			teletexName,
		);
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Teletex CA' },
			subject: { commonName: 'teletex-chain.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
		});
		expect(await verifyCertificateChain({ leaf: leaf.pem, roots: [caDer] })).toMatchObject({
			ok: true,
			value: { root: { subject: { values: { commonName: 'TELETEX  CA' } } } },
		});
	});

	it('accepts an oversized noticeRef organization by default and rejects it on request', async () => {
		const organization = 'o'.repeat(201);
		const selfSigned = await createSelfSignedCertificateWithRawExtensions({
			subject: { commonName: 'oversized-organization.example' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'digitalSignature'],
				customExtensions: [
					{
						oid: OIDS.certificatePolicies,
						value: sequence([
							sequence([
								objectIdentifier('1.2.3.4.1'),
								sequence([
									sequence([
										objectIdentifier(OIDS.userNoticePolicyQualifier),
										sequence([
											sequence([utf8String(organization), sequence([integerFromNumber(7)])]),
											utf8String('short notice'),
										]),
									]),
								]),
							]),
						]),
					},
				],
			},
		});
		const pem = selfSigned.certificate.pem;
		expect(unwrap(parseCertificatePem(pem)).certificatePolicies).toEqual([
			{
				policyIdentifier: '1.2.3.4.1',
				policyQualifiers: [
					{
						type: 'userNotice',
						noticeRef: {
							organization,
							noticeNumbers: [7],
							oversizedOrganization: { characters: 201, limit: 200 },
						},
						explicitText: 'short notice',
						explicitTextType: 'utf8String',
					},
				],
			},
		]);
		expect(
			await verifyCertificateChain({ leaf: pem, roots: [pem], allowSelfSignedLeaf: true }),
		).toMatchObject({ ok: true });
		expect(
			await verifyCertificateChain({
				leaf: pem,
				roots: [pem],
				allowSelfSignedLeaf: true,
				rejectOversizedDisplayText: true,
			}),
		).toMatchObject({
			ok: false,
			code: 'display_text_oversized',
			index: 0,
			details: {
				subjectCommonName: 'oversized-organization.example',
				expected: '200',
				actual: '201',
				userNoticeField: 'noticeRefOrganization',
			},
		});
	});

	it('accepts an oversized user notice explicitText by default and rejects it on request', async () => {
		const explicitText = 'x'.repeat(201);
		const selfSigned = await createSelfSignedCertificateWithRawExtensions({
			subject: { commonName: 'oversized-notice.example' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'digitalSignature'],
				customExtensions: [
					{
						oid: OIDS.certificatePolicies,
						value: sequence([
							sequence([
								objectIdentifier('1.2.3.4.1'),
								sequence([
									sequence([
										objectIdentifier(OIDS.userNoticePolicyQualifier),
										sequence([utf8String(explicitText)]),
									]),
								]),
							]),
						]),
					},
				],
			},
		});
		const pem = selfSigned.certificate.pem;
		expect(unwrap(parseCertificatePem(pem)).certificatePolicies).toEqual([
			{
				policyIdentifier: '1.2.3.4.1',
				policyQualifiers: [
					{
						type: 'userNotice',
						explicitText,
						explicitTextType: 'utf8String',
						oversizedExplicitText: { characters: 201, limit: 200 },
					},
				],
			},
		]);
		expect(
			await verifyCertificateChain({ leaf: pem, roots: [pem], allowSelfSignedLeaf: true }),
		).toMatchObject({ ok: true });
		expect(
			await verifyCertificateChain({
				leaf: pem,
				roots: [pem],
				allowSelfSignedLeaf: true,
				rejectOversizedDisplayText: true,
			}),
		).toMatchObject({
			ok: false,
			code: 'display_text_oversized',
			index: 0,
			details: {
				subjectCommonName: 'oversized-notice.example',
				expected: '200',
				actual: '201',
				userNoticeField: 'explicitText',
			},
		});
		const candidate = unwrap(await buildCandidatePath({ leaf: pem, roots: [pem] }));
		expect(
			await validateCandidatePath({
				chain: candidate.chain,
				allowSelfSignedLeaf: true,
				rejectOversizedDisplayText: true,
			}),
		).toMatchObject({ ok: false, code: 'display_text_oversized', index: 0 });
	});

	it('rejects purpose=ca when leaf is not a CA', async () => {
		const chain = await issueChain();
		expect(
			await verifyCertificateChain({
				leaf: chain.leaf.pem,
				intermediates: [chain.intermediate.pem],
				roots: [chain.root.certificate.pem],
				purpose: 'ca',
			}),
		).toMatchObject({ ok: false, code: 'ca_required', index: 0 });
	});

	it('allows self-signed leaf when root is trusted', async () => {
		const selfSigned = await createSelfSignedCertificate({
			subject: { commonName: 'self.example' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'self.example' }],
			},
		});
		expect(
			await verifyCertificateChain({
				leaf: selfSigned.certificate.pem,
				roots: [selfSigned.certificate.pem],
				allowSelfSignedLeaf: true,
				serviceIdentity: { type: 'dns', value: 'self.example' },
			}),
		).toMatchObject({ ok: true });
	});

	it('verifies chain with DER certificate sources', async () => {
		const chain = await issueChain();
		const leafDer = new Uint8Array(pemDecodeOrThrow('CERTIFICATE', chain.leaf.pem));
		const intermediateDer = new Uint8Array(pemDecodeOrThrow('CERTIFICATE', chain.intermediate.pem));
		const rootDer = new Uint8Array(pemDecodeOrThrow('CERTIFICATE', chain.root.certificate.pem));
		expect(
			await verifyCertificateChain({
				leaf: leafDer,
				intermediates: [intermediateDer],
				roots: [rootDer],
			}),
		).toMatchObject({ ok: true });
	});

	it('rejects empty and multi-certificate leaf sources', async () => {
		const chain = await issueChain();
		expect(
			await verifyCertificateChain({
				leaf: '',
				roots: [chain.root.certificate.pem],
			}),
		).toMatchObject({
			ok: false,
			code: 'malformed',
			index: 0,
			details: { actual: 'No certificate found' },
		});

		const mixedLeaf = `${chain.leaf.pem}\n${chain.intermediate.pem}`;
		expect(
			await verifyCertificateChain({
				leaf: mixedLeaf,
				roots: [chain.root.certificate.pem],
			}),
		).toMatchObject({
			ok: false,
			code: 'malformed',
			index: 0,
			details: { actual: 'Expected a single certificate source' },
		});
	});

	it('fails closed for malformed trust anchors', async () => {
		const chain = await issueChain();
		const rootParsed = unwrap(parseCertificatePem(chain.root.certificate.pem));
		const malformedAnchor = {
			subject: rootParsed.subject,
			subjectPublicKeyInfoDer: Uint8Array.of(0x30, 0x80),
			publicKeyAlgorithmOid: rootParsed.publicKeyAlgorithmOid,
			...(rootParsed.publicKeyParametersOid === undefined
				? {}
				: { publicKeyParametersOid: rootParsed.publicKeyParametersOid }),
			...(rootParsed.subjectKeyIdentifier === undefined
				? {}
				: { subjectKeyIdentifier: rootParsed.subjectKeyIdentifier }),
		};

		const result = await verifyCertificateChain({
			leaf: chain.leaf.pem,
			intermediates: [chain.intermediate.pem],
			roots: [],
			trustAnchors: [malformedAnchor],
		});
		expect(result).toMatchObject({ ok: false, code: 'signature_invalid' });
	});

	it('fails closed for invalid buildCandidatePath times', async () => {
		const chain = await issueChain();
		const result = await buildCandidatePath({
			leaf: chain.leaf.pem,
			intermediates: [chain.intermediate.pem],
			roots: [chain.root.certificate.pem],
			at: new Date('invalid'),
		});
		expect(result).toMatchObject({ ok: false, code: 'certificate_expired' });
		if (!result.ok) {
			expect(result.details?.expected).toBe('<invalid date>');
		}
	});

	it('verifies chains signed with RSA SHA-384, ECDSA P-384, and ECDSA P-521', async () => {
		const rsaCaKeys = await generateKeyPair({
			kind: 'rsa',
			modulusLength: 2048,
			hash: 'SHA-384',
		});
		const rsaCa = await createSelfSignedCertificate({
			subject: { commonName: 'rsa-ca-384' },
			keyPair: rsaCaKeys,
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const rsaLeafKeys = await generateKeyPair({
			kind: 'rsa',
			modulusLength: 2048,
			hash: 'SHA-384',
		});
		const rsaLeaf = await createCertificate({
			issuer: { commonName: 'rsa-ca-384' },
			subject: { commonName: 'rsa-leaf-384' },
			publicKey: rsaLeafKeys.publicKey,
			signerPrivateKey: rsaCaKeys.privateKey,
			issuerCertificate: rsaCa.certificate.der,
		});

		expect(
			await verifyCertificateChain({
				leaf: rsaLeaf.pem,
				roots: [rsaCa.certificate.pem],
			}),
		).toMatchObject({ ok: true });

		const p384CaKeys = await generateKeyPair({
			kind: 'ecdsa',
			curve: 'P-384',
		});
		const p384Ca = await createSelfSignedCertificate({
			subject: { commonName: 'p384-ca' },
			keyPair: p384CaKeys,
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const p384LeafKeys = await generateKeyPair({
			kind: 'ecdsa',
			curve: 'P-384',
		});
		const p384Leaf = await createCertificate({
			issuer: { commonName: 'p384-ca' },
			subject: { commonName: 'p384-leaf' },
			publicKey: p384LeafKeys.publicKey,
			signerPrivateKey: p384CaKeys.privateKey,
			issuerCertificate: p384Ca.certificate.der,
		});

		expect(
			await verifyCertificateChain({
				leaf: p384Leaf.pem,
				roots: [p384Ca.certificate.pem],
			}),
		).toMatchObject({ ok: true });

		const p521CaKeys = await generateKeyPair({
			kind: 'ecdsa',
			curve: 'P-521',
		});
		const p521Ca = await createSelfSignedCertificate({
			subject: { commonName: 'p521-ca' },
			keyPair: p521CaKeys,
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const p521LeafKeys = await generateKeyPair({
			kind: 'ecdsa',
			curve: 'P-521',
		});
		const p521Leaf = await createCertificate({
			issuer: { commonName: 'p521-ca' },
			subject: { commonName: 'p521-leaf' },
			publicKey: p521LeafKeys.publicKey,
			signerPrivateKey: p521CaKeys.privateKey,
			issuerCertificate: p521Ca.certificate.der,
		});

		expect(
			await verifyCertificateChain({
				leaf: p521Leaf.pem,
				roots: [p521Ca.certificate.pem],
			}),
		).toMatchObject({ ok: true });
	});

	it('verifies an Ed25519 certificate chain', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Ed25519 Root CA' },
			algorithm: { kind: 'ed25519' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair({ kind: 'ed25519' });
		const leaf = await createCertificate({
			issuer: { commonName: 'Ed25519 Root CA' },
			subject: { commonName: 'ed25519-leaf.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'ed25519-leaf.example' }],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
		});
		expect(result).toMatchObject({ ok: true });
	});

	it('verifies RSA-PSS-signed certificate chains for the shipped profile', async () => {
		const rootKeys = await generateKeyPair({
			kind: 'rsa',
			modulusLength: 2048,
			hash: 'SHA-384',
		});
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'rsa-pss-root' },
			keyPair: rootKeys,
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair({
			kind: 'rsa',
			modulusLength: 2048,
			hash: 'SHA-384',
		});
		const leaf = await createCertificate({
			issuer: { commonName: 'rsa-pss-root' },
			subject: { commonName: 'rsa-pss-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: rootKeys.privateKey,
			issuerCertificate: root.certificate.der,
		});
		const rsaPssPrivateKey = await importRsaPrivateKeyWithScheme(
			rootKeys.privateKey,
			'SHA-384',
			'pss',
		);
		const rsaPssLeafDer = await rewriteCertificateSignatureAsRsaPss(leaf.der, rsaPssPrivateKey, {
			hash: 'SHA-384',
			mgfHash: 'SHA-384',
			saltLength: 48,
			trailerField: 1,
		});

		expect(
			await verifyCertificateChain({
				leaf: rsaPssLeafDer,
				roots: [root.certificate.pem],
			}),
		).toMatchObject({ ok: true });
	});

	it('verifies RSA-PSS-signed certificate chains for all shipped digests', async () => {
		for (const testCase of [
			{ hash: 'SHA-256', saltLength: 32 },
			{ hash: 'SHA-384', saltLength: 48 },
			{ hash: 'SHA-512', saltLength: 64 },
		] as const) {
			const rootKeys = await generateKeyPair({
				kind: 'rsa',
				modulusLength: 2048,
				hash: testCase.hash,
			});
			const root = await createSelfSignedCertificate({
				subject: { commonName: `rsa-pss-${testCase.hash}-root` },
				keyPair: rootKeys,
				extensions: {
					basicConstraints: { ca: true },
					keyUsage: ['keyCertSign', 'cRLSign'],
				},
			});
			const leafKeys = await generateKeyPair({
				kind: 'rsa',
				modulusLength: 2048,
				hash: testCase.hash,
			});
			const leaf = await createCertificate({
				issuer: { commonName: `rsa-pss-${testCase.hash}-root` },
				subject: { commonName: `rsa-pss-${testCase.hash}-leaf` },
				publicKey: leafKeys.publicKey,
				signerPrivateKey: rootKeys.privateKey,
				issuerCertificate: root.certificate.der,
			});
			const rsaPssPrivateKey = await importRsaPrivateKeyWithScheme(
				rootKeys.privateKey,
				testCase.hash,
				'pss',
			);
			const rsaPssLeafDer = await rewriteCertificateSignatureAsRsaPss(leaf.der, rsaPssPrivateKey, {
				hash: testCase.hash,
				mgfHash: testCase.hash,
				saltLength: testCase.saltLength,
				trailerField: 1,
			});

			expect(
				await verifyCertificateChain({
					leaf: rsaPssLeafDer,
					roots: [root.certificate.pem],
				}),
			).toMatchObject({ ok: true });
		}
	});

	it('returns typed errors for unsupported RSA-PSS certificate parameters', async () => {
		const rootKeys = await generateKeyPair({
			kind: 'rsa',
			modulusLength: 2048,
			hash: 'SHA-384',
		});
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'rsa-pss-unsupported-root' },
			keyPair: rootKeys,
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair({
			kind: 'rsa',
			modulusLength: 2048,
			hash: 'SHA-384',
		});
		const leaf = await createCertificate({
			issuer: { commonName: 'rsa-pss-unsupported-root' },
			subject: { commonName: 'rsa-pss-unsupported-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: rootKeys.privateKey,
			issuerCertificate: root.certificate.der,
		});
		const rsaPssPrivateKey = await importRsaPrivateKeyWithScheme(
			rootKeys.privateKey,
			'SHA-384',
			'pss',
		);
		const unsupportedLeafDer = await rewriteCertificateSignatureAsRsaPss(
			leaf.der,
			rsaPssPrivateKey,
			{
				hash: 'SHA-384',
				mgfHash: 'SHA-384',
				saltLength: 32,
				trailerField: 1,
			},
		);

		expect(
			await verifyCertificateChain({
				leaf: unsupportedLeafDer,
				roots: [root.certificate.pem],
			}),
		).toMatchObject({
			ok: false,
			code: 'unsupported_signature_algorithm_parameters',
			index: 0,
		});
	});

	it('fails closed for malformed RSA-PSS certificate parameters', async () => {
		const rootKeys = await generateKeyPair({
			kind: 'rsa',
			modulusLength: 2048,
			hash: 'SHA-256',
		});
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'rsa-pss-malformed-root' },
			keyPair: rootKeys,
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair({
			kind: 'rsa',
			modulusLength: 2048,
			hash: 'SHA-256',
		});
		const leaf = await createCertificate({
			issuer: { commonName: 'rsa-pss-malformed-root' },
			subject: { commonName: 'rsa-pss-malformed-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: rootKeys.privateKey,
			issuerCertificate: root.certificate.der,
		});
		const malformedLeafDer = replaceCertificateSignatureAlgorithm(
			leaf.der,
			sequence([objectIdentifier(OIDS.rsassaPss), tlv(0x30, Uint8Array.of(0x80))]),
		);

		const result = await verifyCertificateChain({
			leaf: malformedLeafDer,
			roots: [root.certificate.pem],
		});
		expect(result).toMatchObject({
			ok: false,
			code: 'malformed',
			index: 0,
			details: { actual: 'DER child exceeds parent length' },
		});
	});

	it('rejects chain with unrecognized critical extension', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'Critical Ext CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
				customExtensions: [
					{
						oid: '1.2.3.4.5.6.7.8.9',
						critical: true,
						value: new Uint8Array([0x05, 0x00]),
					},
				],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Critical Ext CA' },
			subject: { commonName: 'critical.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'critical.example' }],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [ca.certificate.pem],
		});
		expect(result.ok).toBe(false);
		if (!result.ok) {
			expect(result.code).toBe('unrecognized_critical_extension');
			expect(result.details?.actual).toBe('1.2.3.4.5.6.7.8.9');
			expect(result.details).not.toHaveProperty('unprocessedSubjectAltNameType');
		}
	});

	describe('subjectAltName criticality', () => {
		const dns = { type: 'dns', value: 'app.example.com' } as const;
		const upn = { type: 'upn', value: 'user@example.com' } as const;
		const registeredId = { type: 'registeredID', value: '1.2.3.4' } as const;

		async function issueLeaf(
			extensions: CertificateExtensionsInput,
			subject: { commonName?: string } = { commonName: dns.value },
		) {
			const ca = await createSelfSignedCertificate({
				subject: { commonName: 'SAN test CA' },
				extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign'] },
			});
			const { publicKey } = await generateKeyPair();
			const leaf = await createCertificate({
				issuerCertificate: ca.certificate.der,
				subject,
				publicKey,
				signerPrivateKey: ca.keyPair.privateKey,
				extensions,
			});
			const parsed = unwrap(parseCertificateDer(leaf.der));
			const san = findExtension(parsed.extensions, OIDS.subjectAltName);
			const chain = { leaf: leaf.der, roots: [ca.certificate.der] };
			return { parsed, san, chain };
		}

		const rejectedUpn = {
			ok: false,
			code: 'unrecognized_critical_extension',
			index: 0,
			details: { actual: OIDS.subjectAltName, unprocessedSubjectAltNameType: 'upn' },
		} as const;

		it.each([
			['DNS first', [dns, upn]],
			['UPN first', [upn, dns]],
		] as const)('rejects a critical UPN despite a matching DNS name (%s)', async (_, names) => {
			const { parsed, san, chain } = await issueLeaf({
				subjectAltNames: names,
				critical: { subjectAltNames: true },
			});
			expect(parsed.subject.values.commonName).toBe(dns.value);
			expect(parsed.subjectAltNames).toEqual(names);
			expect(san?.critical).toBe(true);
			expect(await verifyCertificateChain({ ...chain, serviceIdentity: dns })).toMatchObject(
				rejectedUpn,
			);
		});

		it.each([
			['critical', true],
			['non-critical', false],
		] as const)(
			'handles an unrecognized otherName beside a matching DNS name in a %s SAN',
			async (_, critical) => {
				const otherName = {
					type: 'otherName',
					typeId: '1.2.3.4',
					value: utf8String('opaque'),
				} as const;
				const { parsed, chain } = await issueLeaf({
					subjectAltNames: [dns, otherName],
					critical: { subjectAltNames: critical },
				});
				expect(parsed.subjectAltNames).toEqual([dns, otherName]);
				const result = await verifyCertificateChain({ ...chain, serviceIdentity: dns });
				if (!critical) {
					expect(result.ok).toBe(true);
					return;
				}
				expect(result).toMatchObject({
					ok: false,
					code: 'unrecognized_critical_extension',
					index: 0,
					details: { actual: OIDS.subjectAltName, unprocessedSubjectAltNameType: 'otherName' },
				});
			},
		);

		it('checks the DNS name alongside a UPN with the non-critical default', async () => {
			const { san, chain } = await issueLeaf({ subjectAltNames: [dns, upn] });
			expect(san?.critical).toBe(false);
			expect(await verifyCertificateChain({ ...chain, serviceIdentity: dns })).toMatchObject({
				ok: true,
			});
			const wrongName = await verifyCertificateChain({
				...chain,
				serviceIdentity: { type: 'dns', value: 'elsewhere.example.com' },
			});
			expect(wrongName).toMatchObject({ ok: false, code: 'subject_alt_name_mismatch' });
		});

		it('accepts a critical DNS name when every name can be processed', async () => {
			const { san, chain } = await issueLeaf({
				subjectAltNames: [dns],
				critical: { subjectAltNames: true },
			});
			expect(san?.critical).toBe(true);
			expect(await verifyCertificateChain({ ...chain, serviceIdentity: dns })).toMatchObject({
				ok: true,
			});
		});

		it('processes a registeredID in the critical SAN of an empty-subject leaf', async () => {
			const { san, chain } = await issueLeaf({ subjectAltNames: [registeredId] }, {});
			expect(san?.critical).toBe(true);
			expect(await verifyCertificateChain(chain)).toMatchObject({ ok: true });
		});

		it('reports a UPN when the empty subject requires a critical SAN', async () => {
			const { san, chain } = await issueLeaf({ subjectAltNames: [registeredId, upn] }, {});
			expect(san?.critical).toBe(true);
			expect(await verifyCertificateChain(chain)).toMatchObject(rejectedUpn);
		});

		it.each([
			['critical', true],
			['non-critical', false],
		] as const)('applies the same policy to %s raw UPN DER', async (_, critical) => {
			const value = sequence([upnOtherName(upn.value)]);
			const { parsed, chain } = await issueLeaf({
				customExtensions: [{ oid: OIDS.subjectAltName, critical, value }],
			});
			expect(parsed.subjectAltNames).toEqual([upn]);
			const result = await verifyCertificateChain(chain);
			expect(result).toMatchObject(critical ? rejectedUpn : { ok: true });
		});
	});

	it('rejects a critical SAN whose SRVName or SmtpUTF8Mailbox breaks its grammar', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'Critical OtherName CA' },
			extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign'] },
		});
		const leafKeys = await generateKeyPair();
		const otherName = (typeId: string, value: Uint8Array) =>
			tlv(0xa0, concatBytes([objectIdentifier(typeId), explicitContext(0, value)]));
		const srv = (value: string) =>
			otherName(OIDS.idOnDnsSrv, tlv(0x16, new TextEncoder().encode(value)));
		const mailbox = (value: string) => otherName(OIDS.idOnSmtpUtf8Mailbox, utf8String(value));
		const verifyCriticalSan = async (name: Uint8Array) => {
			const leaf = await createCertificateWithRawExtensions({
				issuer: { commonName: 'Critical OtherName CA' },
				subject: { commonName: 'critical-other-name.example' },
				publicKey: leafKeys.publicKey,
				signerPrivateKey: ca.keyPair.privateKey,
				issuerCertificate: ca.certificate.der,
				extensions: {
					keyUsage: ['digitalSignature'],
					customExtensions: [{ oid: OIDS.subjectAltName, critical: true, value: sequence([name]) }],
				},
			});
			return verifyCertificateChain({ leaf: leaf.pem, roots: [ca.certificate.pem] });
		};

		for (const name of [srv('_mail.example.com'), mailbox('\u{fc}ser@example.com')]) {
			expect(await verifyCriticalSan(name)).toMatchObject({ ok: true });
		}
		for (const [type, name] of [
			['srv', srv('not-a-srv')],
			['srv', srv('_mail.-example.com')],
			['smtpUtf8Mailbox', mailbox('user@example.com')],
			['smtpUtf8Mailbox', mailbox('\u{fc}ser@-example.com')],
			['smtpUtf8Mailbox', mailbox('\u{fc}ser')],
			['smtpUtf8Mailbox', mailbox('\u{feff}\u{fc}ser@example.com')],
		] as const) {
			expect(await verifyCriticalSan(name)).toMatchObject({
				ok: false,
				code: 'unrecognized_critical_extension',
				details: { actual: OIDS.subjectAltName, unprocessedSubjectAltNameType: type },
			});
		}
	});

	it('rejects a malformed critical directoryName SAN before applying name constraints', async () => {
		const excludedName = buildDirectoryNameDerHex([
			[{ oid: OIDS.organizationName, value: 'Blocked Org', encoding: 'utf8' }],
		]);
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'Malformed DirectoryName SAN CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
				nameConstraints: {
					excludedSubtrees: [{ base: { type: 'directoryName', derHex: excludedName } }],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificateWithRawExtensions({
			issuer: { commonName: 'Malformed DirectoryName SAN CA' },
			subject: { organization: 'Blocked Org', commonName: 'malformed-directory-name.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				customExtensions: [
					{
						oid: OIDS.subjectAltName,
						critical: true,
						value: sequence([tlv(0xa4, nullValue())]),
					},
				],
			},
		});

		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [ca.certificate.pem],
		});
		expect(result).toMatchObject({
			ok: false,
			code: 'malformed',
			index: 0,
			details: { actual: 'directoryName must wrap a Name SEQUENCE' },
		});
	});

	it('allows chain with non-critical unknown extension', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'NonCritical Ext CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
				customExtensions: [
					{
						oid: '1.2.3.4.5.6.7.8.9',
						critical: false,
						value: new Uint8Array([0x05, 0x00]),
					},
				],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'NonCritical Ext CA' },
			subject: { commonName: 'noncritical.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'noncritical.example' }],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [ca.certificate.pem],
		});
		expect(result.ok).toBe(true);
	});

	it('allows a chain with a critical issuerAltName (RFC 5280 §4.2.1.7)', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'Critical IAN CA' },
			extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign'] },
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Critical IAN CA' },
			subject: { commonName: 'critical-ian.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'critical-ian.example' }],
				customExtensions: [
					{
						oid: OIDS.issuerAltName,
						critical: true,
						value: sequence([encodeSubjectAltName({ type: 'dns', value: 'Critical IAN CA' })]),
					},
				],
			},
		});
		const parsed = unwrap(parseCertificatePem(leaf.pem));
		expect(parsed.issuerAltNames).toEqual([{ type: 'dns', value: 'Critical IAN CA' }]);
		expect(
			await verifyCertificateChain({ leaf: leaf.pem, roots: [ca.certificate.pem] }),
		).toMatchObject({ ok: true });
	});

	it('checks EKU separately from chain validation', async () => {
		const chain = await issueChain();
		const verifyResult = await verifyCertificateChain({
			leaf: chain.leaf.pem,
			intermediates: [chain.intermediate.pem],
			roots: [chain.root.certificate.pem],
		});
		expect(verifyResult.ok).toBe(true);
		if (!verifyResult.ok) return;
		// Leaf has serverAuth EKU
		const serverAuth = checkExtendedKeyUsage(verifyResult.value.chain, 'serverAuth');
		expect(serverAuth.ok).toBe(true);
		// Leaf does not have codeSigning EKU
		const codeSigning = checkExtendedKeyUsage(verifyResult.value.chain, 'codeSigning');
		expect(codeSigning.ok).toBe(false);
		if (!codeSigning.ok) {
			expect(codeSigning.code).toBe('leaf_eku_missing');
		}
	});

	it('validates chain using trust anchors instead of root certificates', async () => {
		const chain = await issueChain();
		const rootParsed = unwrap(parseCertificatePem(chain.root.certificate.pem));
		const anchor = trustAnchorFromCertificate(rootParsed);
		// Verify with trust anchor (no root cert needed in pool)
		const result = await verifyCertificateChain({
			leaf: chain.leaf.pem,
			intermediates: [chain.intermediate.pem],
			roots: [],
			trustAnchors: [anchor],
		});
		expect(result.ok).toBe(true);
		if (!result.ok) return;
		// Chain terminates at the intermediate (anchor verifies intermediate's signature)
		expect(result.value.root.subject.values.commonName).toBe('Verify Intermediate CA');
		expect(result.value.chain).toHaveLength(2); // leaf + intermediate
	});

	it('processes the terminal CA policies under a bare trust anchor', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Bare Anchor Root' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const topKeys = await generateKeyPair();
		const topCa = await createCertificate({
			issuer: { commonName: 'Bare Anchor Root' },
			subject: { commonName: 'Bare Anchor Top CA' },
			publicKey: topKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Bare Anchor Top CA' },
			subject: { commonName: 'bare-anchor-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: topKeys.privateKey,
			issuerCertificate: topCa.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				certificatePolicies: [{ policyIdentifier: '1.2.3.4' }],
			},
		});
		const anchor = trustAnchorFromCertificate(unwrap(parseCertificatePem(root.certificate.pem)));

		// The bare anchor verifies topCa, so the path is [leaf, topCa]. topCa carries
		// no certificatePolicies, which nulls the policy tree, so the requested policy
		// 1.2.3.4 cannot survive processing of topCa.
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			intermediates: [topCa.pem],
			roots: [],
			trustAnchors: [anchor],
			initialPolicySet: ['1.2.3.4'],
		});
		expect(result.ok).toBe(false);
		if (result.ok) {
			throw new Error('expected policy validation to fail');
		}
		expect(result.code).toBe('initial_policy_set_not_satisfied');
	});

	it('does not treat a canonical-key bucket as trust-anchor DN equality', async () => {
		// A private-use code point is prohibited during preparation, so a DN that
		// carries one does not equal even itself, yet it still yields a stable
		// canonical-key bucket. A bare anchor sharing that bucket must not anchor a
		// certificate on the bucket alone; the semantic DN comparison must run.
		const privateUse = String.fromCodePoint(0xe000);
		const anchor = await createSelfSignedCertificate({
			subject: { organization: `Acme${privateUse}`, commonName: 'Collision Anchor' },
			extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign'] },
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { organization: `Acme${privateUse}`, commonName: 'Collision Anchor' },
			subject: { commonName: 'collision-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: anchor.keyPair.privateKey,
			issuerCertificate: anchor.certificate.der,
			extensions: { keyUsage: ['digitalSignature'] },
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [],
			trustAnchors: [
				trustAnchorFromCertificate(unwrap(parseCertificatePem(anchor.certificate.pem))),
			],
		});
		expect(result.ok).toBe(false);
		if (!result.ok) {
			expect(result.code).toBe('no_trusted_root');
		}
	});

	it('rejects chain when trust anchor has wrong key', async () => {
		const chain = await issueChain();
		const rootParsed = unwrap(parseCertificatePem(chain.root.certificate.pem));
		const otherCa = await createSelfSignedCertificate({
			subject: { commonName: 'Verify Root CA' }, // same name, different key
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		const otherParsed = unwrap(parseCertificatePem(otherCa.certificate.pem));
		const wrongAnchor = {
			subject: rootParsed.subject,
			subjectPublicKeyInfoDer: otherParsed.subjectPublicKeyInfoDer,
			publicKeyAlgorithmOid: otherParsed.publicKeyAlgorithmOid,
			...(otherParsed.publicKeyParametersOid === undefined
				? {}
				: { publicKeyParametersOid: otherParsed.publicKeyParametersOid }),
			...(rootParsed.subjectKeyIdentifier === undefined
				? {}
				: { subjectKeyIdentifier: rootParsed.subjectKeyIdentifier }),
		};
		const result = await verifyCertificateChain({
			leaf: chain.leaf.pem,
			intermediates: [chain.intermediate.pem],
			roots: [],
			trustAnchors: [wrongAnchor],
		});
		expect(result.ok).toBe(false);
		if (!result.ok) {
			expect(result.code).toBe('signature_invalid');
		}
	});

	it('reports unsupported RSA-PSS params at the intermediate when using trust anchors', async () => {
		const rootKeys = await generateKeyPair({
			kind: 'rsa',
			modulusLength: 2048,
			hash: 'SHA-384',
		});
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'rsa-pss-anchor-root' },
			keyPair: rootKeys,
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const intermediateKeys = await generateKeyPair({
			kind: 'rsa',
			modulusLength: 2048,
			hash: 'SHA-384',
		});
		const intermediate = await createCertificate({
			issuer: { commonName: 'rsa-pss-anchor-root' },
			subject: { commonName: 'rsa-pss-anchor-intermediate' },
			publicKey: intermediateKeys.publicKey,
			signerPrivateKey: rootKeys.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair({
			kind: 'rsa',
			modulusLength: 2048,
			hash: 'SHA-384',
		});
		const leaf = await createCertificate({
			issuer: { commonName: 'rsa-pss-anchor-intermediate' },
			subject: { commonName: 'rsa-pss-anchor-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: intermediateKeys.privateKey,
			issuerCertificate: intermediate.der,
		});
		const rsaPssPrivateKey = await importRsaPrivateKeyWithScheme(
			rootKeys.privateKey,
			'SHA-384',
			'pss',
		);
		const unsupportedIntermediateDer = await rewriteCertificateSignatureAsRsaPss(
			intermediate.der,
			rsaPssPrivateKey,
			{
				hash: 'SHA-384',
				mgfHash: 'SHA-384',
				saltLength: 32,
				trailerField: 1,
			},
		);

		expect(
			await verifyCertificateChain({
				leaf: leaf.pem,
				intermediates: [unsupportedIntermediateDer],
				roots: [],
				trustAnchors: [
					trustAnchorFromCertificate(unwrap(parseCertificatePem(root.certificate.pem))),
				],
			}),
		).toMatchObject({
			ok: false,
			code: 'unsupported_signature_algorithm_parameters',
			index: 1,
		});
	});

	// -----------------------------------------------------------------------
	// Name constraints
	// -----------------------------------------------------------------------

	it('permits a leaf DNS SAN within CA permitted DNS subtree', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC Root CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'dns', value: 'example.com' } }],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'NC Root CA' },
			subject: { commonName: 'allowed.example.com' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'allowed.example.com' }],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(true);
	});

	it('rejects a leaf DNS SAN outside CA permitted DNS subtree', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC Root CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'dns', value: 'example.com' } }],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'NC Root CA' },
			subject: { commonName: 'evil.notexample.com' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'evil.notexample.com' }],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(false);
		if (!result.ok) {
			expect(result.code).toBe('name_constraints_violated');
		}
	});

	it('rejects a leaf DNS SAN matching excluded DNS subtree', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC Root CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					excludedSubtrees: [{ base: { type: 'dns', value: 'forbidden.example.com' } }],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'NC Root CA' },
			subject: { commonName: 'host.forbidden.example.com' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'host.forbidden.example.com' }],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(false);
		if (!result.ok) {
			expect(result.code).toBe('name_constraints_violated');
		}
	});

	it('enforces name constraints from intermediate CA, not just root', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC Root CA' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const intermediateKeys = await generateKeyPair();
		const intermediate = await createCertificate({
			issuer: { commonName: 'NC Root CA' },
			subject: { commonName: 'NC Intermediate CA' },
			publicKey: intermediateKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'dns', value: 'narrow.example.com' } }],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'NC Intermediate CA' },
			subject: { commonName: 'host.narrow.example.com' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: intermediateKeys.privateKey,
			issuerCertificate: intermediate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'host.narrow.example.com' }],
			},
		});
		const okResult = await verifyCertificateChain({
			leaf: leaf.pem,
			intermediates: [intermediate.pem],
			roots: [root.certificate.pem],
		});
		expect(okResult.ok).toBe(true);

		// Same intermediate, but leaf outside the permitted subtree
		const badLeafKeys = await generateKeyPair();
		const badLeaf = await createCertificate({
			issuer: { commonName: 'NC Intermediate CA' },
			subject: { commonName: 'other.example.com' },
			publicKey: badLeafKeys.publicKey,
			signerPrivateKey: intermediateKeys.privateKey,
			issuerCertificate: intermediate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'other.example.com' }],
			},
		});
		const failResult = await verifyCertificateChain({
			leaf: badLeaf.pem,
			intermediates: [intermediate.pem],
			roots: [root.certificate.pem],
		});
		expect(failResult.ok).toBe(false);
		if (!failResult.ok) {
			expect(failResult.code).toBe('name_constraints_violated');
		}
	});

	it('permits leaf IP SAN within CA permitted IP subnet', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC IP Root CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [
						{
							base: {
								type: 'ip',
								addressBytes: Uint8Array.of(10, 0, 0, 0),
								maskBytes: Uint8Array.of(255, 0, 0, 0),
							},
						},
					],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'NC IP Root CA' },
			subject: { commonName: 'ip-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'ip', value: '10.1.2.3' }],
			},
		});
		const okResult = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
		});
		expect(okResult.ok).toBe(true);

		// IP outside subnet
		const badKeys = await generateKeyPair();
		const badLeaf = await createCertificate({
			issuer: { commonName: 'NC IP Root CA' },
			subject: { commonName: 'ip-leaf-bad' },
			publicKey: badKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'ip', value: '192.168.1.1' }],
			},
		});
		const failResult = await verifyCertificateChain({
			leaf: badLeaf.pem,
			roots: [root.certificate.pem],
		});
		expect(failResult.ok).toBe(false);
		if (!failResult.ok) {
			expect(failResult.code).toBe('name_constraints_violated');
		}
	});

	it('permits email SAN within CA permitted email domain', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC Email Root CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'email', value: 'example.com' } }],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'NC Email Root CA' },
			subject: { commonName: 'email-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'email', value: 'user@example.com' }],
			},
		});
		const okResult = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
		});
		expect(okResult.ok).toBe(true);

		// Email outside domain
		const badKeys = await generateKeyPair();
		const badLeaf = await createCertificate({
			issuer: { commonName: 'NC Email Root CA' },
			subject: { commonName: 'email-leaf-bad' },
			publicKey: badKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'email', value: 'user@otherdomain.com' }],
			},
		});
		const failResult = await verifyCertificateChain({
			leaf: badLeaf.pem,
			roots: [root.certificate.pem],
		});
		expect(failResult.ok).toBe(false);
		if (!failResult.ok) {
			expect(failResult.code).toBe('name_constraints_violated');
		}
	});

	it('parses and round-trips nameConstraints extension', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC Parse Test CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [
						{ base: { type: 'dns', value: 'example.com' } },
						{ base: { type: 'email', value: '.example.org' } },
					],
					excludedSubtrees: [{ base: { type: 'dns', value: 'bad.example.com' } }],
				},
			},
		});
		const parsed = unwrap(parseCertificatePem(root.certificate.pem));
		expect(parsed.nameConstraints).toBeDefined();
		expect(parsed.nameConstraints?.permittedSubtrees).toHaveLength(2);
		expect(parsed.nameConstraints?.excludedSubtrees).toHaveLength(1);
		const permitted = parsed.nameConstraints?.permittedSubtrees;
		expect(permitted?.[0]?.base).toEqual({
			type: 'dns',
			value: 'example.com',
		});
		expect(permitted?.[1]?.base).toEqual({
			type: 'email',
			value: '.example.org',
		});
		const excluded = parsed.nameConstraints?.excludedSubtrees;
		expect(excluded?.[0]?.base).toEqual({
			type: 'dns',
			value: 'bad.example.com',
		});
	});

	it('does not apply name constraints to self-issued intermediates', async () => {
		// A self-issued certificate should NOT be checked against name
		// constraints, per RFC 5280 §6.1.3(b).
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC Self-Issued Root' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'dns', value: 'example.com' } }],
				},
			},
		});
		// Self-issued intermediate: issuer == subject, yet CN is not
		// in the permitted DNS subtree. Should still pass because
		// self-issued certs are exempt from name constraint checking.
		const intermediateKeys = await generateKeyPair();
		const intermediate = await createCertificate({
			issuer: { commonName: 'NC Self-Issued Root' },
			subject: { commonName: 'NC Self-Issued Root' },
			publicKey: intermediateKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'NC Self-Issued Root' },
			subject: { commonName: 'ok.example.com' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: intermediateKeys.privateKey,
			issuerCertificate: intermediate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'ok.example.com' }],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			intermediates: [intermediate.pem],
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(true);
	});

	it('does not apply initial name constraints to self-issued intermediates', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Initial NC Self-Issued Root' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const intermediateKeys = await generateKeyPair();
		const intermediate = await createCertificate({
			issuer: { commonName: 'Initial NC Self-Issued Root' },
			subject: { commonName: 'Initial NC Self-Issued Root' },
			publicKey: intermediateKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
				subjectAltNames: [{ type: 'dns', value: 'outside.example.org' }],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Initial NC Self-Issued Root' },
			subject: { commonName: 'ok.example.com' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: intermediateKeys.privateKey,
			issuerCertificate: intermediate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'ok.example.com' }],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			intermediates: [intermediate.pem],
			roots: [root.certificate.pem],
			nameConstraints: {
				permittedSubtrees: [{ base: { type: 'dns', value: 'example.com' } }],
			},
		});
		expect(result.ok).toBe(true);
	});

	it('merges flat and nested caller-supplied initial name constraints', async () => {
		const chain = await issueChain();
		const result = await verifyCertificateChain({
			leaf: chain.leaf.pem,
			intermediates: [chain.intermediate.pem],
			roots: [chain.root.certificate.pem],
			excludedSubtrees: [{ base: { type: 'dns', value: 'verify.example' } }],
			nameConstraints: {
				permittedSubtrees: [{ base: { type: 'dns', value: 'example.com' } }],
			},
		});
		expect(result.ok).toBe(false);
		if (!result.ok) {
			expect(result.code).toBe('name_constraints_violated');
		}
	});

	it('applies name constraints to self-issued leaf certificate', async () => {
		// RFC 5280 §4.2.1.10: self-issued certs are exempt UNLESS they
		// are the final (leaf) certificate in the path.
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC Self-Issued Leaf Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'dns', value: 'example.com' } }],
				},
			},
		});
		// Self-issued leaf: issuer == subject, with a DNS SAN outside
		// the permitted subtree. Must be rejected because it's the leaf.
		const leafKeys = await generateKeyPair();
		const selfIssuedLeaf = await createCertificate({
			issuer: { commonName: 'NC Self-Issued Leaf Root' },
			subject: { commonName: 'NC Self-Issued Leaf Root' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'evil.org' }],
			},
		});
		const result = await verifyCertificateChain({
			leaf: selfIssuedLeaf.pem,
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(false);
		if (!result.ok) {
			expect(result.code).toBe('name_constraints_violated');
		}
	});

	it('rejects URI SAN subdomain when constraint has no leading period', async () => {
		// RFC 5280 §4.2.1.10: for URIs, a constraint without a leading
		// period specifies a host (exact match only), not a domain.
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC URI Exact Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'uri', value: 'example.com' } }],
				},
			},
		});
		// Exact match — should pass.
		const okKeys = await generateKeyPair();
		const okLeaf = await createCertificate({
			issuer: { commonName: 'NC URI Exact Root' },
			subject: { commonName: 'uri-exact-ok' },
			publicKey: okKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'uri', value: 'https://example.com/path' }],
			},
		});
		const okResult = await verifyCertificateChain({
			leaf: okLeaf.pem,
			roots: [root.certificate.pem],
		});
		expect(okResult.ok).toBe(true);

		// Subdomain — should fail (no subdomain expansion for URI).
		const badKeys = await generateKeyPair();
		const badLeaf = await createCertificate({
			issuer: { commonName: 'NC URI Exact Root' },
			subject: { commonName: 'uri-sub-bad' },
			publicKey: badKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'uri', value: 'https://sub.example.com/path' }],
			},
		});
		const badResult = await verifyCertificateChain({
			leaf: badLeaf.pem,
			roots: [root.certificate.pem],
		});
		expect(badResult.ok).toBe(false);
		if (!badResult.ok) {
			expect(badResult.code).toBe('name_constraints_violated');
		}
	});

	it('rejects leaf subject DN violating directoryName name constraints', async () => {
		// First create a reference cert to get the derHex for the DN
		const refCert = await createSelfSignedCertificate({
			subject: { commonName: 'NC DN Root CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const rootDnHex = unwrap(parseCertificatePem(refCert.certificate.pem)).subject.derHex;

		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC DN Root CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [
						{
							base: {
								type: 'directoryName',
								derHex: rootDnHex,
							},
						},
					],
				},
			},
		});
		// Leaf has a different subject DN — should violate directoryName constraint
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'NC DN Root CA' },
			subject: { commonName: 'other-org.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'test.example.com' }],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(false);
		if (!result.ok) {
			expect(result.code).toBe('name_constraints_violated');
		}
	});

	it('rejects leaf with directoryName SAN violating name constraints', async () => {
		const refCert = await createSelfSignedCertificate({
			subject: { commonName: 'NC DN SAN Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		const rootDnHex = unwrap(parseCertificatePem(refCert.certificate.pem)).subject.derHex;

		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC DN SAN Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [
						{
							base: {
								type: 'directoryName',
								derHex: rootDnHex,
							},
						},
					],
				},
			},
		});
		// Leaf with directoryName SAN that doesn't match
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'NC DN SAN Root' },
			subject: { commonName: 'NC DN SAN Root' }, // subject matches
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [
					{
						type: 'directoryName',
						derHex: '300e310c300a06035504031303466f6f', // CN=Foo
					},
				],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(false);
		if (!result.ok) {
			expect(result.code).toBe('name_constraints_violated');
		}
	});

	it('rejects email SAN with exact-address constraint mismatch', async () => {
		// A pre-RFC 9549 "user@example.com" constraint matches only that exact address
		const root = await createSelfSignedCertificateWithRawExtensions({
			subject: { commonName: 'NC Email Exact Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				customExtensions: [
					{
						oid: OIDS.nameConstraints,
						value: legacyMailboxNameConstraints('permitted', 'user@example.com'),
						critical: true,
					},
				],
			},
		});
		// Exact match passes
		const okKeys = await generateKeyPair();
		const okLeaf = await createCertificate({
			issuer: { commonName: 'NC Email Exact Root' },
			subject: { commonName: 'email-exact-ok' },
			publicKey: okKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'email', value: 'user@example.com' }],
			},
		});
		expect(
			await verifyCertificateChain({
				leaf: okLeaf.pem,
				roots: [root.certificate.pem],
			}),
		).toMatchObject({ ok: true });

		// Different address fails
		const badKeys = await generateKeyPair();
		const badLeaf = await createCertificate({
			issuer: { commonName: 'NC Email Exact Root' },
			subject: { commonName: 'email-exact-bad' },
			publicKey: badKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'email', value: 'other@example.com' }],
			},
		});
		expect(
			await verifyCertificateChain({
				leaf: badLeaf.pem,
				roots: [root.certificate.pem],
			}),
		).toMatchObject({ ok: false, code: 'name_constraints_violated' });
	});

	it('rejects email SAN with subdomain constraint mismatch', async () => {
		// ".example.com" matches email @sub.example.com but not @example.com
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC Email Sub Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'email', value: '.example.com' } }],
				},
			},
		});
		// Subdomain match passes
		const okKeys = await generateKeyPair();
		const okLeaf = await createCertificate({
			issuer: { commonName: 'NC Email Sub Root' },
			subject: { commonName: 'email-sub-ok' },
			publicKey: okKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'email', value: 'user@sub.example.com' }],
			},
		});
		expect(
			await verifyCertificateChain({
				leaf: okLeaf.pem,
				roots: [root.certificate.pem],
			}),
		).toMatchObject({ ok: true });

		// Direct domain fails (no subdomain)
		const badKeys = await generateKeyPair();
		const badLeaf = await createCertificate({
			issuer: { commonName: 'NC Email Sub Root' },
			subject: { commonName: 'email-sub-bad' },
			publicKey: badKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'email', value: 'user@example.com' }],
			},
		});
		expect(
			await verifyCertificateChain({
				leaf: badLeaf.pem,
				roots: [root.certificate.pem],
			}),
		).toMatchObject({ ok: false, code: 'name_constraints_violated' });
	});

	it('permits DNS name constraint with empty constraint value (matches all)', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC Empty DNS Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'dns', value: '' } }],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'NC Empty DNS Root' },
			subject: { commonName: 'anything.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'anything.example' }],
			},
		});
		expect(
			await verifyCertificateChain({
				leaf: leaf.pem,
				roots: [root.certificate.pem],
			}),
		).toMatchObject({ ok: true });
	});

	it('permits DNS name starting with dot constraint (subdomain only)', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC Dot DNS Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'dns', value: '.example.com' } }],
				},
			},
		});
		// Subdomain passes
		const okKeys = await generateKeyPair();
		const okLeaf = await createCertificate({
			issuer: { commonName: 'NC Dot DNS Root' },
			subject: { commonName: 'sub-dot-dns' },
			publicKey: okKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'sub.example.com' }],
			},
		});
		expect(
			await verifyCertificateChain({
				leaf: okLeaf.pem,
				roots: [root.certificate.pem],
			}),
		).toMatchObject({ ok: true });
	});

	it('handles IPv6 name constraints on leaf SAN', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC IPv6 Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [
						{
							// biome-ignore format: fuck you
							base: {
								type: 'ip',
								addressBytes: Uint8Array.of(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
								maskBytes: Uint8Array.of(0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
							},
						},
					],
				},
			},
		});
		// IPv6 within subnet passes
		const okKeys = await generateKeyPair();
		const okLeaf = await createCertificate({
			issuer: { commonName: 'NC IPv6 Root' },
			subject: { commonName: 'ipv6-ok' },
			publicKey: okKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'ip', value: '2001:db8::1' }],
			},
		});
		expect(
			await verifyCertificateChain({
				leaf: okLeaf.pem,
				roots: [root.certificate.pem],
			}),
		).toMatchObject({ ok: true });

		// IPv6 outside subnet fails
		const badKeys = await generateKeyPair();
		const badLeaf = await createCertificate({
			issuer: { commonName: 'NC IPv6 Root' },
			subject: { commonName: 'ipv6-bad' },
			publicKey: badKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'ip', value: 'fe80::1' }],
			},
		});
		expect(
			await verifyCertificateChain({
				leaf: badLeaf.pem,
				roots: [root.certificate.pem],
			}),
		).toMatchObject({ ok: false, code: 'name_constraints_violated' });
	});

	it('handles URI SAN with no scheme as constraint violation', async () => {
		// A URI without "://" can't extract host → fails constraint
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC URI No Scheme Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'uri', value: 'example.com' } }],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'NC URI No Scheme Root' },
			subject: { commonName: 'uri-no-scheme' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'uri', value: 'mailto:user@example.com' }],
			},
		});
		// mailto: doesn't have "://", so host extraction returns undefined → doesn't match
		expect(
			await verifyCertificateChain({
				leaf: leaf.pem,
				roots: [root.certificate.pem],
			}),
		).toMatchObject({ ok: false, code: 'name_constraints_violated' });
	});

	it('handles URI with empty constraint (matches all hosts)', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC URI Empty Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'uri', value: '' } }],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'NC URI Empty Root' },
			subject: { commonName: 'uri-empty-ok' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'uri', value: 'https://anything.example.com/path' }],
			},
		});
		expect(
			await verifyCertificateChain({
				leaf: leaf.pem,
				roots: [root.certificate.pem],
			}),
		).toMatchObject({ ok: true });
	});

	it('handles URI with userinfo in host extraction', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC URI UserInfo Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'uri', value: 'example.com' } }],
				},
			},
		});
		// URI with userinfo@host
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'NC URI UserInfo Root' },
			subject: { commonName: 'uri-userinfo' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'uri', value: 'https://user@example.com/path' }],
			},
		});
		expect(
			await verifyCertificateChain({
				leaf: leaf.pem,
				roots: [root.certificate.pem],
			}),
		).toMatchObject({ ok: true });
	});

	it('handles URI with port in host extraction', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC URI Port Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'uri', value: 'example.com' } }],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'NC URI Port Root' },
			subject: { commonName: 'uri-port' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'uri', value: 'https://example.com:8443' }],
			},
		});
		expect(
			await verifyCertificateChain({
				leaf: leaf.pem,
				roots: [root.certificate.pem],
			}),
		).toMatchObject({ ok: true });
	});

	it('rejects GeneralSubtree with maximum field during parsing', () => {
		// RFC 5280 §4.2.1.10: maximum MUST be absent in this profile.
		// Build nameConstraints extension value DER with maximum present:
		//   SEQUENCE { [0] { SEQUENCE { [2]"example.com", [1]INTEGER 5 } } }
		const dnsName = tlv(0x82, new TextEncoder().encode('example.com'));
		const maximum = tlv(0x81, Uint8Array.of(5));
		const subtree = sequence([dnsName, maximum]);
		const permitted = tlv(0xa0, subtree);
		const ncValue = sequence([permitted]);
		expect(() => parseNameConstraints(ncValue)).toThrow(/maximum/i);
	});

	it('rejects GeneralSubtree with non-zero minimum during parsing', () => {
		// RFC 5280 §4.2.1.10: minimum MUST be zero.
		const dnsName = tlv(0x82, new TextEncoder().encode('example.com'));
		const minimum = tlv(0x80, Uint8Array.of(3)); // minimum = 3 (non-zero)
		const subtree = sequence([dnsName, minimum]);
		const permitted = tlv(0xa0, subtree);
		const ncValue = sequence([permitted]);
		expect(() => parseNameConstraints(ncValue)).toThrow(/minimum/i);
	});

	it('preserves unsupported name constraint forms during parsing', () => {
		const parsed = parseNameConstraints(buildUnsupportedOtherNameConstraintsDer());
		expect(parsed.permittedSubtrees).toHaveLength(1);
		expect(parsed.permittedSubtrees?.[0]?.base).toEqual({
			type: 'otherName',
			typeId: UPN_TYPE_ID,
			value: utf8String('example.com'),
		});
	});

	describe('unsupported name constraint forms (RFC 5280 §4.2.1.10)', () => {
		/** Builds a permittedSubtrees NameConstraints DER from raw GeneralName subtrees. */
		function buildRawConstraintDer(...generalNames: readonly Uint8Array[]): Uint8Array {
			const subtrees = generalNames.map((name) => sequence([name]));
			return sequence([tlv(0xa0, Uint8Array.from(subtrees.flatMap((subtree) => [...subtree])))]);
		}

		/** Root CA whose nameConstraints extension is supplied as raw DER. */
		// RFC 5280 §4.2.1.10 requires a critical nameConstraints, so the non-critical
		// tolerance fixture splices the extension into the signed certificate.
		function createConstrainedRoot(constraintDer: Uint8Array, critical: boolean) {
			return createSelfSignedCertificateWithRawExtensions({
				subject: { commonName: 'Unsupported NC Root' },
				extensions: {
					basicConstraints: { ca: true },
					keyUsage: ['keyCertSign', 'cRLSign'],
					customExtensions: [{ oid: OIDS.nameConstraints, value: constraintDer, critical }],
				},
			});
		}

		async function issueLeaf(
			root: Awaited<ReturnType<typeof createSelfSignedCertificate>>,
			subjectAltNames: NonNullable<
				Parameters<typeof createCertificate>[0]['extensions']
			>['subjectAltNames'],
		) {
			const leafKeys = await generateKeyPair();
			return createCertificate({
				issuer: { commonName: 'Unsupported NC Root' },
				subject: { commonName: 'unsupported-nc.example' },
				publicKey: leafKeys.publicKey,
				signerPrivateKey: root.keyPair.privateKey,
				issuerCertificate: root.certificate.der,
				extensions: {
					keyUsage: ['digitalSignature'],
					...(subjectAltNames !== undefined ? { subjectAltNames } : {}),
				},
			});
		}

		const upnSan = { type: 'upn', value: 'u@example.com' } as const;
		const krb5San = {
			type: 'krb5PrincipalName',
			realm: 'EXAMPLE.COM',
			nameType: 1,
			nameString: ['u'],
		} as const;

		it('accepts a chain when the constrained form never appears', async () => {
			// RFC 5280 §4.2.1.10: "If no name of the type is in the
			// certificate, the certificate is acceptable."
			const root = await createConstrainedRoot(buildUnsupportedOtherNameConstraintsDer(), true);
			const leaf = await issueLeaf(root, [{ type: 'dns', value: 'unsupported-nc.example' }]);
			const result = await verifyCertificateChain({
				leaf: leaf.pem,
				roots: [root.certificate.pem],
			});
			expect(result.ok).toBe(true);
		});

		it('fails closed when a critical UPN constraint meets a UPN SAN', async () => {
			const root = await createConstrainedRoot(buildUnsupportedOtherNameConstraintsDer(), true);
			const leaf = await issueLeaf(root, [upnSan]);
			const result = await verifyCertificateChain({
				leaf: leaf.pem,
				roots: [root.certificate.pem],
			});
			expect(result.ok).toBe(false);
			if (!result.ok) {
				expect(result.error.code).toBe('unsupported_name_constraints');
				expect(result.error.details?.actual).toBe(`otherName ${UPN_TYPE_ID}`);
			}
		});

		it('keeps a UPN constraint from rejecting an SRV-ID or SmtpUTF8Mailbox SAN', async () => {
			// X.509 §9.4.2.2 makes each otherName type-id its own name form.
			const root = await createConstrainedRoot(buildUnsupportedOtherNameConstraintsDer(), true);
			const leaf = await issueLeaf(root, [
				{ type: 'srv', value: '_imaps.unsupported-nc.example' },
				{ type: 'smtpUtf8Mailbox', value: '用户@unsupported-nc.example' },
				krb5San,
			]);
			const result = await verifyCertificateChain({
				leaf: leaf.pem,
				roots: [root.certificate.pem],
			});
			expect(result.ok).toBe(true);
		});

		it('fails closed when a critical KRB5PrincipalName constraint meets a KRB5PrincipalName SAN', async () => {
			const root = await createConstrainedRoot(
				buildRawConstraintDer(encodeSubjectAltName({ ...krb5San, nameString: ['v'] })),
				true,
			);
			const leaf = await issueLeaf(root, [upnSan, krb5San]);
			const result = await verifyCertificateChain({
				leaf: leaf.pem,
				roots: [root.certificate.pem],
			});
			expect(result).toMatchObject({
				ok: false,
				code: 'unsupported_name_constraints',
				details: { actual: `otherName ${OIDS.idPkinitSan}` },
			});
		});

		it('fails closed on a UPN SAN beside an acceptable SRV-ID SAN', async () => {
			const root = await createConstrainedRoot(buildUnsupportedOtherNameConstraintsDer(), true);
			const leaf = await issueLeaf(root, [
				{ type: 'srv', value: '_imaps.unsupported-nc.example' },
				upnSan,
			]);
			const result = await verifyCertificateChain({
				leaf: leaf.pem,
				roots: [root.certificate.pem],
			});
			expect(result.ok).toBe(false);
			if (!result.ok) {
				expect(result.error.code).toBe('unsupported_name_constraints');
			}
		});

		it('fails closed when a critical SmtpUTF8Mailbox otherName constraint meets that SAN', async () => {
			// RFC 9598 §6 carries mailbox constraints as rfc822Name, so an otherName base is unprocessable.
			const constraintDer = buildRawConstraintDer(
				tlv(
					0xa0,
					concatBytes([
						objectIdentifier(OIDS.idOnSmtpUtf8Mailbox),
						tlv(0xa0, utf8String('用户@example.com')),
					]),
				),
			);
			const root = await createConstrainedRoot(constraintDer, true);
			const leaf = await issueLeaf(root, [
				{ type: 'smtpUtf8Mailbox', value: '用户@unsupported-nc.example' },
			]);
			const result = await verifyCertificateChain({
				leaf: leaf.pem,
				roots: [root.certificate.pem],
			});
			expect(result.ok).toBe(false);
			if (!result.ok) {
				expect(result.error.code).toBe('unsupported_name_constraints');
			}
		});

		it('keeps rfc822Name constraints on a SmtpUTF8Mailbox beside an unrelated UPN constraint', async () => {
			const constraintDer = buildRawConstraintDer(
				tlv(0x81, new TextEncoder().encode('example.com')),
				upnOtherName('example.com'),
			);
			const root = await createConstrainedRoot(constraintDer, true);
			const leaf = await issueLeaf(root, [
				{ type: 'smtpUtf8Mailbox', value: '用户@unsupported-nc.example' },
			]);
			const result = await verifyCertificateChain({
				leaf: leaf.pem,
				roots: [root.certificate.pem],
			});
			expect(result.ok).toBe(false);
			if (!result.ok) {
				expect(result.error.code).toBe('name_constraints_violated');
			}
		});

		it('fails closed when a critical registeredID constraint meets a registeredID SAN', async () => {
			const constraintDer = buildRawConstraintDer(
				tlv(0x88, readRootElement(objectIdentifier('2.5.4.3')).value),
			);
			const root = await createConstrainedRoot(constraintDer, true);
			const leaf = await issueLeaf(root, [{ type: 'registeredID', value: '2.5.4.3' }]);
			const result = await verifyCertificateChain({
				leaf: leaf.pem,
				roots: [root.certificate.pem],
			});
			expect(result.ok).toBe(false);
			if (!result.ok) {
				expect(result.error.code).toBe('unsupported_name_constraints');
			}
		});

		it.each([
			['x400Address', 0xa3, sequence([])],
			['ediPartyName', 0xa5, explicitContext(1, utf8String('party'))],
		] as const)(
			'fails closed when a critical %s constraint meets a SAN of that form',
			async (form, tag, value) => {
				const constraintDer = buildRawConstraintDer(tlv(tag, value));
				const root = await createConstrainedRoot(constraintDer, true);
				const leaf = await issueLeaf(root, [{ type: form, value }]);
				const result = await verifyCertificateChain({
					leaf: leaf.pem,
					roots: [root.certificate.pem],
				});
				expect(result.ok).toBe(false);
				if (!result.ok) {
					expect(result.error.code).toBe('unsupported_name_constraints');
				}
			},
		);

		it('ignores unsupported forms in a non-critical name constraints extension', async () => {
			const root = await createConstrainedRoot(buildUnsupportedOtherNameConstraintsDer(), false);
			const leaf = await issueLeaf(root, [{ type: 'srv', value: '_imaps.unsupported-nc.example' }]);
			const result = await verifyCertificateChain({
				leaf: leaf.pem,
				roots: [root.certificate.pem],
			});
			expect(result.ok).toBe(true);
		});

		it('still enforces supported forms alongside unsupported ones', async () => {
			// permittedSubtrees: dNSName "permitted.example" + otherName
			const constraintDer = buildRawConstraintDer(
				tlv(0x82, new TextEncoder().encode('permitted.example')),
				upnOtherName('example.com'),
			);
			const root = await createConstrainedRoot(constraintDer, true);

			const violating = await issueLeaf(root, [{ type: 'dns', value: 'other.example' }]);
			const violatingResult = await verifyCertificateChain({
				leaf: violating.pem,
				roots: [root.certificate.pem],
			});
			expect(violatingResult.ok).toBe(false);
			if (!violatingResult.ok) {
				expect(violatingResult.error.code).toBe('name_constraints_violated');
			}

			const conforming = await issueLeaf(root, [{ type: 'dns', value: 'permitted.example' }]);
			const conformingResult = await verifyCertificateChain({
				leaf: conforming.pem,
				roots: [root.certificate.pem],
			});
			expect(conformingResult.ok).toBe(true);
		});
	});

	it('checks subject emailAddress against rfc822Name constraints when no SAN email', async () => {
		// RFC 5280 §4.2.1.10: when constraints are imposed on rfc822Name
		// but the cert has no SAN email, apply to subject emailAddress.
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC Email DN Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'email', value: 'example.com' } }],
				},
			},
		});
		// Leaf with emailAddress in subject DN, no SAN email — should pass.
		const okKeys = await generateKeyPair();
		const okLeaf = await createCertificate({
			issuer: { commonName: 'NC Email DN Root' },
			subject: { commonName: 'email-ok', emailAddress: 'user@example.com' },
			publicKey: okKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'example.com' }],
			},
		});
		const okResult = await verifyCertificateChain({
			leaf: okLeaf.pem,
			roots: [root.certificate.pem],
		});
		expect(okResult.ok).toBe(true);

		// Leaf with emailAddress in subject DN outside permitted domain.
		const badKeys = await generateKeyPair();
		const badLeaf = await createCertificate({
			issuer: { commonName: 'NC Email DN Root' },
			subject: { commonName: 'email-bad', emailAddress: 'user@evil.org' },
			publicKey: badKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'example.com' }],
			},
		});
		const badResult = await verifyCertificateChain({
			leaf: badLeaf.pem,
			roots: [root.certificate.pem],
		});
		expect(badResult.ok).toBe(false);
		if (!badResult.ok) {
			expect(badResult.code).toBe('name_constraints_violated');
		}
	});

	it('permits URI SAN within CA permitted URI subtree and rejects outside', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC URI Root CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'uri', value: '.example.com' } }],
				},
			},
		});
		const okKeys = await generateKeyPair();
		const okLeaf = await createCertificate({
			issuer: { commonName: 'NC URI Root CA' },
			subject: { commonName: 'uri-ok' },
			publicKey: okKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'uri', value: 'https://app.example.com/path' }],
			},
		});
		const okResult = await verifyCertificateChain({
			leaf: okLeaf.pem,
			roots: [root.certificate.pem],
		});
		expect(okResult.ok).toBe(true);

		const badKeys = await generateKeyPair();
		const badLeaf = await createCertificate({
			issuer: { commonName: 'NC URI Root CA' },
			subject: { commonName: 'uri-bad' },
			publicKey: badKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'uri', value: 'https://evil.org/sneaky' }],
			},
		});
		const failResult = await verifyCertificateChain({
			leaf: badLeaf.pem,
			roots: [root.certificate.pem],
		});
		expect(failResult.ok).toBe(false);
		if (!failResult.ok) {
			expect(failResult.code).toBe('name_constraints_violated');
		}
	});
});

// Validation profiles

describe('validation profiles', () => {
	it('validateForTlsServer checks chain + serverAuth EKU + DNS', async () => {
		const chain = await issueChain();
		const ok = await validateForTlsServer({
			leaf: chain.leaf.pem,
			intermediates: [chain.intermediate.pem],
			roots: [chain.root.certificate.pem],
			serviceIdentity: { type: 'dns', value: 'verify.example' },
		});
		expect(ok.ok).toBe(true);

		// Wrong DNS
		const wrongDns = await validateForTlsServer({
			leaf: chain.leaf.pem,
			intermediates: [chain.intermediate.pem],
			roots: [chain.root.certificate.pem],
			serviceIdentity: { type: 'dns', value: 'wrong.example' },
		});
		expect(wrongDns).toMatchObject({
			ok: false,
			code: 'subject_alt_name_mismatch',
			index: 0,
			details: {
				expected: 'wrong.example',
				actual: 'verify.example',
				subjectCommonName: 'verify.example',
			},
		});
	});

	it('validateForTlsServer fails closed for malformed service identity types', async () => {
		const chain = await issueChain();
		const input = {
			leaf: chain.leaf.pem,
			intermediates: [chain.intermediate.pem],
			roots: [chain.root.certificate.pem],
			serviceIdentity: { type: 'dns' as const, value: 'verify.example' },
		};
		Object.defineProperty(input.serviceIdentity, 'type', { value: 'email' });

		const result = await validateForTlsServer(input);
		expect(result).toMatchObject({
			ok: false,
			code: 'malformed',
			index: 0,
		});
	});

	it('verifyCertificateChain matches URI-ID service identities', async () => {
		const chain = await issueChain({
			leafSubjectAltNames: [{ type: 'uri', value: 'https://verify.example' }],
		});
		const base = {
			leaf: chain.leaf.pem,
			intermediates: [chain.intermediate.pem],
			roots: [chain.root.certificate.pem],
		};

		const match = await verifyCertificateChain({
			...base,
			serviceIdentity: { type: 'uri', value: 'https://verify.example' },
		});
		expect(match.ok).toBe(true);

		const wrongHost = await verifyCertificateChain({
			...base,
			serviceIdentity: { type: 'uri', value: 'https://wrong.example' },
		});
		expect(wrongHost).toMatchObject({
			ok: false,
			code: 'subject_alt_name_mismatch',
			index: 0,
		});

		const wrongScheme = await verifyCertificateChain({
			...base,
			serviceIdentity: { type: 'uri', value: 'ldap://verify.example' },
		});
		expect(wrongScheme).toMatchObject({ ok: false, code: 'subject_alt_name_mismatch' });
	});

	it('verifyCertificateChain matches SIP URI-IDs without an authority delimiter', async () => {
		const chain = await issueChain({
			leafSubjectAltNames: [{ type: 'uri', value: 'sip:voice.college.example' }],
		});

		const result = await verifyCertificateChain({
			leaf: chain.leaf.pem,
			intermediates: [chain.intermediate.pem],
			roots: [chain.root.certificate.pem],
			serviceIdentity: { type: 'uri', value: 'sip:voice.college.example' },
		});

		expect(result.ok).toBe(true);
	});

	it('rejects hostless URI SANs through chain and TLS verification helpers', async () => {
		const chain = await issueChain({
			leafSubjectAltNames: [{ type: 'uri', value: 'https:verify.example' }],
		});
		const base = {
			leaf: chain.leaf.pem,
			intermediates: [chain.intermediate.pem],
			roots: [chain.root.certificate.pem],
			serviceIdentity: { type: 'uri', value: 'https://verify.example' } as const,
		};

		const chainResult = await verifyCertificateChain(base);
		expect(chainResult).toMatchObject({
			ok: false,
			code: 'subject_alt_name_mismatch',
			index: 0,
		});

		const tlsResult = await validateForTlsServer(base);
		expect(tlsResult).toMatchObject({
			ok: false,
			code: 'subject_alt_name_mismatch',
			index: 0,
		});
	});

	it('verifyCertificateChain fails closed on malformed uri/srv identity values', async () => {
		const chain = await issueChain({
			leafSubjectAltNames: [{ type: 'uri', value: 'https://verify.example' }],
		});
		const base = {
			leaf: chain.leaf.pem,
			intermediates: [chain.intermediate.pem],
			roots: [chain.root.certificate.pem],
		};

		for (const serviceIdentity of [
			{ type: 'uri', value: 'no-scheme-at-all' } as const,
			{ type: 'uri', value: '::::' } as const,
			{ type: 'srv', value: 'no-underscore.example' } as const,
		]) {
			const result = await verifyCertificateChain({ ...base, serviceIdentity });
			// Typed failure, never a throw
			expect(result).toMatchObject({
				ok: false,
				code: 'malformed',
				index: 0,
			});
		}
	});

	it('verifyCertificateChain matches SRV-ID service identities', async () => {
		const chain = await issueChain({
			leafSubjectAltNames: [{ type: 'srv', value: '_imaps.verify.example' }],
		});
		const base = {
			leaf: chain.leaf.pem,
			intermediates: [chain.intermediate.pem],
			roots: [chain.root.certificate.pem],
		};

		const match = await verifyCertificateChain({
			...base,
			serviceIdentity: { type: 'srv', value: '_imaps.verify.example' },
		});
		expect(match.ok).toBe(true);

		// Same host, different service label — identity mismatch, not malformed input
		const wrongService = await verifyCertificateChain({
			...base,
			serviceIdentity: { type: 'srv', value: '_pop3.verify.example' },
		});
		expect(wrongService).toMatchObject({
			ok: false,
			code: 'subject_alt_name_mismatch',
			index: 0,
		});

		const wrongHost = await verifyCertificateChain({
			...base,
			serviceIdentity: { type: 'srv', value: '_imaps.wrong.example' },
		});
		expect(wrongHost).toMatchObject({ ok: false, code: 'subject_alt_name_mismatch' });
	});

	it('verifyCertificateChain fails closed for malformed IP service identity values', async () => {
		const chain = await issueChain();
		const result = await verifyCertificateChain({
			leaf: chain.leaf.pem,
			intermediates: [chain.intermediate.pem],
			roots: [chain.root.certificate.pem],
			purpose: 'serverAuth',
			serviceIdentity: { type: 'ip', value: '1:2:3:4:5:6:7:8:9' },
		});
		expect(result).toMatchObject({
			ok: false,
			code: 'malformed',
			index: 0,
		});
	});

	it('validateForTlsServer rejects when leaf lacks serverAuth EKU', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'TLS Profile Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'TLS Profile Root' },
			subject: { commonName: 'tls-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['clientAuth'],
				subjectAltNames: [{ type: 'dns', value: 'tls-leaf' }],
			},
		});
		const result = await validateForTlsServer({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
			serviceIdentity: { type: 'dns', value: 'tls-leaf' },
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('extended_key_usage_invalid');
	});

	it('validateForTlsServer returns typed purpose failures before identity failures', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'TLS Purpose First Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'TLS Purpose First Root' },
			subject: { commonName: 'tls-purpose-first' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['clientAuth'],
				subjectAltNames: [{ type: 'dns', value: 'tls-purpose-first.example' }],
			},
		});
		const result = await validateForTlsServer({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
			serviceIdentity: { type: 'dns', value: 'wrong.example' },
		});
		expect(result).toMatchObject({
			ok: false,
			code: 'extended_key_usage_invalid',
			index: 0,
			message: 'leaf certificate does not include EKU serverAuth',
		});
	});

	it('validateForTlsClient checks chain + clientAuth EKU', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Client Profile Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Client Profile Root' },
			subject: { commonName: 'client-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['clientAuth'],
			},
		});
		const ok = await validateForTlsClient({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
		});
		expect(ok.ok).toBe(true);

		// Leaf with serverAuth only should fail clientAuth
		const serverLeafKeys = await generateKeyPair();
		const serverLeaf = await createCertificate({
			issuer: { commonName: 'Client Profile Root' },
			subject: { commonName: 'server-only' },
			publicKey: serverLeafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['serverAuth'],
			},
		});
		const fail = await validateForTlsClient({
			leaf: serverLeaf.pem,
			roots: [root.certificate.pem],
		});
		expect(fail.ok).toBe(false);
	});

	it('validateForTlsClient respects policy mappings and caller inhibition', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Policy Input Root' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const intermediateKeys = await generateKeyPair();
		const intermediate = await createCertificate({
			issuer: { commonName: 'Policy Input Root' },
			subject: { commonName: 'Policy Mapping Intermediate' },
			publicKey: intermediateKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
				certificatePolicies: [{ policyIdentifier: OIDS.anyPolicy }],
				policyMappings: [{ issuerDomainPolicy: '1.2.3.4', subjectDomainPolicy: '1.2.3.5' }],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Policy Mapping Intermediate' },
			subject: { commonName: 'policy-client-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: intermediateKeys.privateKey,
			issuerCertificate: intermediate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['clientAuth'],
				certificatePolicies: [{ policyIdentifier: '1.2.3.5' }],
			},
		});
		const allowed = await validateForTlsClient({
			leaf: leaf.pem,
			intermediates: [intermediate.pem],
			roots: [root.certificate.pem],
			policy: { initialPolicySet: ['1.2.3.4'] },
		});
		expect(allowed.ok).toBe(true);

		const blocked = await validateForTlsClient({
			leaf: leaf.pem,
			intermediates: [intermediate.pem],
			roots: [root.certificate.pem],
			initialPolicySet: ['1.2.3.4'],
			policy: { inhibitPolicyMapping: true },
		});
		expect(blocked).toMatchObject({
			ok: false,
			code: 'initial_policy_set_not_satisfied',
			details: {
				expected: '1.2.3.4',
				actual: '<none>',
			},
		});
	});

	it('validateForTlsClient exposes constrained policy outcomes on success', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Policy Outcome Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Policy Outcome Root' },
			subject: { commonName: 'policy-outcome-client' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['clientAuth'],
				certificatePolicies: [{ policyIdentifier: '1.2.3.4' }],
			},
		});
		const result = await validateForTlsClient({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
			initialPolicySet: ['1.2.3.4'],
		});
		expect(result.ok).toBe(true);
		if (!result.ok) {
			throw new Error('expected policy-aware TLS client success');
		}
		expect(result.value.policyValidation).toEqual({
			authorityConstrainedPolicies: [{ policyIdentifier: '1.2.3.4' }],
			userConstrainedPolicies: [{ policyIdentifier: '1.2.3.4' }],
		});
	});

	it('validateForTlsClient enforces caller-supplied initial name constraints', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Initial Name Constraint Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Initial Name Constraint Root' },
			subject: { commonName: 'initial-name-constraint-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['clientAuth'],
				subjectAltNames: [{ type: 'dns', value: 'forbidden.example.com' }],
			},
		});
		const result = await validateForTlsClient({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
			excludedSubtrees: [{ base: { type: 'dns', value: 'forbidden.example.com' } }],
		});
		expect(result).toMatchObject({ ok: false, code: 'name_constraints_violated' });
	});

	it('validateForCodeSigning checks chain + codeSigning EKU', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Code Sign Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Code Sign Root' },
			subject: { commonName: 'code-sign-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['codeSigning'],
			},
		});
		const ok = await validateForCodeSigning({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
		});
		expect(ok.ok).toBe(true);

		// serverAuth-only leaf fails codeSigning
		const wrongLeafKeys = await generateKeyPair();
		const wrongLeaf = await createCertificate({
			issuer: { commonName: 'Code Sign Root' },
			subject: { commonName: 'server-leaf' },
			publicKey: wrongLeafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['serverAuth'],
			},
		});
		const fail = await validateForCodeSigning({
			leaf: wrongLeaf.pem,
			roots: [root.certificate.pem],
		});
		expect(fail.ok).toBe(false);
	});

	it('validateForCa checks chain + CA basicConstraints', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'CA Profile Root' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const intermediateKeys = await generateKeyPair();
		const intermediate = await createCertificate({
			issuer: { commonName: 'CA Profile Root' },
			subject: { commonName: 'Sub CA' },
			publicKey: intermediateKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const ok = await validateForCa({
			leaf: intermediate.pem,
			roots: [root.certificate.pem],
		});
		expect(ok.ok).toBe(true);

		// Non-CA leaf fails
		const chain = await issueChain();
		const fail = await validateForCa({
			leaf: chain.leaf.pem,
			intermediates: [chain.intermediate.pem],
			roots: [chain.root.certificate.pem],
		});
		expect(fail.ok).toBe(false);
		if (!fail.ok) expect(fail.code).toBe('ca_required');
	});
});

// validateCandidatePath direct

describe('validateCandidatePath direct', () => {
	it('rejects empty chain', async () => {
		const result = await validateCandidatePath({ chain: [] });
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('issuer_not_found');
	});

	it('rejects a leaf whose issuer DN does not match the candidate issuer subject', async () => {
		const realCa = await createSelfSignedCertificate({
			subject: { commonName: 'Real CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Totally Different Name' },
			subject: { commonName: 'mismatched-issuer-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: realCa.keyPair.privateKey,
			issuerCertificate: realCa.certificate.der,
			extensions: { keyUsage: ['digitalSignature'] },
		});
		const result = await validateCandidatePath({
			chain: [
				unwrap(parseCertificatePem(leaf.pem)),
				unwrap(parseCertificatePem(realCa.certificate.pem)),
			],
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('issuer_not_found');
	});

	it('keeps service identity checks out of raw path validation', async () => {
		const chain = await issueChain();
		const leafParsed = unwrap(parseCertificatePem(chain.leaf.pem));
		const intParsed = unwrap(parseCertificatePem(chain.intermediate.pem));
		const rootParsed = unwrap(parseCertificatePem(chain.root.certificate.pem));
		const pathResult = await validateCandidatePath({
			chain: [leafParsed, intParsed, rootParsed],
		});
		expect(pathResult.ok).toBe(true);

		const verifyResult = await verifyCertificateChain({
			leaf: chain.leaf.pem,
			intermediates: [chain.intermediate.pem],
			roots: [chain.root.certificate.pem],
			serviceIdentity: { type: 'dns', value: 'wrong.example' },
		});
		expect(verifyResult.ok).toBe(false);
		if (!verifyResult.ok) expect(verifyResult.code).toBe('subject_alt_name_mismatch');
	});

	it('applies direct policy mappings during raw path validation', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Direct Mapping Root' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const intermediateKeys = await generateKeyPair();
		const intermediate = await createCertificate({
			issuer: { commonName: 'Direct Mapping Root' },
			subject: { commonName: 'Direct Mapping Intermediate' },
			publicKey: intermediateKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
				certificatePolicies: [{ policyIdentifier: OIDS.anyPolicy }],
				policyMappings: [{ issuerDomainPolicy: '1.2.3.4', subjectDomainPolicy: '1.2.3.5' }],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Direct Mapping Intermediate' },
			subject: { commonName: 'direct-mapped-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: intermediateKeys.privateKey,
			issuerCertificate: intermediate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				certificatePolicies: [{ policyIdentifier: '1.2.3.5' }],
			},
		});
		const allowed = await validateCandidatePath({
			chain: [
				unwrap(parseCertificatePem(leaf.pem)),
				unwrap(parseCertificatePem(intermediate.pem)),
				unwrap(parseCertificatePem(root.certificate.pem)),
			],
			initialPolicySet: ['1.2.3.4'],
		});
		expect(allowed.ok).toBe(true);

		const blocked = await validateCandidatePath({
			chain: [
				unwrap(parseCertificatePem(leaf.pem)),
				unwrap(parseCertificatePem(intermediate.pem)),
				unwrap(parseCertificatePem(root.certificate.pem)),
			],
			initialPolicySet: ['1.2.3.4'],
			inhibitPolicyMapping: true,
		});
		expect(blocked).toMatchObject({
			ok: false,
			code: 'initial_policy_set_not_satisfied',
			details: {
				expected: '1.2.3.4',
				actual: '<none>',
			},
		});
	});

	it('supports multi-hop policy mappings during raw path validation', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Multi Hop Mapping Root' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 2 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const firstIntermediateKeys = await generateKeyPair();
		const firstIntermediate = await createCertificate({
			issuer: { commonName: 'Multi Hop Mapping Root' },
			subject: { commonName: 'First Mapping Intermediate' },
			publicKey: firstIntermediateKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
				certificatePolicies: [{ policyIdentifier: OIDS.anyPolicy }],
				policyMappings: [{ issuerDomainPolicy: '1.2.3.4', subjectDomainPolicy: '1.2.3.5' }],
			},
		});
		const secondIntermediateKeys = await generateKeyPair();
		const secondIntermediate = await createCertificate({
			issuer: { commonName: 'First Mapping Intermediate' },
			subject: { commonName: 'Second Mapping Intermediate' },
			publicKey: secondIntermediateKeys.publicKey,
			signerPrivateKey: firstIntermediateKeys.privateKey,
			issuerCertificate: firstIntermediate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
				certificatePolicies: [{ policyIdentifier: '1.2.3.5' }],
				policyMappings: [{ issuerDomainPolicy: '1.2.3.5', subjectDomainPolicy: '1.2.3.6' }],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Second Mapping Intermediate' },
			subject: { commonName: 'multi-hop-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: secondIntermediateKeys.privateKey,
			issuerCertificate: secondIntermediate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				certificatePolicies: [{ policyIdentifier: '1.2.3.6' }],
			},
		});
		const result = await validateCandidatePath({
			chain: [
				unwrap(parseCertificatePem(leaf.pem)),
				unwrap(parseCertificatePem(secondIntermediate.pem)),
				unwrap(parseCertificatePem(firstIntermediate.pem)),
				unwrap(parseCertificatePem(root.certificate.pem)),
			],
			initialPolicySet: ['1.2.3.4'],
		});
		expect(result.ok).toBe(true);
	});

	it('enforces inhibitPolicyMapping counters without decrementing self-issued CAs', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Mapping Counter Root' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 3 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const constrainedKeys = await generateKeyPair();
		const constrainedIntermediate = await createCertificate({
			issuer: { commonName: 'Mapping Counter Root' },
			subject: { commonName: 'Mapping Bridge' },
			publicKey: constrainedKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 2 },
				keyUsage: ['keyCertSign', 'cRLSign'],
				certificatePolicies: [{ policyIdentifier: OIDS.anyPolicy }],
				policyMappings: [{ issuerDomainPolicy: '1.2.3.4', subjectDomainPolicy: '1.2.3.5' }],
				policyConstraints: { inhibitPolicyMapping: 1 },
			},
		});
		const selfIssuedKeys = await generateKeyPair();
		const selfIssuedIntermediate = await createCertificate({
			issuer: { commonName: 'Mapping Bridge' },
			subject: { commonName: 'Mapping Bridge' },
			publicKey: selfIssuedKeys.publicKey,
			signerPrivateKey: constrainedKeys.privateKey,
			issuerCertificate: constrainedIntermediate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
				certificatePolicies: [{ policyIdentifier: '1.2.3.5' }],
			},
		});
		const mappedKeys = await generateKeyPair();
		const mappedIntermediate = await createCertificate({
			issuer: { commonName: 'Mapping Bridge' },
			subject: { commonName: 'Mapped Intermediate' },
			publicKey: mappedKeys.publicKey,
			signerPrivateKey: selfIssuedKeys.privateKey,
			issuerCertificate: selfIssuedIntermediate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
				certificatePolicies: [{ policyIdentifier: '1.2.3.5' }],
				policyMappings: [{ issuerDomainPolicy: '1.2.3.5', subjectDomainPolicy: '1.2.3.6' }],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Mapped Intermediate' },
			subject: { commonName: 'mapping-counter-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: mappedKeys.privateKey,
			issuerCertificate: mappedIntermediate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				certificatePolicies: [{ policyIdentifier: '1.2.3.6' }],
			},
		});
		const allowed = await validateCandidatePath({
			chain: [
				unwrap(parseCertificatePem(leaf.pem)),
				unwrap(parseCertificatePem(mappedIntermediate.pem)),
				unwrap(parseCertificatePem(selfIssuedIntermediate.pem)),
				unwrap(parseCertificatePem(constrainedIntermediate.pem)),
				unwrap(parseCertificatePem(root.certificate.pem)),
			],
			initialPolicySet: ['1.2.3.4'],
		});
		expect(allowed.ok).toBe(true);

		const normalBridgeKeys = await generateKeyPair();
		const normalBridge = await createCertificate({
			issuer: { commonName: 'Mapping Bridge' },
			subject: { commonName: 'Normal Mapping Bridge' },
			publicKey: normalBridgeKeys.publicKey,
			signerPrivateKey: constrainedKeys.privateKey,
			issuerCertificate: constrainedIntermediate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
				certificatePolicies: [{ policyIdentifier: '1.2.3.5' }],
			},
		});
		const normalMappedKeys = await generateKeyPair();
		const normalMappedIntermediate = await createCertificate({
			issuer: { commonName: 'Normal Mapping Bridge' },
			subject: { commonName: 'Normal Mapped Intermediate' },
			publicKey: normalMappedKeys.publicKey,
			signerPrivateKey: normalBridgeKeys.privateKey,
			issuerCertificate: normalBridge.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
				certificatePolicies: [{ policyIdentifier: '1.2.3.5' }],
				policyMappings: [{ issuerDomainPolicy: '1.2.3.5', subjectDomainPolicy: '1.2.3.6' }],
			},
		});
		const blockedLeafKeys = await generateKeyPair();
		const blockedLeaf = await createCertificate({
			issuer: { commonName: 'Normal Mapped Intermediate' },
			subject: { commonName: 'blocked-mapping-counter-leaf' },
			publicKey: blockedLeafKeys.publicKey,
			signerPrivateKey: normalMappedKeys.privateKey,
			issuerCertificate: normalMappedIntermediate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				certificatePolicies: [{ policyIdentifier: '1.2.3.6' }],
			},
		});

		const blockedWithoutBridge = await validateCandidatePath({
			chain: [
				unwrap(parseCertificatePem(blockedLeaf.pem)),
				unwrap(parseCertificatePem(normalMappedIntermediate.pem)),
				unwrap(parseCertificatePem(normalBridge.pem)),
				unwrap(parseCertificatePem(constrainedIntermediate.pem)),
				unwrap(parseCertificatePem(root.certificate.pem)),
			],
			initialPolicySet: ['1.2.3.4'],
		});
		expect(blockedWithoutBridge).toMatchObject({
			ok: false,
			code: 'initial_policy_set_not_satisfied',
			details: {
				expected: '1.2.3.4',
				actual: '<none>',
			},
		});
	});

	it('accepts a matching initial policy set during raw path validation', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Policy Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Policy Root' },
			subject: { commonName: 'policy-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				certificatePolicies: [{ policyIdentifier: '1.2.3.4' }],
			},
		});
		const result = await validateCandidatePath({
			chain: [
				unwrap(parseCertificatePem(leaf.pem)),
				unwrap(parseCertificatePem(root.certificate.pem)),
			],
			policy: { initialPolicySet: ['1.2.3.4'] },
		});
		expect(result.ok).toBe(true);
		if (!result.ok) {
			throw new Error('expected policy-aware raw path success');
		}
		expect(result.value.policyValidation).toEqual({
			authorityConstrainedPolicies: [{ policyIdentifier: '1.2.3.4' }],
			userConstrainedPolicies: [{ policyIdentifier: '1.2.3.4' }],
		});
	});

	it('rejects raw path validation when the initial policy set is not satisfied', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Policy Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Policy Root' },
			subject: { commonName: 'wrong-policy-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				certificatePolicies: [{ policyIdentifier: '1.2.3.4' }],
			},
		});
		const result = await validateCandidatePath({
			chain: [
				unwrap(parseCertificatePem(leaf.pem)),
				unwrap(parseCertificatePem(root.certificate.pem)),
			],
			policy: { initialPolicySet: ['1.2.3.5'] },
		});
		expect(result).toMatchObject({
			ok: false,
			code: 'initial_policy_set_not_satisfied',
			details: {
				expected: '1.2.3.5',
				actual: '<none>',
			},
		});
	});

	it('rejects raw path validation when explicit policy is required but no policy remains', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Explicit Policy Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Explicit Policy Root' },
			subject: { commonName: 'no-policy-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
			},
		});
		const result = await validateCandidatePath({
			chain: [
				unwrap(parseCertificatePem(leaf.pem)),
				unwrap(parseCertificatePem(root.certificate.pem)),
			],
			requireExplicitPolicy: true,
		});
		expect(result).toMatchObject({
			ok: false,
			code: 'explicit_policy_required',
			details: {
				expected: 'explicit policy',
				actual: '<none>',
			},
		});
	});

	it('enforces certificate policyConstraints requireExplicitPolicy during raw path validation', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Constrained Policy Root' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const intermediateKeys = await generateKeyPair();
		const intermediate = await createCertificate({
			issuer: { commonName: 'Constrained Policy Root' },
			subject: { commonName: 'Constrained Policy Intermediate' },
			publicKey: intermediateKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
				policyConstraints: { requireExplicitPolicy: 0 },
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Constrained Policy Intermediate' },
			subject: { commonName: 'constrained-policy-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: intermediateKeys.privateKey,
			issuerCertificate: intermediate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
			},
		});
		const result = await validateCandidatePath({
			chain: [
				unwrap(parseCertificatePem(leaf.pem)),
				unwrap(parseCertificatePem(intermediate.pem)),
				unwrap(parseCertificatePem(root.certificate.pem)),
			],
		});
		expect(result).toMatchObject({ ok: false, code: 'explicit_policy_required' });
	});

	it('enforces inhibitAnyPolicy during raw path validation', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Any Policy Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Any Policy Root' },
			subject: { commonName: 'any-policy-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				certificatePolicies: [{ policyIdentifier: OIDS.anyPolicy }],
			},
		});
		const allowed = await validateCandidatePath({
			chain: [
				unwrap(parseCertificatePem(leaf.pem)),
				unwrap(parseCertificatePem(root.certificate.pem)),
			],
			initialPolicySet: ['1.2.3.4'],
		});
		expect(allowed.ok).toBe(true);
		const blocked = await validateCandidatePath({
			chain: [
				unwrap(parseCertificatePem(leaf.pem)),
				unwrap(parseCertificatePem(root.certificate.pem)),
			],
			initialPolicySet: ['1.2.3.4'],
			inhibitAnyPolicy: true,
		});
		expect(blocked).toMatchObject({
			ok: false,
			code: 'initial_policy_set_not_satisfied',
			details: {
				expected: '1.2.3.4',
				actual: '<none>',
			},
		});
	});

	it('treats critical policy extensions as processed during raw path validation', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Policy Processed Root' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
				certificatePolicies: [{ policyIdentifier: '1.2.3.4' }],
			},
		});
		const intermediateKeys = await generateKeyPair();
		const intermediate = await createCertificate({
			issuer: { commonName: 'Policy Processed Root' },
			subject: { commonName: 'Policy Processed Intermediate' },
			publicKey: intermediateKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
				certificatePolicies: [{ policyIdentifier: OIDS.anyPolicy }],
				policyMappings: [{ issuerDomainPolicy: '1.2.3.4', subjectDomainPolicy: '1.2.3.4' }],
				policyConstraints: { requireExplicitPolicy: 1, inhibitPolicyMapping: 1 },
				inhibitAnyPolicy: { skipCerts: 1 },
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Policy Processed Intermediate' },
			subject: { commonName: 'processed-policy-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: intermediateKeys.privateKey,
			issuerCertificate: intermediate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				certificatePolicies: [{ policyIdentifier: '1.2.3.4' }],
			},
		});
		const result = await validateCandidatePath({
			chain: [
				unwrap(parseCertificatePem(leaf.pem)),
				unwrap(parseCertificatePem(intermediate.pem)),
				unwrap(parseCertificatePem(root.certificate.pem)),
			],
		});
		expect(result.ok).toBe(true);
	});

	it('applies initial subtree inputs alongside certificate name constraints', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Mixed Initial Constraint Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'dns', value: 'example.com' } }],
					excludedSubtrees: [{ base: { type: 'dns', value: 'blocked.example.com' } }],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const allowedLeaf = await createCertificate({
			issuer: { commonName: 'Mixed Initial Constraint Root' },
			subject: { commonName: 'narrow.example.com' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'narrow.example.com' }],
			},
		});
		const blockedLeafKeys = await generateKeyPair();
		const blockedLeaf = await createCertificate({
			issuer: { commonName: 'Mixed Initial Constraint Root' },
			subject: { commonName: 'wide.example.com' },
			publicKey: blockedLeafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'wide.example.com' }],
			},
		});
		const allowedResult = await validateCandidatePath({
			chain: [
				unwrap(parseCertificatePem(allowedLeaf.pem)),
				unwrap(parseCertificatePem(root.certificate.pem)),
			],
			permittedSubtrees: [{ base: { type: 'dns', value: 'narrow.example.com' } }],
		});
		expect(allowedResult.ok).toBe(true);

		const blockedResult = await validateCandidatePath({
			chain: [
				unwrap(parseCertificatePem(blockedLeaf.pem)),
				unwrap(parseCertificatePem(root.certificate.pem)),
			],
			permittedSubtrees: [{ base: { type: 'dns', value: 'narrow.example.com' } }],
		});
		expect(blockedResult).toMatchObject({ ok: false, code: 'name_constraints_violated' });
	});

	it('fails closed for malformed initialPolicySet input shapes', async () => {
		const chain = await issueChain();
		const input = {
			chain: unwrap(
				parseCertificateChainPem(
					`${chain.leaf.pem}${chain.intermediate.pem}${chain.root.certificate.pem}`,
				),
			),
			initialPolicySet: ['1.2.3.4'],
		};
		Object.defineProperty(input, 'initialPolicySet', { value: { malformed: true } });

		const result = await validateCandidatePath(input);
		expect(result).toMatchObject({ ok: false, code: 'initial_policy_set_not_satisfied' });
	});

	it("preserves the 'any' initial policy set", async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Any Initial Policy Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Any Initial Policy Root' },
			subject: { commonName: 'any-initial-policy-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				certificatePolicies: [{ policyIdentifier: '1.2.3.4' }],
			},
		});
		const chain = [
			unwrap(parseCertificatePem(leaf.pem)),
			unwrap(parseCertificatePem(root.certificate.pem)),
		];

		expect(await validateCandidatePath({ chain, initialPolicySet: ['1.2.3.5'] })).toMatchObject({
			ok: false,
			code: 'initial_policy_set_not_satisfied',
		});
		const result = await validateCandidatePath({
			chain,
			initialPolicySet: 'any',
		});

		expect(result.ok).toBe(true);
	});

	it('fails closed for malformed nested policy initialPolicySet input shapes', async () => {
		const chain = await issueChain();
		const input = {
			chain: unwrap(
				parseCertificateChainPem(
					`${chain.leaf.pem}${chain.intermediate.pem}${chain.root.certificate.pem}`,
				),
			),
			policy: { initialPolicySet: ['1.2.3.4'] },
		};
		Object.defineProperty(input.policy, 'initialPolicySet', { value: { malformed: true } });

		const result = await validateCandidatePath(input);
		expect(result).toMatchObject({ ok: false, code: 'initial_policy_set_not_satisfied' });
	});

	it('rejects unsupported initial name constraint forms', async () => {
		const chain = await issueChain();
		const input = {
			chain: unwrap(
				parseCertificateChainPem(
					`${chain.leaf.pem}${chain.intermediate.pem}${chain.root.certificate.pem}`,
				),
			),
			permittedSubtrees: [{ base: { type: 'dns', value: 'example.com' } } as const],
		};
		Object.defineProperty(input, 'permittedSubtrees', {
			value: [
				{ base: { type: 'otherName', typeId: '1.2.3.4', value: new Uint8Array([0x05, 0x00]) } },
			],
		});

		const result = await validateCandidatePath(input);
		expect(result).toMatchObject({
			ok: false,
			code: 'unsupported_initial_name_constraints',
			details: { actual: 'otherName' },
		});
	});

	it('enforces an initial SRVName constraint', async () => {
		const chain = await issueChain({
			leafSubjectAltNames: [{ type: 'srv', value: '_ntp.example.com' }],
		});
		const result = await validateCandidatePath({
			chain: unwrap(
				parseCertificateChainPem(
					`${chain.leaf.pem}${chain.intermediate.pem}${chain.root.certificate.pem}`,
				),
			),
			permittedSubtrees: [{ base: { type: 'srv', value: '_mail' } }],
		});
		expect(result).toMatchObject({
			ok: false,
			code: 'name_constraints_violated',
			details: { actual: 'srv:_ntp.example.com' },
		});
	});

	it('enforces a domain-only initial SRVName constraint in A-labels', async () => {
		const chain = await issueChain({
			leafSubjectAltNames: [{ type: 'srv', value: '_ntp.xn--caf-dma.example' }],
		});
		const parsedChain = unwrap(
			parseCertificateChainPem(
				`${chain.leaf.pem}${chain.intermediate.pem}${chain.root.certificate.pem}`,
			),
		);
		expect(
			await validateCandidatePath({
				chain: parsedChain,
				permittedSubtrees: [{ base: { type: 'srv', value: 'café.example' } }],
			}),
		).toMatchObject({ ok: true });
		for (const separator of ['\u3002', '\uff0e', '\uff61']) {
			expect(
				await validateCandidatePath({
					chain: parsedChain,
					permittedSubtrees: [{ base: { type: 'srv', value: `_ntp.café${separator}example` } }],
				}),
			).toMatchObject({ ok: true });
		}
		expect(
			await validateCandidatePath({
				chain: parsedChain,
				permittedSubtrees: [{ base: { type: 'srv', value: 'other.example' } }],
			}),
		).toMatchObject({ ok: false, code: 'name_constraints_violated' });
	});

	it.each([
		['_ntp.example.com', 'example.com.'],
		['_ntp.example.com.', 'example.com'],
		['_ntp.example.com.', '_ntp.example.com.'],
	])(
		'compares the SRVName SAN %s and initial constraint %s without the root dot',
		async (san, value) => {
			const chain = await issueChain({ leafSubjectAltNames: [{ type: 'srv', value: san }] });
			const parsedChain = unwrap(
				parseCertificateChainPem(
					`${chain.leaf.pem}${chain.intermediate.pem}${chain.root.certificate.pem}`,
				),
			);
			expect(
				await validateCandidatePath({
					chain: parsedChain,
					permittedSubtrees: [{ base: { type: 'srv', value } }],
				}),
			).toMatchObject({ ok: true });
			expect(
				await validateCandidatePath({
					chain: parsedChain,
					excludedSubtrees: [{ base: { type: 'srv', value } }],
				}),
			).toMatchObject({ ok: false, code: 'name_constraints_violated' });
		},
	);

	it.each([
		'_mail!',
		'_é',
		'_mail.',
		'.example.com',
		'_mail..example.com',
		'example.com..',
		'_mail.example.com..',
		'.',
		`_${'m'.repeat(63)}`,
		`_${'m'.repeat(16)}`,
		'_123',
		'_ma--il',
		'example_com',
		'-example.com',
		'_mail.example-.com',
	])('rejects the malformed initial SRVName constraint %s', async (value) => {
		const chain = await issueChain();
		const result = await validateCandidatePath({
			chain: unwrap(
				parseCertificateChainPem(
					`${chain.leaf.pem}${chain.intermediate.pem}${chain.root.certificate.pem}`,
				),
			),
			permittedSubtrees: [{ base: { type: 'srv', value } }],
		});
		expect(result).toMatchObject({
			ok: false,
			code: 'unsupported_initial_name_constraints',
			details: { actual: 'srv' },
		});
	});

	it.each([
		['dns', 'example.com.'],
		['dns', '.example.com.'],
		['email', 'example.com.'],
		['email', '.example.com.'],
	] as const)(
		'rejects the initial %s constraint %s ending in the root dot',
		async (type, value) => {
			const chain = await issueChain();
			const result = await validateCandidatePath({
				chain: unwrap(
					parseCertificateChainPem(
						`${chain.leaf.pem}${chain.intermediate.pem}${chain.root.certificate.pem}`,
					),
				),
				permittedSubtrees: [{ base: { type, value } }],
			});
			expect(result).toMatchObject({
				ok: false,
				code: 'unsupported_initial_name_constraints',
			});
		},
	);

	it('rejects malformed nested initial name constraint subtree containers', async () => {
		const chain = await issueChain();
		const input = {
			chain: unwrap(
				parseCertificateChainPem(
					`${chain.leaf.pem}${chain.intermediate.pem}${chain.root.certificate.pem}`,
				),
			),
			nameConstraints: {
				permittedSubtrees: [{ base: { type: 'dns', value: 'example.com' } } as const],
			},
		};
		Object.defineProperty(input.nameConstraints, 'permittedSubtrees', {
			value: { malformed: true },
		});

		const result = await validateCandidatePath(input);
		expect(result).toMatchObject({
			ok: false,
			code: 'unsupported_initial_name_constraints',
			details: { actual: 'permittedSubtrees' },
		});
	});

	it('detects signature_invalid in candidate path', async () => {
		const chain = await issueChain();
		const leafParsed = unwrap(parseCertificatePem(chain.leaf.pem));
		// Use a different CA as "issuer" — signature won't verify
		const otherCa = await createSelfSignedCertificate({
			subject: { commonName: 'Verify Intermediate CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const otherCaParsed = unwrap(parseCertificatePem(otherCa.certificate.pem));
		const result = await validateCandidatePath({
			chain: [leafParsed, otherCaParsed],
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('signature_invalid');
	});

	it('detects ca_required in candidate path', async () => {
		const chain = await issueChain({
			intermediateExtensions: {
				basicConstraints: { ca: false },
				keyUsage: ['digitalSignature'],
			},
		});
		const leafParsed = unwrap(parseCertificatePem(chain.leaf.pem));
		const intParsed = unwrap(parseCertificatePem(chain.intermediate.pem));
		const rootParsed = unwrap(parseCertificatePem(chain.root.certificate.pem));
		const result = await validateCandidatePath({
			chain: [leafParsed, intParsed, rootParsed],
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('ca_required');
	});

	it('detects key_cert_sign_required in candidate path', async () => {
		const chain = await issueChain({
			intermediateExtensions: {
				basicConstraints: { ca: true },
				keyUsage: ['digitalSignature'],
			},
		});
		const leafParsed = unwrap(parseCertificatePem(chain.leaf.pem));
		const intParsed = unwrap(parseCertificatePem(chain.intermediate.pem));
		const rootParsed = unwrap(parseCertificatePem(chain.root.certificate.pem));
		const result = await validateCandidatePath({
			chain: [leafParsed, intParsed, rootParsed],
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('key_cert_sign_required');
	});

	it('detects authority_key_identifier_mismatch in candidate path', async () => {
		const wrongAkiIssuer = await createSelfSignedCertificate({
			subject: { commonName: 'Wrong AKI Issuer' },
		});
		const chain = await issueChain({
			leafIssuerCertificate: wrongAkiIssuer.certificate.der,
		});
		const leafParsed = unwrap(parseCertificatePem(chain.leaf.pem));
		const intParsed = unwrap(parseCertificatePem(chain.intermediate.pem));
		const rootParsed = unwrap(parseCertificatePem(chain.root.certificate.pem));
		const result = await validateCandidatePath({
			chain: [leafParsed, intParsed, rootParsed],
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('authority_key_identifier_mismatch');
	});

	it('detects path_length_exceeded in candidate path', async () => {
		const chain = await issueChain({
			rootExtensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafParsed = unwrap(parseCertificatePem(chain.leaf.pem));
		const intParsed = unwrap(parseCertificatePem(chain.intermediate.pem));
		const rootParsed = unwrap(parseCertificatePem(chain.root.certificate.pem));
		const result = await validateCandidatePath({
			chain: [leafParsed, intParsed, rootParsed],
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('path_length_exceeded');
	});
});

// checkExtendedKeyUsage edge cases

describe('checkExtendedKeyUsage edge cases', () => {
	it('returns leaf_eku_missing for empty chain', () => {
		const result = checkExtendedKeyUsage([], 'serverAuth');
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('leaf_eku_missing');
	});

	it('rejects intermediate EKU constraint mismatch', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'EKU Root' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const intKeys = await generateKeyPair();
		const intermediate = await createCertificate({
			issuer: { commonName: 'EKU Root' },
			subject: { commonName: 'EKU Intermediate' },
			publicKey: intKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
				extendedKeyUsage: ['codeSigning'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'EKU Intermediate' },
			subject: { commonName: 'eku-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: intKeys.privateKey,
			issuerCertificate: intermediate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['serverAuth'],
			},
		});
		const chainResult = await verifyCertificateChain({
			leaf: leaf.pem,
			intermediates: [intermediate.pem],
			roots: [root.certificate.pem],
		});
		expect(chainResult.ok).toBe(true);
		if (!chainResult.ok) return;
		const ekuCheck = checkExtendedKeyUsage(chainResult.value.chain, 'serverAuth');
		expect(ekuCheck.ok).toBe(false);
		if (!ekuCheck.ok) expect(ekuCheck.code).toBe('intermediate_eku_constraint');
	});
});

// Purpose=ca success case

it('accepts purpose=ca when leaf IS a CA', async () => {
	const root = await createSelfSignedCertificate({
		subject: { commonName: 'Purpose CA Root' },
		extensions: {
			basicConstraints: { ca: true, pathLength: 1 },
			keyUsage: ['keyCertSign', 'cRLSign'],
		},
	});
	const subCaKeys = await generateKeyPair();
	const subCa = await createCertificate({
		issuer: { commonName: 'Purpose CA Root' },
		subject: { commonName: 'Sub CA' },
		publicKey: subCaKeys.publicKey,
		signerPrivateKey: root.keyPair.privateKey,
		issuerCertificate: root.certificate.der,
		extensions: {
			basicConstraints: { ca: true, pathLength: 0 },
			keyUsage: ['keyCertSign', 'cRLSign'],
		},
	});
	const result = await verifyCertificateChain({
		leaf: subCa.pem,
		roots: [root.certificate.pem],
		purpose: 'ca',
	});
	expect(result.ok).toBe(true);
});

// buildCandidatePath edge cases

describe('buildCandidatePath edge cases', () => {
	it('reports expired intermediate during path build', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Build Root' },
			extensions: {
				basicConstraints: { ca: true, pathLength: 1 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const intKeys = await generateKeyPair();
		const intermediate = await createCertificate({
			issuer: { commonName: 'Build Root' },
			subject: { commonName: 'Expired Intermediate' },
			publicKey: intKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			validity: {
				notBefore: new Date('2020-01-01T00:00:00Z'),
				notAfter: new Date('2020-12-31T23:59:59Z'),
			},
			extensions: {
				basicConstraints: { ca: true, pathLength: 0 },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Expired Intermediate' },
			subject: { commonName: 'build-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: intKeys.privateKey,
			issuerCertificate: intermediate.der,
			extensions: { keyUsage: ['digitalSignature'] },
		});
		const result = await buildCandidatePath({
			leaf: leaf.pem,
			intermediates: [intermediate.pem],
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(false);
	});

	it('handles multiple trust anchors with same subject', async () => {
		const chain = await issueChain();
		const rootParsed = unwrap(parseCertificatePem(chain.root.certificate.pem));
		const anchor1 = trustAnchorFromCertificate(rootParsed);
		// Create another anchor with same subject but different key
		const otherCa = await createSelfSignedCertificate({
			subject: { commonName: 'Verify Root CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		const otherParsed = unwrap(parseCertificatePem(otherCa.certificate.pem));
		const anchor2 = trustAnchorFromCertificate(otherParsed);
		// Both anchors share the subject — should try both
		const result = await verifyCertificateChain({
			leaf: chain.leaf.pem,
			intermediates: [chain.intermediate.pem],
			roots: [],
			trustAnchors: [anchor2, anchor1],
		});
		expect(result.ok).toBe(true);
	});
});

// validateForTlsServer with allowCommonNameFallback forwarding

describe('validateForTlsServer with CN fallback', () => {
	it('forwards allowCommonNameFallback to the identity boundary', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'TLS CN CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'TLS CN CA' },
			subject: { commonName: 'tls-cn.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['serverAuth'],
			},
		});
		const result = await validateForTlsServer({
			leaf: leaf.pem,
			roots: [ca.certificate.pem],
			serviceIdentity: {
				type: 'dns',
				value: 'tls-cn.example',
				allowCommonNameFallback: true,
			},
		});
		expect(result.ok).toBe(true);
	});

	it('forwards CN fallback suppression failures from the identity boundary', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'TLS CN CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'TLS CN CA' },
			subject: { commonName: 'tls-cn.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['serverAuth'],
				subjectAltNames: [{ type: 'uri', value: 'https://api.example.com/login' }],
			},
		});
		const result = await validateForTlsServer({
			leaf: leaf.pem,
			roots: [ca.certificate.pem],
			serviceIdentity: {
				type: 'dns',
				value: 'tls-cn.example',
				allowCommonNameFallback: true,
			},
		});
		expect(result).toMatchObject({
			ok: false,
			code: 'common_name_fallback_suppressed',
			index: 0,
			details: {
				commonNameFallbackReason: 'suppressed_by_presented_identifier',
				presentedIdentifierTypes: ['uri'],
			},
		});
	});

	it('forwards ipAddress to the identity boundary', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'TLS IP CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'TLS IP CA' },
			subject: { commonName: 'tls-ip-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: ca.keyPair.privateKey,
			issuerCertificate: ca.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['serverAuth'],
				subjectAltNames: [{ type: 'ip', value: '10.0.0.1' }],
			},
		});
		const result = await validateForTlsServer({
			leaf: leaf.pem,
			roots: [ca.certificate.pem],
			serviceIdentity: { type: 'ip', value: '10.0.0.1' },
		});
		expect(result.ok).toBe(true);
	});
});

describe('coverage: validation profiles and constraint matching', () => {
	it('validateForTlsClient returns chain failure for untrusted root', async () => {
		const chain = await issueChain();
		const result = await validateForTlsClient({
			leaf: chain.leaf.pem,
			intermediates: [chain.intermediate.pem],
			roots: [],
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('issuer_not_found');
	});

	it('validateForCodeSigning returns chain failure for untrusted root', async () => {
		const chain = await issueChain();
		const result = await validateForCodeSigning({
			leaf: chain.leaf.pem,
			intermediates: [chain.intermediate.pem],
			roots: [],
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('issuer_not_found');
	});

	it('IPv4 SAN does not match IPv6 name constraint (family mismatch)', async () => {
		const ipv6Address = new Uint8Array(16);
		ipv6Address[0] = 0x20;
		ipv6Address[1] = 0x01;
		const ipv6Mask = new Uint8Array(16);
		ipv6Mask[0] = 0xff;
		ipv6Mask[1] = 0xff;
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'IPv6 Only Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [
						{
							base: {
								type: 'ip',
								addressBytes: ipv6Address,
								maskBytes: ipv6Mask,
							},
						},
					],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'IPv6 Only Root' },
			subject: { commonName: 'ipv4-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'ip', value: '10.0.0.1' }],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('name_constraints_violated');
	});

	it('directoryName name constraint matches subject DN semantically', async () => {
		const constraintDerHex = buildDirectoryNameDerHex([
			[{ oid: OIDS.organizationName, value: 'allowed org', encoding: 'printable' }],
		]);
		const root = await createSelfSignedCertificate({
			subject: { organization: 'AllowedOrg', commonName: 'DN Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'directoryName', derHex: constraintDerHex } }],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { organization: 'AllowedOrg', commonName: 'DN Root' },
			subject: { organization: '  ALLOWED   ORG  ', commonName: 'DN Leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'leaf.example' }],
			},
		});
		// Constraint checking will reject due to derHex encoding mismatch
		// (parsed constraint has double-wrapped SEQUENCE). This covers
		// matchesDnConstraint, extractSequenceContent, and the DN constraint violation path.
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(true);
	});

	it('directoryName SAN constraint matches reordered AVAs in the same RDN', async () => {
		const constraintDerHex = buildDirectoryNameDerHex([
			[
				{ oid: OIDS.organizationName, value: 'Allowed Org', encoding: 'printable' },
				{ oid: OIDS.commonName, value: 'Service', encoding: 'utf8' },
			],
		]);
		const sanDerHex = buildDirectoryNameDerHex([
			[
				{ oid: OIDS.commonName, value: 'service', encoding: 'printable' },
				{ oid: OIDS.organizationName, value: '  allowed   org  ', encoding: 'utf8' },
			],
		]);
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'DN Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					excludedSubtrees: [{ base: { type: 'directoryName', derHex: constraintDerHex } }],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'DN Root' },
			subject: { commonName: 'DN Leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'directoryName', derHex: sanDerHex }],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('name_constraints_violated');
	});

	it('directoryName matching stays sensitive to RDN sequence order', async () => {
		const constraintDerHex = buildDirectoryNameDerHex([
			[{ oid: OIDS.organizationName, value: 'Allowed Org', encoding: 'utf8' }],
			[{ oid: OIDS.commonName, value: 'Service', encoding: 'utf8' }],
		]);
		const sanDerHex = buildDirectoryNameDerHex([
			[{ oid: OIDS.commonName, value: 'Service', encoding: 'utf8' }],
			[{ oid: OIDS.organizationName, value: 'Allowed Org', encoding: 'utf8' }],
		]);
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'DN Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					excludedSubtrees: [{ base: { type: 'directoryName', derHex: constraintDerHex } }],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'DN Root' },
			subject: { commonName: 'DN Leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'directoryName', derHex: sanDerHex }],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(true);
	});

	it('a registeredID SAN is ignored by dNSName constraints', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'NC Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'dns', value: '.example.com' } }],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'NC Root' },
			subject: { commonName: 'nc-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [
					{ type: 'dns', value: 'leaf.example.com' },
					{ type: 'unknown', tag: 0x88, value: Uint8Array.of(0x01, 0x02) },
				],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(true);
	});

	it('email SAN without @ is rejected by email name constraint', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Email NC Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'email', value: 'example.com' } }],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Email NC Root' },
			subject: { commonName: 'email-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'email', value: 'malformed-no-at' }],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('name_constraints_violated');
	});

	it('email name constraint with subdomain matching (.example.com)', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Email NC Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'email', value: '.example.com' } }],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Email NC Root' },
			subject: { commonName: 'email-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'email', value: 'user@sub.example.com' }],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(true);
	});

	it('uri name constraint matching (.example.com subdomain)', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'URI NC Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [{ base: { type: 'uri', value: '.example.com' } }],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'URI NC Root' },
			subject: { commonName: 'uri-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'uri', value: 'https://sub.example.com/path' }],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(true);
	});

	it('ip SAN matching IPv4 name constraint', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'IP NC Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					permittedSubtrees: [
						{
							base: {
								type: 'ip',
								addressBytes: Uint8Array.of(10, 0, 0, 0),
								maskBytes: Uint8Array.of(255, 0, 0, 0),
							},
						},
					],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'IP NC Root' },
			subject: { commonName: 'ip-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'ip', value: '10.1.2.3' }],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(true);
	});

	it('excluded name constraint blocks matching SAN', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Excl NC Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
				nameConstraints: {
					excludedSubtrees: [{ base: { type: 'dns', value: '.blocked.com' } }],
				},
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Excl NC Root' },
			subject: { commonName: 'excl-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'host.blocked.com' }],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe('name_constraints_violated');
	});

	it('ranks issuer candidates with multiple roots (wrong key then right key)', async () => {
		const root1 = await createSelfSignedCertificate({
			subject: { commonName: 'Dual Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		const root2 = await createSelfSignedCertificate({
			subject: { commonName: 'Dual Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Dual Root' },
			subject: { commonName: 'dual-leaf' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root1.keyPair.privateKey,
			issuerCertificate: root1.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'dual-leaf.example' }],
			},
		});
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			roots: [root2.certificate.pem, root1.certificate.pem],
		});
		expect(result.ok).toBe(true);
	});
});

// coverage: verify.ts internal edge cases via tampered ParsedCertificate

describe('coverage: verify.ts internal edge cases', () => {
	// Helper: create a self-signed root + leaf chain and return parsed certs
	async function makeSelfSignedChain() {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Tamper Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Tamper Root' },
			subject: { commonName: 'tamper-leaf.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'tamper-leaf.example' }],
			},
		});
		const parsedRoot = unwrap(parseCertificatePem(root.certificate.pem));
		const parsedLeaf = unwrap(parseCertificatePem(leaf.pem));
		return { parsedRoot, parsedLeaf };
	}

	// --- extractSequenceContent error paths (lines 1739-1760) ---

	it('ignores tampered directoryName constraint with too-short derHex (line 1746)', async () => {
		const { parsedRoot, parsedLeaf } = await makeSelfSignedChain();
		// Tamper root: add directoryName permittedSubtrees with derHex too short (<4 chars)
		const tamperedRoot = {
			...parsedRoot,
			nameConstraints: {
				permittedSubtrees: [{ base: { type: 'directoryName' as const, derHex: '30' } }],
			},
		};
		const result = await validateCandidatePath({
			chain: [parsedLeaf, tamperedRoot],
			allowSelfSignedLeaf: true,
		});
		expect(result.ok).toBe(true);
	});

	it('ignores tampered directoryName constraint with non-SEQUENCE tag (line 1750)', async () => {
		const { parsedRoot, parsedLeaf } = await makeSelfSignedChain();
		// Tag 0x31 (SET) instead of 0x30 (SEQUENCE)
		const tamperedRoot = {
			...parsedRoot,
			nameConstraints: {
				permittedSubtrees: [{ base: { type: 'directoryName' as const, derHex: '31060401020304' } }],
			},
		};
		const result = await validateCandidatePath({
			chain: [parsedLeaf, tamperedRoot],
			allowSelfSignedLeaf: true,
		});
		expect(result.ok).toBe(true);
	});

	it('ignores tampered directoryName constraint with NaN length byte (line 1754)', async () => {
		const { parsedRoot, parsedLeaf } = await makeSelfSignedChain();
		// 0x30 tag but "zz" as length byte → NaN
		const tamperedRoot = {
			...parsedRoot,
			nameConstraints: {
				permittedSubtrees: [{ base: { type: 'directoryName' as const, derHex: '30zz0401020304' } }],
			},
		};
		const result = await validateCandidatePath({
			chain: [parsedLeaf, tamperedRoot],
			allowSelfSignedLeaf: true,
		});
		expect(result.ok).toBe(true);
	});

	it('ignores tampered directoryName constraint with long-form length (line 1758-1760)', async () => {
		const { parsedRoot, parsedLeaf } = await makeSelfSignedChain();
		// 0x30 tag, 0x81 0x04 (long-form length = 4 bytes), then content
		// This is valid DER, but the constraint content won't match the leaf subject
		const tamperedRoot = {
			...parsedRoot,
			nameConstraints: {
				permittedSubtrees: [{ base: { type: 'directoryName' as const, derHex: '308104aabbccdd' } }],
			},
		};
		const result = await validateCandidatePath({
			chain: [parsedLeaf, tamperedRoot],
			allowSelfSignedLeaf: true,
		});
		expect(result.ok).toBe(true);
	});

	it('fails closed on raw unknown SAN input by its wire tag', async () => {
		const { parsedRoot, parsedLeaf } = await makeSelfSignedChain();
		const [firstExtension] = parsedRoot.extensions;
		if (firstExtension === undefined) throw new Error('root has no extensions');
		const constrainedRoot = (base: ParsedNameConstraintForm) => ({
			...parsedRoot,
			extensions: [
				...parsedRoot.extensions,
				{ ...firstExtension, oid: OIDS.nameConstraints, critical: true },
			],
			nameConstraints: { permittedSubtrees: [{ base }] },
		});
		const leafWith = (tag: number) => ({
			...parsedLeaf,
			subjectAltNames: [{ type: 'unknown' as const, tag, value: new Uint8Array() }],
		});
		const cases = [
			[{ type: 'otherName', typeId: UPN_TYPE_ID, value: utf8String('x') }, 0xa0, false],
			[{ type: 'x400Address', value: new Uint8Array() }, 0xa3, false],
			[{ type: 'ediPartyName', value: new Uint8Array() }, 0xa5, false],
			[{ type: 'registeredID', value: '1.2.3' }, 0x88, false],
			[{ type: 'x400Address', value: new Uint8Array() }, 0x88, true],
			[{ type: 'x400Address', value: new Uint8Array() }, 0x83, true],
			[{ type: 'x400Address', value: new Uint8Array() }, 3, true],
			[{ type: 'registeredID', value: '1.2.3' }, 0xa0, true],
		] as const;
		for (const [base, tag, ok] of cases) {
			const result = evaluateNameConstraints(
				[leafWith(tag), constrainedRoot(base)],
				createNameConstraintValidationState({}),
			);
			expect(result).toMatchObject(ok ? { ok } : { ok, code: 'unsupported_name_constraints' });
		}
	});

	it('rejects directoryName constraints that rely on empty RDN sets', async () => {
		const { parsedRoot, parsedLeaf } = await makeSelfSignedChain();
		const malformedDirectoryName = '30023100';
		const tamperedRoot = {
			...parsedRoot,
			nameConstraints: {
				permittedSubtrees: [
					{ base: { type: 'directoryName' as const, derHex: malformedDirectoryName } },
				],
			},
		};
		const tamperedLeaf = {
			...parsedLeaf,
			subject: {
				...parsedLeaf.subject,
				derHex: malformedDirectoryName,
			},
		};
		const result = evaluateNameConstraints(
			[tamperedLeaf, tamperedRoot],
			createNameConstraintValidationState({}),
		);
		expect(result).toMatchObject({ ok: false, code: 'name_constraints_violated' });
	});

	it('directoryName excluded constraint with malformed derHex (line 1739)', async () => {
		const { parsedRoot, parsedLeaf } = await makeSelfSignedChain();
		// Leaf subject.derHex is valid SEQUENCE; constraint derHex has wrong tag
		// matchesDnConstraint → exact match fails → extractSequenceContent on both
		// subject is valid, constraint returns undefined → false → not excluded
		// But we also need it to fail via permittedSubtrees or excluded to verify coverage.
		// Use excludedSubtrees with the exact leaf subject derHex to actually exclude:
		// That takes a different code path. Use derHex="ab" (too short).
		const tamperedRoot = {
			...parsedRoot,
			nameConstraints: {
				excludedSubtrees: [{ base: { type: 'directoryName' as const, derHex: 'ab' } }],
			},
		};
		// With malformed excluded constraint, matchesDnConstraint returns false
		// (no exact match, extractSequenceContent returns undefined for the
		// constraint), so the name is NOT excluded → permitted → ok: true
		const result = await validateCandidatePath({
			chain: [parsedLeaf, tamperedRoot],
			allowSelfSignedLeaf: true,
		});
		expect(result.ok).toBe(true);
	});

	it('ignores tampered subject derHex during directoryName checks (line 1739 subject branch)', async () => {
		const { parsedRoot, parsedLeaf } = await makeSelfSignedChain();
		// Tamper the leaf's subject.derHex to be malformed
		const tamperedLeaf = {
			...parsedLeaf,
			subject: {
				...parsedLeaf.subject,
				derHex: 'ff02aabb', // wrong tag (0xff instead of 0x30)
			},
		};
		const tamperedRoot = {
			...parsedRoot,
			nameConstraints: {
				permittedSubtrees: [
					{ base: { type: 'directoryName' as const, derHex: parsedRoot.subject.derHex } },
				],
			},
		};
		const result = await validateCandidatePath({
			chain: [tamperedLeaf, tamperedRoot],
			allowSelfSignedLeaf: true,
		});
		expect(result.ok).toBe(true);
	});

	it('ignores malformed pathLength values in tampered ParsedCertificate input', async () => {
		const { parsedRoot, parsedLeaf } = await makeSelfSignedChain();
		const tamperedRoot = {
			...parsedRoot,
			basicConstraints: { ca: true, pathLength: -1 } as const,
		};
		const result = await validateCandidatePath({
			chain: [parsedLeaf, tamperedRoot],
			allowSelfSignedLeaf: true,
		});
		expect(result.ok).toBe(true);
	});

	it('ignores tampered validity dates in ParsedCertificate input', async () => {
		const { parsedRoot, parsedLeaf } = await makeSelfSignedChain();
		const tamperedLeaf = {
			...parsedLeaf,
			notBefore: new Date('invalid'),
		};
		const result = await validateCandidatePath({
			chain: [tamperedLeaf, parsedRoot],
			allowSelfSignedLeaf: true,
		});
		expect(result.ok).toBe(true);
	});

	it('ignores tampered EKU additions in ParsedCertificate validation input', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Tampered EKU Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Tampered EKU Root' },
			subject: { commonName: 'tampered-eku.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['clientAuth'],
				subjectAltNames: [{ type: 'dns', value: 'tampered-eku.example' }],
			},
		});
		const parsedRoot = unwrap(parseCertificatePem(root.certificate.pem));
		const parsedLeaf = unwrap(parseCertificatePem(leaf.pem));
		const result = await validateCandidatePath({
			chain: [{ ...parsedLeaf, extendedKeyUsage: ['serverAuth' as const] }, parsedRoot],
			purpose: 'serverAuth',
		});
		expect(result).toMatchObject({ ok: false, code: 'extended_key_usage_invalid' });
	});

	it('checkExtendedKeyUsage ignores tampered ParsedCertificate EKU fields', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Tampered EKU Check Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Tampered EKU Check Root' },
			subject: { commonName: 'tampered-eku-check.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				extendedKeyUsage: ['clientAuth'],
			},
		});
		const parsedRoot = unwrap(parseCertificatePem(root.certificate.pem));
		const parsedLeaf = unwrap(parseCertificatePem(leaf.pem));
		const result = checkExtendedKeyUsage(
			[{ ...parsedLeaf, extendedKeyUsage: ['serverAuth' as const] }, parsedRoot],
			'serverAuth',
		);
		expect(result).toMatchObject({ ok: false, code: 'leaf_eku_missing' });
	});

	it('trustAnchorFromCertificate reparses DER instead of trusting mutated fields', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Anchor Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const parsedRoot = unwrap(parseCertificatePem(root.certificate.pem));
		const anchor = trustAnchorFromCertificate({
			...parsedRoot,
			subject: {
				...parsedRoot.subject,
				values: { ...parsedRoot.subject.values, commonName: 'forged-anchor.example' },
			},
		});
		expect(anchor.subject.values.commonName).toBe(parsedRoot.subject.values.commonName);
	});

	it('trustAnchorFromCertificate throws stable errors for malformed ParsedCertificate DER', async () => {
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Anchor Error Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign', 'cRLSign'],
			},
		});
		const parsedRoot = unwrap(parseCertificatePem(root.certificate.pem));
		expect(() =>
			trustAnchorFromCertificate({ ...parsedRoot, der: Uint8Array.of(0xff, 0xff) }),
		).toThrow('certificate input is malformed');
	});

	it('validateCandidatePath fails closed for malformed ParsedCertificate DER', async () => {
		const { parsedRoot, parsedLeaf } = await makeSelfSignedChain();
		const result = await validateCandidatePath({
			chain: [{ ...parsedLeaf, der: Uint8Array.of(0xff, 0xff) }, parsedRoot],
			allowSelfSignedLeaf: true,
		});
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('checkExtendedKeyUsage fails closed for malformed ParsedCertificate DER', async () => {
		const { parsedRoot, parsedLeaf } = await makeSelfSignedChain();
		const result = checkExtendedKeyUsage(
			[{ ...parsedLeaf, der: Uint8Array.of(0xff, 0xff) }, parsedRoot],
			'serverAuth',
		);
		expect(result).toMatchObject({ ok: false, code: 'malformed' });
	});

	// --- parseIpAddressToBytes error paths (lines 1769, 1775) ---

	it('ignores tampered malformed IP SANs with wrong segment count (line 1769)', async () => {
		const { parsedRoot, parsedLeaf } = await makeSelfSignedChain();
		// Tamper leaf to have an IP SAN with invalid value (3 segments)
		const tamperedLeaf = {
			...parsedLeaf,
			subjectAltNames: [{ type: 'ip' as const, value: '1.2.3' }],
		};
		const tamperedRoot = {
			...parsedRoot,
			nameConstraints: {
				permittedSubtrees: [
					{
						base: {
							type: 'ip' as const,
							addressBytes: new Uint8Array([10, 0, 0, 0]),
							maskBytes: new Uint8Array([255, 0, 0, 0]),
						},
					},
				],
			},
		};
		const result = await validateCandidatePath({
			chain: [tamperedLeaf, tamperedRoot],
			allowSelfSignedLeaf: true,
		});
		expect(result.ok).toBe(true);
	});

	it('ignores tampered malformed IP SANs with non-numeric segments (line 1775)', async () => {
		const { parsedRoot, parsedLeaf } = await makeSelfSignedChain();
		const tamperedLeaf = {
			...parsedLeaf,
			subjectAltNames: [{ type: 'ip' as const, value: '1.2.3.abc' }],
		};
		const tamperedRoot = {
			...parsedRoot,
			nameConstraints: {
				permittedSubtrees: [
					{
						base: {
							type: 'ip' as const,
							addressBytes: new Uint8Array([10, 0, 0, 0]),
							maskBytes: new Uint8Array([255, 0, 0, 0]),
						},
					},
				],
			},
		};
		const result = await validateCandidatePath({
			chain: [tamperedLeaf, tamperedRoot],
			allowSelfSignedLeaf: true,
		});
		expect(result.ok).toBe(true);
	});

	it('ignores tampered malformed IP SANs with out-of-range segments (line 1775)', async () => {
		const { parsedRoot, parsedLeaf } = await makeSelfSignedChain();
		const tamperedLeaf = {
			...parsedLeaf,
			subjectAltNames: [{ type: 'ip' as const, value: '1.2.3.999' }],
		};
		const tamperedRoot = {
			...parsedRoot,
			nameConstraints: {
				permittedSubtrees: [
					{
						base: {
							type: 'ip' as const,
							addressBytes: new Uint8Array([10, 0, 0, 0]),
							maskBytes: new Uint8Array([255, 0, 0, 0]),
						},
					},
				],
			},
		};
		const result = await validateCandidatePath({
			chain: [tamperedLeaf, tamperedRoot],
			allowSelfSignedLeaf: true,
		});
		expect(result.ok).toBe(true);
	});

	// --- rankIssuerCandidates tiebreakers (lines 1078-1088) ---
	// Need multiple CA candidates with same subject DN, AKI scores tie,
	// then root scores tie, then order breaks the tie.

	it('ranks issuer candidates by AKI match, root status, then order', async () => {
		// Create two intermediates with same subject DN signed by different roots
		const rootA = await createSelfSignedCertificate({
			subject: { commonName: 'Rank Root A' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		const rootB = await createSelfSignedCertificate({
			subject: { commonName: 'Rank Root B' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		// Two intermediates with same subject but different issuers/keys
		const intKeysA = await generateKeyPair();
		const intA = await createCertificate({
			issuer: { commonName: 'Rank Root A' },
			subject: { commonName: 'Rank Intermediate' },
			publicKey: intKeysA.publicKey,
			signerPrivateKey: rootA.keyPair.privateKey,
			issuerCertificate: rootA.certificate.der,
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		const intKeysB = await generateKeyPair();
		const intB = await createCertificate({
			issuer: { commonName: 'Rank Root B' },
			subject: { commonName: 'Rank Intermediate' },
			publicKey: intKeysB.publicKey,
			signerPrivateKey: rootB.keyPair.privateKey,
			issuerCertificate: rootB.certificate.der,
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		// Leaf signed by intA
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Rank Intermediate' },
			subject: { commonName: 'rank-leaf.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: intKeysA.privateKey,
			issuerCertificate: intA.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'rank-leaf.example' }],
			},
		});
		// Provide both intermediates and both roots; intB is listed first
		// but intA has matching AKI, so it should be preferred
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			intermediates: [intB.pem, intA.pem],
			roots: [rootB.certificate.pem, rootA.certificate.pem],
		});
		expect(result.ok).toBe(true);
	});

	it('ranks by order when AKI and root status are identical', async () => {
		// Two intermediates with same subject, neither has SKI/AKI match
		// (both roots, both matching AKI or both not) — order tiebreaker
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Order Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		const intKeysA = await generateKeyPair();
		const intA = await createCertificate({
			issuer: { commonName: 'Order Root' },
			subject: { commonName: 'Order Intermediate' },
			publicKey: intKeysA.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		const intKeysB = await generateKeyPair();
		const intB = await createCertificate({
			issuer: { commonName: 'Order Root' },
			subject: { commonName: 'Order Intermediate' },
			publicKey: intKeysB.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		// Leaf signed by intA
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Order Intermediate' },
			subject: { commonName: 'order-leaf.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: intKeysA.privateKey,
			issuerCertificate: intA.der,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'order-leaf.example' }],
			},
		});
		// intA listed first → tried first → succeeds (intB would fail sig check)
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			intermediates: [intA.pem, intB.pem],
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(true);
	});

	// --- deep chain (line 874) and dead-end memoization (line 878) ---

	it('rankIssuerCandidates prefers root when AKI ties (line 1084)', async () => {
		// Root and non-root intermediate share subject DN "Root Pref CA".
		// Leaf has no AKI → AKI tie → falls through to root score comparison.
		// Root wins → line 1084 (return rootScore).
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Root Pref CA' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		// Non-root intermediate with same subject DN
		const fakeKeys = await generateKeyPair();
		const fakeInt = await createCertificate({
			issuer: { commonName: 'Some Other Issuer' },
			subject: { commonName: 'Root Pref CA' },
			publicKey: fakeKeys.publicKey,
			signerPrivateKey: fakeKeys.privateKey,
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		// Leaf with no AKI, issuer = "Root Pref CA"
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Root Pref CA' },
			subject: { commonName: 'rootpref-leaf.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'rootpref-leaf.example' }],
			},
		});
		// fakeInt listed first but root preferred (root score wins)
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			intermediates: [fakeInt.pem],
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(true);
	});

	it('rankIssuerCandidates falls through AKI tie to root tie to order (lines 1078-1088)', async () => {
		// Two intermediates with same subject DN. Leaf has NO AKI (omit issuerCertificate)
		// → AKI tie (both false). Neither intermediate is in the roots set → root tie.
		// Order tiebreaker decides: intA listed first → tried first.
		const root = await createSelfSignedCertificate({
			subject: { commonName: 'Order3 Root' },
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		const intKeysA = await generateKeyPair();
		const intA = await createCertificate({
			issuer: { commonName: 'Order3 Root' },
			subject: { commonName: 'Order3 Int' },
			publicKey: intKeysA.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		const intKeysB = await generateKeyPair();
		const intB = await createCertificate({
			issuer: { commonName: 'Order3 Root' },
			subject: { commonName: 'Order3 Int' },
			publicKey: intKeysB.publicKey,
			signerPrivateKey: root.keyPair.privateKey,
			issuerCertificate: root.certificate.der,
			extensions: {
				basicConstraints: { ca: true },
				keyUsage: ['keyCertSign'],
			},
		});
		// Leaf WITHOUT issuerCertificate → no AKI extension
		const leafKeys = await generateKeyPair();
		const leaf = await createCertificate({
			issuer: { commonName: 'Order3 Int' },
			subject: { commonName: 'order3-leaf.example' },
			publicKey: leafKeys.publicKey,
			signerPrivateKey: intKeysA.privateKey,
			extensions: {
				keyUsage: ['digitalSignature'],
				subjectAltNames: [{ type: 'dns', value: 'order3-leaf.example' }],
			},
		});
		// intA first → AKI tie → root tie → order wins → intA tried first → success
		const result = await verifyCertificateChain({
			leaf: leaf.pem,
			intermediates: [intA.pem, intB.pem],
			roots: [root.certificate.pem],
		});
		expect(result.ok).toBe(true);
	});
});

function rewriteCsrSubject(csrDer: Uint8Array, subjectDer: Uint8Array): Uint8Array {
	const [info, algorithm, signature] = readSequenceChildren(csrDer);
	if (info === undefined || algorithm === undefined || signature === undefined) {
		throw new Error('Malformed CertificationRequest');
	}
	const infoDer = sliceElement(csrDer, info);
	const rebuiltInfo = sequence(
		readSequenceChildren(infoDer).map((child, index) =>
			index === 1 ? subjectDer : sliceElement(infoDer, child),
		),
	);
	return sequence([rebuiltInfo, sliceElement(csrDer, algorithm), sliceElement(csrDer, signature)]);
}

describe('decode refusals at the verification entry points', () => {
	const teletexSubject = sequence([
		setOf([sequence([objectIdentifier(OIDS.commonName), tlv(0x14, Uint8Array.of(0xc1, 0x41))])]),
	]);

	it('lists every decode refusal code among the verify codes', () => {
		for (const code of DECODE_REFUSAL_CODES) {
			expect(VERIFY_ERROR_CODES).toContain(code);
		}
	});

	it('reports a certificate micro509 does not decode as unsupported', async () => {
		const chain = await issueChain();
		const unsupportedDer = rewriteCertificateSubject(chain.leaf.der, teletexSubject);
		const sources = {
			leaf: unsupportedDer,
			intermediates: [chain.intermediate.pem],
			roots: [chain.root.certificate.pem],
		};
		const unsupported = { ok: false, code: 'unsupported', index: 0 };
		expect(await buildCandidatePath(sources)).toMatchObject(unsupported);
		expect(await verifyCertificateChain(sources)).toMatchObject(unsupported);
		expect(await validateForTlsServer(sources)).toMatchObject(unsupported);
		const forged = { ...unwrap(parseCertificatePem(chain.leaf.pem)), der: unsupportedDer };
		expect(await validateCandidatePath({ chain: [forged] })).toMatchObject(unsupported);
		expect(checkExtendedKeyUsage([forged], 'serverAuth')).toMatchObject(unsupported);
		expect(
			matchServiceIdentity({
				certificate: forged,
				serviceIdentity: { type: 'dns', value: 'verify.example' },
			}),
		).toMatchObject({ ok: false, code: 'unsupported' });
		let thrown: unknown;
		try {
			trustAnchorFromCertificate(forged);
		} catch (error) {
			thrown = error;
		}
		expect(isResultError(thrown) ? thrown.code : undefined).toBe('unsupported');
	});

	it('names the intermediates or roots entry micro509 does not decode', async () => {
		const chain = await issueChain();
		const unsupportedDer = rewriteCertificateSubject(chain.intermediate.der, teletexSubject);
		const leafRefusal = await buildCandidatePath({
			leaf: rewriteCertificateSubject(chain.leaf.der, teletexSubject),
			intermediates: [chain.intermediate.pem],
			roots: [chain.root.certificate.pem],
		});
		expect(leafRefusal).toMatchObject({ ok: false, code: 'unsupported', index: 0 });
		expect(leafRefusal.ok ? undefined : leafRefusal.details?.source).toBeUndefined();
		for (const [sources, source] of [
			[
				{
					leaf: chain.leaf.pem,
					intermediates: [chain.intermediate.pem, unsupportedDer],
					roots: [chain.root.certificate.pem],
				},
				{ kind: 'intermediates', position: 1 },
			],
			[
				{
					leaf: chain.leaf.pem,
					intermediates: [chain.intermediate.pem],
					roots: [chain.root.certificate.pem, unsupportedDer],
				},
				{ kind: 'roots', position: 1 },
			],
		] as const) {
			const expected = { ok: false, code: 'unsupported', details: { source } };
			expect(await buildCandidatePath(sources)).toMatchObject(expected);
			expect(await verifyCertificateChain(sources)).toMatchObject(expected);
		}
		expect(
			await verifyCertificateChain({
				leaf: chain.leaf.pem,
				intermediates: [chain.intermediate.pem, Uint8Array.of(0x30, 0x03, 0x02)],
				roots: [chain.root.certificate.pem],
			}),
		).toMatchObject({
			ok: false,
			code: 'malformed',
			details: { source: { kind: 'intermediates', position: 1 } },
		});
	});

	it('reports the index of the chain element micro509 does not decode', async () => {
		const chain = await issueChain();
		const parsed = [chain.leaf.pem, chain.intermediate.pem, chain.root.certificate.pem].map((pem) =>
			unwrap(parseCertificatePem(pem)),
		);
		for (const index of [1, 2]) {
			const forgedChain = parsed.map((certificate, position) =>
				position === index
					? { ...certificate, der: rewriteCertificateSubject(certificate.der, teletexSubject) }
					: certificate,
			);
			const unsupported = { ok: false, code: 'unsupported', index };
			expect(await validateCandidatePath({ chain: forgedChain })).toMatchObject(unsupported);
			expect(checkExtendedKeyUsage(forgedChain, 'serverAuth')).toMatchObject(unsupported);
		}
	});

	it('reports a CSR micro509 does not decode as unsupported', async () => {
		const keyPair = await generateKeyPair({ kind: 'ed25519' });
		const csr = await createCertificateSigningRequest({
			subject: { commonName: 'teletex-csr.example' },
			publicKey: keyPair.publicKey,
			signerPrivateKey: keyPair.privateKey,
		});
		expect(
			await verifyCertificateSigningRequest(rewriteCsrSubject(csr.der, teletexSubject)),
		).toMatchObject({ ok: false, code: 'unsupported' });
	});

	it('reports a certificate over a decoding limit as limit_exceeded', async () => {
		const { certificate, keyPair } = await createSelfSignedCertificate({
			subject: { commonName: 'arc-bound.example' },
			extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign'] },
		});
		const overlongArc = Uint8Array.of(0x2a, ...new Array<number>(64).fill(0xff), 0x7f);
		const leaf = await appendCertificateExtensions(certificate.der, keyPair.privateKey, [
			sequence([tlv(0x06, overlongArc), octetString(nullValue())]),
		]);
		expect(
			await verifyCertificateChain({ leaf, roots: [certificate.pem], allowSelfSignedLeaf: true }),
		).toMatchObject({ ok: false, code: 'limit_exceeded', index: 0 });
	});
});
