import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import { signData } from '#micro509/crypto';
import {
	extractAlternateCertificates,
	FOWL_FORBIDDEN_ISSUER_EXTENSION_OIDS,
} from '#micro509/experimental';
import {
	bitString,
	bool,
	concatBytes,
	explicitContext,
	integerFromNumber,
	nullValue,
	objectIdentifier,
	octetString,
	readSequenceChildren,
	sequence,
	tlv,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import { pemDecodeOrThrow } from '#micro509/pem';
import { unwrap } from '#micro509/result';
import { createCertificateRevocationList } from '#micro509/revocation';
import { verifyCertificateChain } from '#micro509/verify';
import {
	createSelfSignedCertificate,
	encodeExtension,
	encodeSubjectAltName,
	parseCertificateDer,
} from '#micro509/x509';
import { extractFowlCandidates } from '#micro509/x509/fowl';
import { fixturesDir } from '#test/helpers';
import { callUntyped } from '#test/helpers/assertions';
import { fieldAt, hexToBytes, sliceElement } from '#test/helpers/der';

const dir = `${fixturesDir}/fowl`;
const vectors: readonly {
	readonly outer: string;
	readonly alternates: readonly string[];
}[] = JSON.parse(readFileSync(`${dir}/test-vectors.json`, 'utf8'));

function fixture(path: string): Uint8Array {
	return pemDecodeOrThrow('CERTIFICATE', readFileSync(`${dir}/${path}`, 'utf8'));
}
function outer(name: string): Uint8Array {
	return fixture(`cases/${name}/outer.pem`);
}

// Appendix B specifies the exact outputs. Assert the particular rejection boundary too.
const rejectedByParser = new Set([
	'invalid-outer-version-v2',
	'invalid-outer-sigalg-mismatch',
	'invalid-duplicate-sct-extension',
]);
const malformedList = new Set([
	'invalid-sct-extension-trailing-bytes',
	'invalid-sct-list-trailing-bytes',
	'invalid-sct-empty-entry',
]);

describe('FOWL draft 03 Appendix B', () => {
	for (const vector of vectors) {
		const name = vector.outer.split('/')[1];
		if (!name) throw new Error('Invalid vector path');
		it(name, () => {
			const der = fixture(vector.outer);
			const parsed = parseCertificateDer(der);
			if (rejectedByParser.has(name)) {
				expect(parsed).toMatchObject({ code: 'malformed' });
				expect(extractAlternateCertificates(der)).toMatchObject({ code: 'malformed' });
				expect(vector.alternates).toEqual([]);
				return;
			}
			const input = unwrap(parsed);
			const result = extractAlternateCertificates(input);
			expect(input.der).toEqual(der);
			if (malformedList.has(name)) {
				expect(result).toMatchObject({ code: 'malformed' });
				expect(vector.alternates).toEqual([]);
				return;
			}
			const actual = unwrap(result);
			expect(actual.map((cert) => cert.der)).toEqual(vector.alternates.map(fixture));
			for (const cert of actual) {
				expect(cert.subjectPublicKeyInfoDer).toEqual(input.subjectPublicKeyInfoDer);
				expect(cert.extensions.at(-1)).toMatchObject({
					oid: OIDS.outerCertificateBinding,
					critical: false,
				});
				expect(unwrap(extractAlternateCertificates(cert))).toEqual([]);
			}
		});
	}
});

function fields(der: Uint8Array): Uint8Array[] {
	return readSequenceChildren(der).map((child) => sliceElement(der, child));
}

function vector16(bytes: Uint8Array) {
	return concatBytes([Uint8Array.of(bytes.length >>> 8, bytes.length & 255), bytes]);
}

// The minimal pair shares just the version, validity, subject and SPKI.
const minimal = unwrap(parseCertificateDer(outer('minimal-extensions')));
const expected = unwrap(parseCertificateDer(fixture('cases/minimal-extensions/alt-0.pem')));
function alternateInfo(extensions: Uint8Array[] = [], signature = expected.signatureValue) {
	return sequence([
		...fields(expected.tbsCertificateDer).slice(1, 4),
		integerFromNumber(0),
		sequence(extensions),
		bitString(signature),
	]);
}

function item(info: Uint8Array) {
	return concatBytes([Uint8Array.of(0x3e, 0xa8), vector16(info)]);
}

function withList(entries: Uint8Array[], trailing = new Uint8Array()) {
	const list = vector16(concatBytes([...entries.map(vector16), trailing]));
	const sct = encodeExtension(OIDS.embeddedSctCtV1, octetString(list));
	const tbs = sequence([
		...fields(minimal.tbsCertificateDer).slice(0, -1),
		explicitContext(3, sequence([sct])),
	]);
	return sequence([tbs, ...fields(minimal.der).slice(1)]);
}

describe('FOWL extraction boundaries', () => {
	it('skips unknown and malformed entries independently and preserves order', () => {
		const good = item(alternateInfo());
		const malformed = item(sequence([nullValue()]));
		const unknown = Uint8Array.of(0x3e);
		const truncated = Uint8Array.of(0x3e, 0xa8, 0, 2, 0);
		const der = withList([unknown, good, malformed, truncated, good]);
		expect(unwrap(extractAlternateCertificates(der)).map((c) => c.der)).toEqual([
			expected.der,
			expected.der,
		]);
		expect(extractAlternateCertificates(der, { maxCandidates: 3 })).toMatchObject({
			code: 'limit_exceeded',
		});
		expect(unwrap(extractAlternateCertificates(der, { maxCandidates: 4 }))).toHaveLength(2);
	});

	it('discards partial output when the list itself is truncated', () => {
		for (const trailing of [Uint8Array.of(0), Uint8Array.of(0, 5, 0)]) {
			const der = withList([item(alternateInfo())], trailing);
			expect(extractAlternateCertificates(der)).toMatchObject({ code: 'malformed' });
		}
	});

	it('checks trailing SCT framing before an earlier candidate can refuse decoding', () => {
		const algorithm = sequence([objectIdentifier('2.999.1'), tlv(0x0e, Uint8Array.of(0x31))]);
		const unsupported = item(sequence(fields(alternateInfo()).with(1, algorithm)));
		const der = withList([unsupported], Uint8Array.of(0));
		expect(extractAlternateCertificates(der)).toMatchObject({ code: 'malformed' });
		expect(extractAlternateCertificates(der, { maxCandidates: 0 })).toMatchObject({
			code: 'malformed',
		});
	});

	it('requires the ordinary parser to accept known issuer extensions copied into the binding', () => {
		const tbs = fields(minimal.tbsCertificateDer);
		const sct = fields(fieldAt(minimal.tbsCertificateDer, 7).value);
		// AKI issuer and serial must be present together.
		const invalid = encodeExtension(
			OIDS.authorityKeyIdentifier,
			sequence([tlv(0x82, Uint8Array.of(1))]),
		);
		const updated = explicitContext(3, sequence([invalid, ...sct]));
		const der = sequence([sequence(tbs.with(7, updated)), ...fields(minimal.der).slice(1)]);
		expect(parseCertificateDer(der)).toMatchObject({ code: 'malformed' });
		expect(extractAlternateCertificates(der)).toMatchObject({ code: 'malformed' });
	});

	it('enforces the attempt limit and the cumulative DER byte limit without truncating', () => {
		const der = outer('multiple-alternates');
		const total =
			der.length + unwrap(extractAlternateCertificates(der)).reduce((n, c) => n + c.der.length, 0);
		expect(
			unwrap(extractAlternateCertificates(der, { maxBytes: total, maxCandidates: 2 })),
		).toHaveLength(2);
		for (const options of [
			{ maxBytes: der.length - 1 },
			{ maxBytes: total - 1 },
			{ maxCandidates: 1 },
		]) {
			expect(extractAlternateCertificates(der, options)).toMatchObject({ code: 'limit_exceeded' });
		}
		const entries = Array.from({ length: 9 }, () => item(Uint8Array.of(1)));
		expect(extractAlternateCertificates(withList(entries))).toMatchObject({
			code: 'limit_exceeded',
		});
		expect(
			unwrap(extractAlternateCertificates(outer('no-alternate-scts'), { maxCandidates: 0 })),
		).toEqual([]);
	});

	it('does not trust cached metadata or alias input and output bytes', () => {
		const parsed = unwrap(parseCertificateDer(minimal.der));
		const altered = { ...parsed, extensions: [], version: 1, serialNumberHex: '00' };
		const result = unwrap(extractAlternateCertificates(altered));
		parsed.der.fill(0);
		expect(result[0]?.der).toEqual(expected.der);
		expect(extractAlternateCertificates(parsed)).toMatchObject({ code: 'malformed' });
	});

	it('budgets long-form lengths when the outer issuer extensions move into the binding', () => {
		const tbs = fields(minimal.tbsCertificateDer);
		const extensions = fields(fieldAt(minimal.tbsCertificateDer, 7).value);
		const large = encodeExtension('2.999.42', octetString(new Uint8Array(65_536)));
		const updated = explicitContext(3, sequence([large, ...extensions]));
		const der = sequence([sequence(tbs.with(7, updated)), ...fields(minimal.der).slice(1)]);
		const [alternate] = unwrap(extractAlternateCertificates(der));
		if (!alternate) throw new Error('Missing alternate');
		expect(alternate.extensions.at(-1)?.valueDer.length).toBeGreaterThan(65_536);
		const maxBytes = der.length + alternate.der.length;
		expect(unwrap(extractAlternateCertificates(der, { maxBytes }))[0]?.der).toEqual(alternate.der);
		expect(extractAlternateCertificates(der, { maxBytes: maxBytes - 1 })).toMatchObject({
			code: 'limit_exceeded',
		});

		// The error code alone cannot distinguish refusal before assembly from refusal after it.
		const assembled: Uint8Array[] = [];
		const extract = (budget: number) =>
			extractFowlCandidates(
				der,
				1,
				budget,
				new Set(FOWL_FORBIDDEN_ISSUER_EXTENSION_OIDS),
				(parts) => {
					const bytes = concatBytes(parts);
					assembled.push(bytes);
					return bytes;
				},
			);
		expect(() => extract(maxBytes - 1)).toThrow();
		expect(assembled).toHaveLength(0);
		extract(maxBytes);
		expect(assembled).toEqual([alternate.der]);
	});

	it('accepts unknown critical issuer extensions during extraction and applies optional local restrictions on both sides', () => {
		const unknown = encodeExtension('2.999.42', nullValue(), true);
		const [cert] = unwrap(extractAlternateCertificates(withList([item(alternateInfo([unknown]))])));
		expect(cert?.extensions[0]).toMatchObject({ oid: '2.999.42', critical: true });
		const der = outer('unrecognized-issuer-extensions');
		for (const oid of ['2.999.1', '2.999.02']) {
			expect(
				unwrap(
					extractAlternateCertificates(der, {
						forbiddenIssuerExtensionOids: [...FOWL_FORBIDDEN_ISSUER_EXTENSION_OIDS, oid],
					}),
				),
			).toEqual([]);
		}
	});

	it('checks SANs added and removed without relying on duplicate OID rejection', () => {
		const san = encodeExtension(
			OIDS.subjectAltName,
			sequence([encodeSubjectAltName({ type: 'dns', value: 'alternate.example' })]),
		);
		for (const der of [outer('forbidden-outer-san'), withList([item(alternateInfo([san]))])]) {
			expect(unwrap(extractAlternateCertificates(der))).toEqual([]);
			expect(
				unwrap(extractAlternateCertificates(der, { forbiddenIssuerExtensionOids: [] })),
			).toHaveLength(1);
		}
		// This published vector also duplicates the common SAN, independently invalid.
		expect(
			unwrap(
				extractAlternateCertificates(outer('forbidden-alt-san'), {
					forbiddenIssuerExtensionOids: [],
				}),
			),
		).toEqual([]);
	});

	it('rejects malformed issuer extensions and repeated binding OIDs', () => {
		const invalid = [
			nullValue(),
			sequence([integerFromNumber(1), octetString(nullValue())]),
			sequence([objectIdentifier('2.999.1'), bool(false), octetString(nullValue())]),
			encodeExtension(OIDS.outerCertificateBinding, sequence([])),
		];
		for (const ext of invalid) {
			expect(unwrap(extractAlternateCertificates(withList([item(alternateInfo([ext]))])))).toEqual(
				[],
			);
		}
	});

	it('rejects a non-minimal outer serial before constructing its binding', () => {
		const serial = tlv(0x02, Uint8Array.of(0, 1));
		const tbs = sequence(fields(minimal.tbsCertificateDer).with(1, serial));
		const der = sequence([tbs, ...fields(minimal.der).slice(1)]);
		expect(extractAlternateCertificates(der)).toMatchObject({ code: 'malformed' });
	});

	it('counts rejected reconstructions toward the byte budget', () => {
		const repeated = encodeExtension(OIDS.outerCertificateBinding, sequence([]));
		const der = withList([item(alternateInfo([repeated])), item(alternateInfo())]);
		expect(unwrap(extractAlternateCertificates(der))).toHaveLength(1);
		expect(
			extractAlternateCertificates(der, { maxBytes: der.length + expected.der.length }),
		).toMatchObject({ code: 'limit_exceeded' });
	});

	it('checks the entire DER framing and field tags of AlternateIssuerInfo', () => {
		const info = alternateInfo();
		const badTag = sequence(fields(info).with(3, tlv(0x04, fieldAt(info, 3).value)));
		const badDer = sequence(fields(info).with(0, tlv(0x02, Uint8Array.of(0, 1))));
		const badCount = sequence(fields(info).with(3, tlv(0x02, Uint8Array.of(0, 0))));
		const extra = sequence([...fields(info), nullValue()]);
		expect(
			unwrap(extractAlternateCertificates(withList([badTag, badDer, badCount, extra].map(item)))),
		).toEqual([]);
	});

	it('refuses unsupported DER in either signature algorithm without partial results', () => {
		// An opaque algorithm parameter of type TIME (UNIVERSAL 14) cannot be checked for DER.
		const algorithm = sequence([objectIdentifier('2.999.1'), tlv(0x0e, Uint8Array.of(0x31))]);
		const tbs = sequence(fields(minimal.tbsCertificateDer).with(2, algorithm));
		const outerDer = sequence([tbs, algorithm, bitString(minimal.signatureValue)]);
		const info = sequence(fields(alternateInfo()).with(1, algorithm));
		const withSibling = withList([item(alternateInfo()), item(info)]);
		for (const input of [withSibling, outerDer]) {
			expect(extractAlternateCertificates(input)).toMatchObject({ ok: false, code: 'unsupported' });
		}
	});

	it('propagates DER decoder limits without returning a partial list', () => {
		let nested = nullValue();
		for (let i = 0; i < 65; i++) nested = sequence([nested]);
		const result = extractAlternateCertificates(withList([item(alternateInfo()), item(nested)]));
		expect(result).toMatchObject({ code: 'limit_exceeded' });
	});

	it('refuses untyped input with a structured error', () => {
		expect(callUntyped(extractAlternateCertificates, null)).toMatchObject({ code: 'malformed' });
		expect(callUntyped(extractAlternateCertificates, minimal, null)).toMatchObject({
			code: 'invalid_options',
		});
		expect(
			callUntyped(extractAlternateCertificates, minimal, { forbiddenIssuerExtensionOids: [1] }),
		).toMatchObject({ code: 'invalid_options' });
	});

	it('rejects invalid work limits and issuer policy', () => {
		for (const options of [
			{ maxCandidates: -1 },
			{ maxCandidates: NaN },
			{ maxBytes: 0 },
			{ maxBytes: 1.5 },
			{ forbiddenIssuerExtensionOids: ['3.0'] },
		]) {
			expect(extractAlternateCertificates(minimal, options)).toMatchObject({
				code: 'invalid_options',
			});
		}
	});

	it('requires explicit selection to verify an independently signed alternate', async () => {
		const ca = await createSelfSignedCertificate({
			subject: { commonName: 'Alternate CA P-384' },
			algorithm: { kind: 'ecdsa', curve: 'P-384' },
			validity: { notBefore: minimal.notBefore, notAfter: minimal.notAfter },
			extensions: { basicConstraints: { ca: true }, keyUsage: ['keyCertSign', 'cRLSign'] },
		});
		expect(unwrap(extractAlternateCertificates(ca.certificate.der))).toEqual([]);
		const signed = await signData(ca.keyPair.privateKey, expected.tbsCertificateDer);
		const input = withList([item(alternateInfo([], signed.signature))]);
		const policy = { roots: [ca.certificate.der], at: new Date('2026-01-01T00:00:00Z') };
		const received = unwrap(parseCertificateDer(input));
		const transportBinding = await crypto.subtle.digest('SHA-256', new Uint8Array(input));
		const direct = await verifyCertificateChain({ ...policy, leaf: input });
		expect(direct).toMatchObject({ ok: false, code: 'no_trusted_root' });
		const [alternate] = unwrap(extractAlternateCertificates(input));
		if (!alternate) throw new Error('Missing alternate');
		const verified = unwrap(await verifyCertificateChain({ ...policy, leaf: alternate.der }));
		expect(verified.leaf.der).toEqual(alternate.der);
		expect(verified.leaf.der).not.toEqual(input);
		expect(verified.leaf.issuer.values.commonName).toBe('Alternate CA P-384');
		expect(received.issuer.values.commonName).toBe('Outer CA');
		expect(verified.leaf.serialNumberHex).not.toBe(received.serialNumberHex);
		expect(await crypto.subtle.digest('SHA-256', new Uint8Array(received.der))).toEqual(
			transportBinding,
		);
		expect(await crypto.subtle.digest('SHA-256', new Uint8Array(verified.leaf.der))).not.toEqual(
			transportBinding,
		);

		// Only the alternate issuer and serial govern the explicitly selected target.
		async function checkRevocation(serialNumberHex: string) {
			const thisUpdate = new Date('2025-12-31T12:00:00Z');
			const crl = await createCertificateRevocationList({
				issuer: { commonName: 'Alternate CA P-384' },
				signerPrivateKey: ca.keyPair.privateKey,
				issuerCertificate: ca.certificate.der,
				crlNumber: 1,
				thisUpdate,
				nextUpdate: new Date('2026-01-02T00:00:00Z'),
				revokedCertificates: [
					{ serialNumber: hexToBytes(serialNumberHex), revocationDate: thisUpdate },
				],
			});
			return verifyCertificateChain({
				...policy,
				leaf: verified.leaf.der,
				revocation: { crls: [crl.der], policy: { mode: 'hard-fail' } },
			});
		}
		expect(await checkRevocation(received.serialNumberHex)).toMatchObject({ ok: true });
		expect(await checkRevocation(verified.leaf.serialNumberHex)).toMatchObject({
			code: 'certificate_revoked',
		});

		// The outer serial does not become the alternate serial, but its binding is signed.
		const changed = sequence(fields(received.tbsCertificateDer).with(1, integerFromNumber(42)));
		const tampered = sequence([changed, ...fields(input).slice(1)]);
		const [candidate] = unwrap(extractAlternateCertificates(tampered));
		if (!candidate) throw new Error('Missing modified alternate');
		expect(candidate.serialNumberHex).toBe(verified.leaf.serialNumberHex);
		expect(await verifyCertificateChain({ ...policy, leaf: candidate.der })).toMatchObject({
			code: 'signature_invalid',
		});
	});
});
