import { describe, expect, it } from 'bun:test';
import {
	categorizePemBlocks,
	categorizePemBlocksOrThrow,
	createCertificateSigningRequest,
	createSelfSignedCertificate,
	generateKeyPair,
	parseCertificateChainPem,
	parseCertificateChainPemOrThrow,
	pemDecode,
	pemDecodeOrThrow,
	pemEncode,
	splitPemBlocks,
	splitPemBlocksOrThrow,
} from '#micro509';
import type { PemDecodeOptions } from '#micro509/pem';
import { pemDecode as subpathDecode } from '#micro509/pem';

describe('pem', () => {
	it('splits mixed PEM bundles by label', async () => {
		const certificate = await createSelfSignedCertificate({
			subject: { commonName: 'bundle.example' },
		});
		const csr = await createCertificateSigningRequest({
			subject: { commonName: 'bundle.example' },
			publicKey: certificate.keyPair.publicKey,
			signerPrivateKey: certificate.keyPair.privateKey,
		});
		const privateKeyPem = await certificate.keyPair.exportPkcs8Pem();
		const bundle = `${certificate.certificate.pem}\n${csr.pem}\n${privateKeyPem}`;

		expect(splitPemBlocksOrThrow(bundle).map((block) => block.label)).toEqual([
			'CERTIFICATE',
			'CERTIFICATE REQUEST',
			'PRIVATE KEY',
		]);
		expect(categorizePemBlocksOrThrow(bundle)).toMatchObject({
			certificates: [{ label: 'CERTIFICATE' }],
			certificateRequests: [{ label: 'CERTIFICATE REQUEST' }],
			privateKeys: [{ label: 'PRIVATE KEY' }],
			publicKeys: [],
			others: [],
		});
	});

	it('categorizes public and unknown PEM blocks from text and from blocks', async () => {
		const keyPair = await generateKeyPair({ kind: 'ed25519' });
		const publicPem = await keyPair.exportSpkiPem();
		const unknownPem = '-----BEGIN SOMETHING-----\nAQID\n-----END SOMETHING-----';
		const bundle = `${publicPem}\n${unknownPem}`;

		expect(categorizePemBlocksOrThrow(bundle)).toMatchObject({
			publicKeys: [{ label: 'PUBLIC KEY' }],
			others: [{ label: 'SOMETHING' }],
		});
		expect(categorizePemBlocksOrThrow(splitPemBlocksOrThrow(bundle))).toMatchObject({
			publicKeys: [{ label: 'PUBLIC KEY' }],
			others: [{ label: 'SOMETHING' }],
		});
		expect(() => pemDecodeOrThrow('CERTIFICATE', publicPem)).toThrow('Invalid PEM for CERTIFICATE');
	});

	it('rejects single-line PEM envelopes', () => {
		const pem = '-----BEGIN CERTIFICATE-----AQID-----END CERTIFICATE-----';
		expect(() => pemDecodeOrThrow('CERTIFICATE', pem)).toThrow('Invalid PEM for CERTIFICATE');
	});

	it('rejects malformed base64 inside PEM envelopes with stable errors', () => {
		const pem = '-----BEGIN CERTIFICATE-----\n@@@@\n-----END CERTIFICATE-----';
		expect(() => pemDecodeOrThrow('CERTIFICATE', pem)).toThrow('Invalid PEM for CERTIFICATE');
	});

	it('pemDecodeOrThrow tolerates harmless whitespace around base64 body lines', () => {
		const pem = '-----BEGIN CERTIFICATE-----\n AQID \n-----END CERTIFICATE-----';
		expect(Array.from(pemDecodeOrThrow('CERTIFICATE', pem))).toEqual([1, 2, 3]);
	});

	it('pemDecodeOrThrow tolerates embedded horizontal whitespace inside base64 body lines', () => {
		const pem = '-----BEGIN CERTIFICATE-----\nAQ I\tD\n-----END CERTIFICATE-----';
		expect(Array.from(pemDecodeOrThrow('CERTIFICATE', pem))).toEqual([1, 2, 3]);
	});

	it('pemDecodeOrThrow tolerates whitespace-only separator lines inside the body', () => {
		const pem = '-----BEGIN CERTIFICATE-----\nAQID\n \t\n-----END CERTIFICATE-----';
		expect(Array.from(pemDecodeOrThrow('CERTIFICATE', pem))).toEqual([1, 2, 3]);
	});

	it('splitPemBlocksOrThrow rejects truncated trailing PEM blocks instead of dropping them', async () => {
		const certificate = await createSelfSignedCertificate({
			subject: { commonName: 'truncated-pem.example' },
		});
		const malformedBundle = `${certificate.certificate.pem}\n-----BEGIN CERTIFICATE-----\nAQID`;
		expect(() => splitPemBlocksOrThrow(malformedBundle)).toThrow('Malformed PEM block');
	});

	it('splitPemBlocksOrThrow keeps adjacent concatenated PEM blocks working', async () => {
		const first = await createSelfSignedCertificate({
			subject: { commonName: 'adjacent-first.example' },
		});
		const second = await createSelfSignedCertificate({
			subject: { commonName: 'adjacent-second.example' },
		});
		const adjacentBundle = `${first.certificate.pem}${second.certificate.pem}`;
		expect(splitPemBlocksOrThrow(adjacentBundle).map((block) => block.label)).toEqual([
			'CERTIFICATE',
			'CERTIFICATE',
		]);
	});

	it('splitPemBlocksOrThrow still ignores non-PEM text between blocks', async () => {
		const certificate = await createSelfSignedCertificate({
			subject: { commonName: 'noise-between.example' },
		});
		const csr = await createCertificateSigningRequest({
			subject: { commonName: 'noise-between.example' },
			publicKey: certificate.keyPair.publicKey,
			signerPrivateKey: certificate.keyPair.privateKey,
		});
		const bundle = `${certificate.certificate.pem}\nnot pem text\n${csr.pem}`;
		expect(splitPemBlocksOrThrow(bundle).map((block) => block.label)).toEqual([
			'CERTIFICATE',
			'CERTIFICATE REQUEST',
		]);
	});

	it('parseCertificateChainPem rejects malformed trailing PEM blocks instead of silently shrinking bundles', async () => {
		const first = await createSelfSignedCertificate({
			subject: { commonName: 'first-chain.example' },
		});
		const second = await createSelfSignedCertificate({
			subject: { commonName: 'second-chain.example' },
		});
		const malformedBundle = `${first.certificate.pem}\n${second.certificate.pem}\n-----BEGIN CERTIFICATE-----\nAQID`;
		const result = parseCertificateChainPem(malformedBundle);
		expect(result.ok).toBe(false);
		if (!result.ok) {
			expect(result.code).toBe('malformed');
		}
		expect(() => parseCertificateChainPemOrThrow(malformedBundle)).toThrow('Malformed PEM block');
	});

	it('splitPemBlocksOrThrow resists polynomial ReDoS on many unclosed BEGIN markers', () => {
		// Pathological input: thousands of BEGIN openers with no matching END.
		// The previous lazy-body regex was O(n^2) here and would hang; the linear
		// indexOf scan completes in milliseconds.
		const malicious = '-----BEGIN A-----\n'.repeat(100_000);
		const start = performance.now();
		expect(() => splitPemBlocksOrThrow(malicious)).toThrow('Malformed PEM block');
		expect(performance.now() - start).toBeLessThan(1000);
	});
});

describe('pem Result forms', () => {
	it('pemDecode returns ok for valid PEM and malformed for label mismatch', () => {
		const pem = pemEncode('TEST DATA', Uint8Array.of(1, 2, 3));
		const ok = pemDecode('TEST DATA', pem);
		expect(ok.ok).toBe(true);
		if (ok.ok) {
			expect(new Uint8Array(ok.value)).toEqual(Uint8Array.of(1, 2, 3));
		}
		const bad = pemDecode('PRIVATE KEY', pem);
		expect(bad.ok).toBe(false);
		if (!bad.ok) {
			expect(bad.code).toBe('malformed');
		}
	});

	it('splitPemBlocks returns ok for bundles and malformed for truncated blocks', () => {
		const bundle = pemEncode('CERTIFICATE', Uint8Array.of(1));
		const ok = splitPemBlocks(bundle);
		expect(ok.ok).toBe(true);
		if (ok.ok) {
			expect(ok.value.map((block) => block.label)).toEqual(['CERTIFICATE']);
		}
		const bad = splitPemBlocks('-----BEGIN CERTIFICATE-----\nAAAA');
		expect(bad.ok).toBe(false);
		if (!bad.ok) {
			expect(bad.code).toBe('malformed');
		}
	});

	it('categorizePemBlocks returns ok with categories and malformed for stray markers', () => {
		const bundle = pemEncode('CERTIFICATE', Uint8Array.of(1));
		const ok = categorizePemBlocks(bundle);
		expect(ok.ok).toBe(true);
		if (ok.ok) {
			expect(ok.value.certificates).toHaveLength(1);
		}
		const bad = categorizePemBlocks('-----END CERTIFICATE-----');
		expect(bad.ok).toBe(false);
		if (!bad.ok) {
			expect(bad.code).toBe('malformed');
		}
	});
});

describe('whole-input PEM decoding', () => {
	const label = 'TEST DATA';
	const der = Uint8Array.of(1, 2, 3, 4);
	const begin = `-----BEGIN ${label}-----`;
	const end = `-----END ${label}-----`;
	const pem = `${begin}\nAQID\nBA==\n${end}\n`;
	const options: PemDecodeOptions = { wholeInput: true };

	it.each(['\n', '\r\n'])('accepts %j with or without a final newline', (eol) => {
		const withNewline = pem.replaceAll('\n', eol);
		const withoutNewline = withNewline.slice(0, -eol.length);
		for (const input of [withNewline, withoutNewline]) {
			expect(subpathDecode(label, input, options)).toEqual({ ok: true, value: der });
			expect(pemDecodeOrThrow(label, input, options)).toEqual(der);
		}
	});

	it('allows LF and CRLF in the same block', () => {
		const mixed = `${begin}\r\nAQID\nBA==\r\n${end}\n`;
		expect(pemDecode(label, mixed, options)).toEqual({
			ok: true,
			value: der,
		});
	});

	it.each([
		['leading text', `comment\n${pem}`],
		['trailing text', `${pem}comment`],
		['leading blank line', `\n${pem}`],
		['extra final newline', `${pem}\n`],
		['leading horizontal whitespace', ` \t${pem}`],
		['trailing horizontal whitespace', `${pem.trimEnd()} \t\n`],
		['whitespace after BEGIN', `${begin} \t\nAQID\nBA==\n${end}\n`],
		['whitespace before END', `${begin}\nAQID\nBA==\n \t${end}\n`],
		['leading BOM', `\uFEFF${pem}`],
		['bare CR', pem.replaceAll('\n', '\r')],
		['bare CR after END', `${pem.trimEnd()}\r`],
		['concatenated blocks', pem + pem],
		['mixed-label bundle', pem + pemEncode('PUBLIC KEY', der)],
		['wrong label', pemEncode('PUBLIC KEY', der)],
		['mismatched end marker', pem.replace('END TEST DATA', 'END PUBLIC KEY')],
		['body whitespace', pem.replace('AQID', 'AQ ID')],
		['blank body line', `${begin}\n\nAQID\nBA==\n${end}\n`],
		['empty body', pemEncode(label, Uint8Array.of())],
		['noncanonical base64', pem.replace('BA==', 'BB==')],
	])('rejects %s', (_reason, input) => {
		expect(pemDecode(label, input, options)).toMatchObject({ ok: false, code: 'malformed' });
	});

	it('retains the default decoder and bundle scanner behavior', () => {
		const input = `comment\n${pem}`;
		expect(pemDecode(label, input)).toEqual({ ok: true, value: der });
		expect(pemDecode(label, input, { wholeInput: false })).toEqual({ ok: true, value: der });
		expect(pemDecode(label, pemEncode(label, Uint8Array.of()))).toEqual({
			ok: true,
			value: Uint8Array.of(),
		});
		expect(splitPemBlocksOrThrow(`${input}note\n${pem}`).map((block) => block.label)).toEqual([
			label,
			label,
		]);
	});
});

describe('RFC 7468 conformance', () => {
	const der = Uint8Array.of(1, 2, 3);

	it('decodes CR-only and CRLF newline conventions', () => {
		const lf = pemEncode('CERTIFICATE', der);
		const crOnly = lf.replace(/\n/g, '\r');
		const crlf = lf.replace(/\n/g, '\r\n');
		expect(Array.from(pemDecodeOrThrow('CERTIFICATE', crOnly))).toEqual([1, 2, 3]);
		expect(Array.from(pemDecodeOrThrow('CERTIFICATE', crlf))).toEqual([1, 2, 3]);
		expect(splitPemBlocksOrThrow(crOnly).map((block) => block.label)).toEqual(['CERTIFICATE']);
	});

	it('emits a trailing eol so concatenated blocks stay separable', () => {
		expect(pemEncode('CERTIFICATE', der).endsWith('-----\n')).toBe(true);
		const bundle = pemEncode('CERTIFICATE', der) + pemEncode('PRIVATE KEY', der);
		expect(splitPemBlocksOrThrow(bundle).map((block) => block.label)).toEqual([
			'CERTIFICATE',
			'PRIVATE KEY',
		]);
	});

	it('accepts an RFC 7468 label with an internal hyphen without dropping sibling blocks', () => {
		const bundle = pemEncode('X-TEST', der) + pemEncode('CERTIFICATE', der);
		expect(splitPemBlocksOrThrow(bundle).map((block) => block.label)).toEqual([
			'X-TEST',
			'CERTIFICATE',
		]);
	});

	it('accepts horizontal whitespace after encapsulation boundaries', () => {
		const pem = pemEncode('X-TEST', der).replaceAll('-----\n', '----- \t\n');
		expect(Array.from(pemDecodeOrThrow('X-TEST', pem))).toEqual([1, 2, 3]);
		expect(splitPemBlocksOrThrow(pem).map((block) => block.label)).toEqual(['X-TEST']);
	});

	it('accepts horizontal whitespace before a begin boundary', () => {
		const blocks = splitPemBlocksOrThrow(` \t${pemEncode('X-TEST', der)}`);
		expect(blocks.map((block) => block.label)).toEqual(['X-TEST']);
		expect(blocks[0]?.pem.startsWith('-----BEGIN X-TEST-----')).toBe(true);
	});

	it('accepts horizontal whitespace before an end boundary', () => {
		const indented = pemEncode('X-TEST', der).replace('-----END', ' \t-----END');
		expect(Array.from(pemDecodeOrThrow('X-TEST', indented))).toEqual([1, 2, 3]);
		expect(splitPemBlocksOrThrow(indented).map((block) => block.label)).toEqual(['X-TEST']);
	});

	// Whitespace acceptance must not depend on position. String.prototype.trim
	// takes VT, FF, NBSP and every Unicode Zs, none of which RFC 7468 4 admits,
	// so trimming a whole document with it accepted at the edges what the
	// boundary-line parser rejects everywhere else.
	it.each(['\u000b', '\u000c', '\u00a0', '\u2009', '\u3000'])(
		'rejects %j around every part of an encapsulated block',
		(space) => {
			const pem = pemEncode('X-TEST', der);
			const positions = [
				`${space}${pem}`,
				`${pem}${space}`,
				pem.replace('-----BEGIN', `-----BEGIN${space}`),
				pem.replace('-----BEGIN X-TEST-----', `-----BEGIN X-TEST-----${space}`),
				pem.replace('-----END', `-----END${space}`),
				pem.replace('-----END X-TEST-----', `-----END X-TEST-----${space}`),
			];
			for (const candidate of positions) {
				expect(pemDecode('X-TEST', candidate)).toMatchObject({ ok: false, code: 'malformed' });
			}
		},
	);

	it('accepts a UTF-8 BOM before the first boundary', () => {
		expect(
			splitPemBlocksOrThrow(`\uFEFF${pemEncode('X-TEST', der)}`).map((block) => block.label),
		).toEqual(['X-TEST']);
	});

	it('rejects malformed boundary prefixes and suffixes', () => {
		const malformedBlocks = [
			'------BEGIN X-TEST-----\nAQID\n-----END X-TEST-----',
			'-----BEGINX-TEST-----\nAQID\n-----ENDX-TEST-----',
			'-----BEGIN X-TEST------\nAQID\n-----END X-TEST-----',
			'-----BEGIN -----suffix\nAQID\n-----END -----',
			'-----BEGIN X-TEST-----\nAQID\n-----END X-TEST-----suffix',
		];
		for (const malformed of malformedBlocks) {
			const result = splitPemBlocks(malformed);
			expect(result.ok).toBe(false);
			if (!result.ok) {
				expect(result.code).toBe('malformed');
			}
		}
	});

	it('ignores marker examples embedded in prose', () => {
		const input = `Example: -----BEGIN CERTIFICATE----- starts a block.\n${pemEncode('X-TEST', der)}`;
		expect(splitPemBlocksOrThrow(input).map((block) => block.label)).toEqual(['X-TEST']);
	});

	it('validates labels when encoding while preserving the legal empty label', () => {
		expect(splitPemBlocksOrThrow(pemEncode('', der)).map((block) => block.label)).toEqual(['']);
		for (const label of ['BAD--LABEL', ' BAD', 'BAD ', 'BAD\tLABEL', 'BAD\nLABEL', 'BAD\n']) {
			expect(() => pemEncode(label, der)).toThrow('Invalid PEM label');
		}
	});
});
