import { describe, expect, it } from 'bun:test';
import { toHex } from '#micro509/internal/asn1/asn1';
import {
	ia5String,
	objectIdentifier,
	sequence,
	setOf,
	utf8String,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import type { SubjectAltName } from '#micro509/x509';
import {
	createSelfSignedCertificate,
	distinguishedNameToString,
	encodeName,
	getNameFieldOid,
	parseCertificatePemOrThrow,
	parseNameFieldAlias,
	parseNameFieldOid,
	relativeDistinguishedNameToString,
	subjectAltNameLabel,
	subjectAltNameToString,
} from '#micro509/x509';
import { NAME_OBJECT_ORDER } from '#micro509/x509/names/fields';

function directoryName(name: Parameters<typeof encodeName>[0]): SubjectAltName {
	return { type: 'directoryName', derHex: toHex(encodeName(name)) };
}

describe('distinguished-name field OIDs', () => {
	it.each(NAME_OBJECT_ORDER)('accepts the builder field %s as its own alias', (field) => {
		expect(parseNameFieldAlias(field)).toBe(field);
	});

	it.each([
		[' CN ', 'commonName'],
		['ST', 'state'],
		['stateOrProvinceName', 'state'],
		['ou', 'organizationalUnit'],
		['organizationName', 'organization'],
		['SN', 'surname'],
		['E', 'emailAddress'],
	] as const)('resolves "%s" to %s', (alias, field) => {
		expect(parseNameFieldAlias(alias)).toBe(field);
	});

	it.each(['DC', 'UID', 'constructor', OIDS.commonName, ''])(
		'ignores unsupported alias "%s"',
		(input) => {
			expect(parseNameFieldAlias(input)).toBeUndefined();
		},
	);

	it('round-trips every builder field through its attribute OID', () => {
		expect(getNameFieldOid('organization')).toBe(OIDS.organizationName);
		expect(parseNameFieldOid(OIDS.stateOrProvinceName)).toBe('state');
		for (const field of NAME_OBJECT_ORDER) {
			expect(parseNameFieldOid(getNameFieldOid(field))).toBe(field);
		}
	});

	it('ignores display aliases and OIDs outside the builder fields', () => {
		for (const input of ['CN', 'commonName', OIDS.domainComponent, '1.2.3.4', '']) {
			expect(parseNameFieldOid(input)).toBeUndefined();
		}
	});
});

describe('subjectAltNameToString', () => {
	it('renders every string-valued variant as its value', () => {
		const names: readonly SubjectAltName[] = [
			{ type: 'dns', value: 'example.com' },
			{ type: 'ip', value: '192.0.2.1' },
			{ type: 'email', value: 'admin@example.com' },
			{ type: 'uri', value: 'https://example.com/ca' },
			{ type: 'srv', value: '_imaps.example.com' },
		];
		expect(names.map((name) => subjectAltNameToString(name))).toEqual([
			'example.com',
			'192.0.2.1',
			'admin@example.com',
			'https://example.com/ca',
			'_imaps.example.com',
		]);
	});

	it('renders an unknown variant as hex rather than comma-separated bytes', () => {
		const name: SubjectAltName = {
			type: 'unknown',
			tag: 9,
			value: Uint8Array.from([0xc0, 0x00, 0x02, 0x01]),
		};
		expect(subjectAltNameToString(name)).toBe('c0000201');
	});

	it('renders a directoryName as an RFC 4514 string with RDNs reversed', () => {
		const name = directoryName({
			country: 'US',
			organization: 'Acme',
			commonName: 'Example CA',
		});
		expect(subjectAltNameToString(name)).toBe('CN=Example CA,O=Acme,C=US');
	});

	it('falls back to the hex when a directoryName does not decode', () => {
		const name: SubjectAltName = { type: 'directoryName', derHex: '3021deadbeef' };
		expect(subjectAltNameToString(name)).toBe('3021deadbeef');
	});

	it('falls back to the hex when a directoryName is not a SEQUENCE', () => {
		const name: SubjectAltName = { type: 'directoryName', derHex: '0403010203' };
		expect(subjectAltNameToString(name)).toBe('0403010203');
	});

	it('prefixes with the OpenSSL label on request', () => {
		expect(subjectAltNameToString({ type: 'dns', value: 'example.com' }, { prefix: true })).toBe(
			'DNS:example.com',
		);
		expect(subjectAltNameToString({ type: 'ip', value: '192.0.2.1' }, { prefix: true })).toBe(
			'IP Address:192.0.2.1',
		);
		expect(subjectAltNameToString(directoryName({ commonName: 'CA' }), { prefix: true })).toBe(
			'DirName:CN=CA',
		);
		expect(
			subjectAltNameToString(
				{ type: 'unknown', tag: 9, value: Uint8Array.from([0xff]) },
				{ prefix: true },
			),
		).toBe('[tag 9]:ff');
	});

	it('omits the prefix by default', () => {
		expect(subjectAltNameToString({ type: 'dns', value: 'example.com' }, {})).toBe('example.com');
	});
});

describe('subjectAltNameLabel', () => {
	it('labels every variant', () => {
		const labels = (
			[
				{ type: 'dns', value: 'a' },
				{ type: 'ip', value: 'a' },
				{ type: 'email', value: 'a' },
				{ type: 'uri', value: 'a' },
				{ type: 'srv', value: 'a' },
				{ type: 'smtpUtf8Mailbox', value: 'a' },
				{ type: 'upn', value: 'a' },
				{ type: 'krb5PrincipalName', realm: 'A', nameType: 1, nameString: ['a'] },
				{ type: 'directoryName', derHex: '3000' },
				{ type: 'otherName', typeId: '1.2.3', value: new Uint8Array() },
				{ type: 'x400Address', value: new Uint8Array() },
				{ type: 'ediPartyName', value: new Uint8Array() },
				{ type: 'registeredID', value: '1.2.3' },
				{ type: 'unknown', tag: 8, value: new Uint8Array() },
			] satisfies readonly SubjectAltName[]
		).map((name) => subjectAltNameLabel(name));
		expect(labels).toEqual([
			'DNS',
			'IP Address',
			'email',
			'URI',
			'SRV',
			'SmtpUTF8Mailbox',
			'UPN',
			'KRB5PrincipalName',
			'DirName',
			'othername',
			'X400Name',
			'EdiPartyName',
			'Registered ID',
			'[tag 8]',
		]);
	});

	it('renders a KRB5PrincipalName as its components joined by "/" before "@" and the realm', () => {
		expect(
			subjectAltNameToString(
				{
					type: 'krb5PrincipalName',
					realm: 'EXAMPLE.COM',
					nameType: 3,
					nameString: ['host', 'www.example.com'],
				},
				{ prefix: true },
			),
		).toBe('KRB5PrincipalName:host/www.example.com@EXAMPLE.COM');
		expect(
			subjectAltNameToString({ type: 'upn', value: 'user@example.com' }, { prefix: true }),
		).toBe('UPN:user@example.com');
	});

	it('renders an otherName as its type-id and value hex, and a registeredID as its OID', () => {
		expect(
			subjectAltNameToString(
				{ type: 'otherName', typeId: '1.2.3', value: Uint8Array.of(0x05, 0x00) },
				{ prefix: true },
			),
		).toBe('othername:1.2.3:0500');
		expect(subjectAltNameToString({ type: 'registeredID', value: '1.2.3' }, { prefix: true })).toBe(
			'Registered ID:1.2.3',
		);
		expect(
			subjectAltNameToString(
				{ type: 'x400Address', value: Uint8Array.of(0x30, 0x00) },
				{ prefix: true },
			),
		).toBe('X400Name:3000');
	});
});

describe('distinguishedNameToString', () => {
	it('renders a parsed subject in reverse RDN order', async () => {
		const { certificate } = await createSelfSignedCertificate({
			subject: { country: 'US', organization: 'Acme', commonName: 'leaf.example' },
		});
		const parsed = parseCertificatePemOrThrow(certificate.pem);
		expect(distinguishedNameToString(parsed.subject)).toBe('CN=leaf.example,O=Acme,C=US');
	});

	it('escapes the RFC 4514 special characters', () => {
		const name = directoryName({ organization: 'Acme, Inc. + "Co"; <x>\\y' });
		expect(subjectAltNameToString(name)).toBe('O=Acme\\, Inc. \\+ \\"Co\\"\\; \\<x\\>\\\\y');
	});

	it('escapes a leading hash, and a leading or trailing space', () => {
		expect(subjectAltNameToString(directoryName({ commonName: '#hash' }))).toBe('CN=\\#hash');
		expect(subjectAltNameToString(directoryName({ commonName: ' pad ' }))).toBe('CN=\\ pad\\ ');
		expect(subjectAltNameToString(directoryName({ commonName: ' ' }))).toBe('CN=\\ ');
	});

	it('hex-escapes control characters', () => {
		expect(subjectAltNameToString(directoryName({ commonName: 'a\u0000b\u001fc' }))).toBe(
			'CN=a\\00b\\1fc',
		);
	});

	it('joins a multi-valued RDN with plus and falls back to the OID for unknown types', () => {
		const derHex = toHex(
			sequence([
				setOf([
					sequence([objectIdentifier('2.5.4.3'), utf8String('device-7')]),
					sequence([objectIdentifier('1.3.6.1.4.1.99999.1'), utf8String('custom')]),
				]),
			]),
		);
		expect(subjectAltNameToString({ type: 'directoryName', derHex })).toBe(
			'CN=device-7+1.3.6.1.4.1.99999.1=custom',
		);
	});

	it('renders an empty name as the empty string', () => {
		expect(subjectAltNameToString({ type: 'directoryName', derHex: '3000' })).toBe('');
	});

	it('renders the domainComponent and userId keywords', () => {
		const derHex = toHex(
			sequence([
				setOf([sequence([objectIdentifier(OIDS.domainComponent), ia5String('example')])]),
				setOf([sequence([objectIdentifier(OIDS.userId), utf8String('jdoe')])]),
			]),
		);
		expect(subjectAltNameToString({ type: 'directoryName', derHex })).toBe('UID=jdoe,DC=example');
	});
});

describe('relativeDistinguishedNameToString', () => {
	it('renders a single RDN of a parsed name', async () => {
		const { certificate } = await createSelfSignedCertificate({
			subject: { country: 'US', commonName: 'leaf.example' },
		});
		const parsed = parseCertificatePemOrThrow(certificate.pem);
		const rdns = parsed.subject.rdns.map((rdn) => relativeDistinguishedNameToString(rdn));
		expect(rdns).toEqual(['C=US', 'CN=leaf.example']);
	});
});

describe('parsed certificate SANs', () => {
	it('renders the SAN list of a real certificate without hand-narrowing', async () => {
		const { certificate } = await createSelfSignedCertificate({
			subject: { commonName: 'san.example' },
			extensions: {
				subjectAltNames: [
					{ type: 'dns', value: 'san.example' },
					{ type: 'ip', value: '192.0.2.1' },
					directoryName({ organization: 'Acme', commonName: 'Example CA' }),
				],
			},
		});
		const parsed = parseCertificatePemOrThrow(certificate.pem);
		const rendered = (parsed.subjectAltNames ?? []).map((name) => subjectAltNameToString(name));
		expect(rendered).toEqual(['san.example', '192.0.2.1', 'CN=Example CA,O=Acme']);
	});
});
