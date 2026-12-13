/**
 * Subject and authority key identifiers for certificates and CRLs.
 *
 * @module
 */

import { childrenOf, hexToBytes, requireElement, toHex } from '#micro509/internal/asn1/asn1';
import type { DerElement } from '#micro509/internal/asn1/der';
import {
	DEFAULT_MAX_DER_DEPTH,
	implicitPrimitiveContext,
	octetString,
	readElement,
	readRootElement,
	readSequenceChildren,
	sequence,
} from '#micro509/internal/asn1/der';
import { publicKeyPayload } from '#micro509/internal/asn1/spki';
import { sha1 } from '#micro509/internal/crypto/hash';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import { parseGeneralName } from '#micro509/x509/names/general';
import { validateImplicitSerialNumberEncoding } from '#micro509/x509/serial';

/** Accept hex string or Uint8Array and return raw bytes. */
function normalizeKeyIdentifier(value: string | Uint8Array): Uint8Array {
	return typeof value === 'string' ? hexToBytes(value) : value;
}

/** Encode the SubjectKeyIdentifier OCTET STRING. */
export function encodeSubjectKeyIdentifier(value: string | Uint8Array): Uint8Array {
	return octetString(normalizeKeyIdentifier(value));
}

/** Encode an AuthorityKeyIdentifier carrying the issuer key identifier. */
export function encodeAuthorityKeyIdentifier(value: string | Uint8Array): Uint8Array {
	return sequence([implicitPrimitiveContext(0, normalizeKeyIdentifier(value))]);
}

/** Decode an SKI extension value DER to a hex string. */
export function decodeSubjectKeyIdentifier(valueDer: Uint8Array): string {
	const element = readRootElement(valueDer, { maxDepth: DEFAULT_MAX_DER_DEPTH });
	if (element.tag !== 0x04) {
		throw new Error('SubjectKeyIdentifier must be an OCTET STRING');
	}
	return toHex(element.value);
}

/**
 * Computes a key identifier from a DER `SubjectPublicKeyInfo` using method (1)
 * of RFC 5280 §4.2.1.2: "the 160-bit SHA-1 hash of the value of the BIT STRING
 * subjectPublicKey (excluding the tag, length, and number of unused bits)".
 * A parsed certificate carries the input as `subjectPublicKeyInfoDer`.
 */
export function buildSubjectKeyIdentifier(subjectPublicKeyInfo: Uint8Array): Uint8Array {
	const publicKeyBytes = publicKeyPayload(
		readSequenceChildren(subjectPublicKeyInfo)[1],
		'SPKI missing subject public key bit string',
	);
	return sha1(publicKeyBytes);
}

/**
 * The key identifier a certificate or CRL issued by `issuer` carries in its
 * authority key identifier: the issuer's subject key identifier (RFC 5280
 * §4.2.1.2, §5.2.1), or a method (1) identifier over its public key when it
 * has none (§4.2.1.1).
 */
export function issuerKeyIdentifier(issuer: ParsedCertificate): Uint8Array {
	return issuer.subjectKeyIdentifier === undefined
		? buildSubjectKeyIdentifier(issuer.subjectPublicKeyInfoDer)
		: hexToBytes(issuer.subjectKeyIdentifier);
}

interface MutableAuthorityKeyIdentifierState {
	keyIdentifier?: string;
	sawAuthorityCertIssuer: boolean;
	sawAuthorityCertSerialNumber: boolean;
	lastFieldOrder: number;
}

/** Decodes the Authority Key Identifier extension, returning the keyIdentifier hex or undefined. */
export function parseAuthorityKeyIdentifier(bytes: Uint8Array): string | undefined {
	const sequenceElement = requireElement(readElement(bytes, 0), 'authorityKeyIdentifier sequence');
	if (sequenceElement.end !== bytes.length) {
		throw new Error('Trailing data after DER element');
	}
	const state = readAuthorityKeyIdentifierFields(
		bytes,
		authorityKeyIdentifierChildren(bytes, sequenceElement),
		checkAuthorityCertIssuer,
	);
	if (state.sawAuthorityCertIssuer !== state.sawAuthorityCertSerialNumber) {
		throw new Error(
			'authorityKeyIdentifier authorityCertIssuer and authorityCertSerialNumber must appear together',
		);
	}
	return state.keyIdentifier;
}

/** Check each field before reading the next one to preserve certificate diagnostics. */
function* authorityKeyIdentifierChildren(
	bytes: Uint8Array,
	sequenceElement: DerElement,
): Generator<DerElement> {
	let offset = sequenceElement.start;
	while (offset < sequenceElement.end) {
		const child = readElement(bytes, offset);
		if (child.end > sequenceElement.end) {
			throw new Error('DER child exceeds parent length');
		}
		yield child;
		offset = child.end;
	}
	if (offset !== sequenceElement.end) {
		throw new Error('Malformed DER sequence');
	}
}

type CheckIssuer = (bytes: Uint8Array, child: DerElement) => void;

/**
 * Read the ordered, implicitly tagged fields shared by certificate and CRL AKIs.
 * The enclosing protocol checks the outer SEQUENCE, issuer names and any required
 * pairing of the issuer and serial number.
 */
export function readAuthorityKeyIdentifierFields(
	bytes: Uint8Array,
	fields: Iterable<DerElement>,
	checkIssuer: CheckIssuer,
): Readonly<MutableAuthorityKeyIdentifierState> {
	const state: MutableAuthorityKeyIdentifierState = {
		sawAuthorityCertIssuer: false,
		sawAuthorityCertSerialNumber: false,
		lastFieldOrder: -1,
	};
	for (const child of fields) {
		parseAuthorityKeyIdentifierField(bytes, child, state, checkIssuer);
	}
	return state;
}

function parseAuthorityKeyIdentifierField(
	bytes: Uint8Array,
	child: DerElement,
	state: MutableAuthorityKeyIdentifierState,
	checkIssuer: CheckIssuer,
): void {
	switch (child.tag) {
		case 0x80:
			parseAuthorityKeyIdentifierKeyId(child, state);
			return;
		case 0xa1:
			parseAuthorityKeyIdentifierIssuer(bytes, child, state, checkIssuer);
			return;
		case 0x82:
			parseAuthorityKeyIdentifierSerial(child, state);
			return;
		default:
			throw new Error(`Unsupported authorityKeyIdentifier field tag: ${String(child.tag)}`);
	}
}

function parseAuthorityKeyIdentifierKeyId(
	child: DerElement,
	state: MutableAuthorityKeyIdentifierState,
): void {
	if (state.keyIdentifier !== undefined) {
		throw new Error('authorityKeyIdentifier keyIdentifier must not repeat');
	}
	if (state.lastFieldOrder >= 0) {
		throw new Error('authorityKeyIdentifier fields must preserve DER order');
	}
	state.keyIdentifier = toHex(child.value);
	state.lastFieldOrder = 0;
}

function parseAuthorityKeyIdentifierIssuer(
	bytes: Uint8Array,
	child: DerElement,
	state: MutableAuthorityKeyIdentifierState,
	checkIssuer: CheckIssuer,
): void {
	if (state.sawAuthorityCertIssuer) {
		throw new Error('authorityKeyIdentifier authorityCertIssuer must not repeat');
	}
	if (state.lastFieldOrder >= 1) {
		throw new Error('authorityKeyIdentifier fields must preserve DER order');
	}
	checkIssuer(bytes, child);
	state.sawAuthorityCertIssuer = true;
	state.lastFieldOrder = 1;
}

function checkAuthorityCertIssuer(bytes: Uint8Array, child: DerElement): void {
	const issuerNames = childrenOf(bytes, child);
	if (issuerNames.length === 0) {
		throw new Error('authorityKeyIdentifier authorityCertIssuer must contain GeneralName entries');
	}
	for (const issuerName of issuerNames) {
		if ((issuerName.tag & 0xc0) !== 0x80) {
			throw new Error(
				'authorityKeyIdentifier authorityCertIssuer must contain GeneralName entries',
			);
		}
		parseGeneralName(bytes, issuerName);
	}
}

function parseAuthorityKeyIdentifierSerial(
	child: DerElement,
	state: MutableAuthorityKeyIdentifierState,
): void {
	if (state.sawAuthorityCertSerialNumber) {
		throw new Error('authorityKeyIdentifier authorityCertSerialNumber must not repeat');
	}
	if (state.lastFieldOrder >= 2 || !state.sawAuthorityCertIssuer) {
		throw new Error('authorityKeyIdentifier fields must preserve DER order');
	}
	validateImplicitSerialNumberEncoding(
		child.value,
		'authorityKeyIdentifier authorityCertSerialNumber',
	);
	state.sawAuthorityCertSerialNumber = true;
	state.lastFieldOrder = 2;
}
