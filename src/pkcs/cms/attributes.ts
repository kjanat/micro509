/**
 * RFC 5652 signed attributes and the exact bytes covered by a signature.
 *
 * @module
 */

import {
	childrenOf,
	decodeObjectIdentifier,
	requireElement,
	toArrayBuffer,
} from '#micro509/internal/asn1/asn1';
import { DECODE_REFUSAL_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
import type { DerElement } from '#micro509/internal/asn1/der';
import {
	objectIdentifier,
	octetString,
	readElement,
	readSequenceChildren,
	sequence,
	setOf,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import type { Sha2Digest } from '#micro509/internal/crypto/digests';
import { digestByOid } from '#micro509/internal/crypto/digests';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import { equalDigestBytes } from '#micro509/pkcs/compare';
import type { DecodeFailureCode } from '#micro509/result/result';
import { failureResult, rethrowIfInvariant } from '#micro509/result/result';

interface ParsedSignedAttributeFields {
	messageDigest?: Uint8Array;
	contentTypeOid?: string;
}

/**
 * Builds CMS signed attributes (contentType + messageDigest) in two forms:
 * `setForSigning` (SET OF, tag 0x31) is what the signature covers per RFC 5652
 * Section 5.4; `implicitForEmit` (IMPLICIT [0], tag 0xa0) is what goes in the
 * SignerInfo. The two differ only in the leading tag byte.
 */
export function buildSignedAttributes(
	contentTypeOid: string,
	messageDigest: Uint8Array,
): { readonly setForSigning: Uint8Array; readonly implicitForEmit: Uint8Array } {
	const setForSigning = setOf([
		sequence([objectIdentifier(OIDS.cmsContentType), setOf([objectIdentifier(contentTypeOid)])]),
		sequence([objectIdentifier(OIDS.cmsMessageDigest), setOf([octetString(messageDigest)])]),
	]);
	const implicitForEmit = new Uint8Array(setForSigning);
	implicitForEmit[0] = 0xa0;
	return { setForSigning, implicitForEmit };
}

/** Maps a digest algorithm OID to the WebCrypto hash name. */
function digestAlgorithmHash(digestAlgorithmOid: string): Sha2Digest['name'] {
	const digest = digestByOid(digestAlgorithmOid);
	if (digest === undefined || digest.name === 'SHA-1') {
		throw new Error(`Unsupported digest algorithm OID: ${digestAlgorithmOid}`);
	}
	return digest.name;
}

/** Parses required signed attributes and enforces uniqueness + exact-one-value shape. */
function parseSignedAttributeRequirements(signedAttrsDer: Uint8Array): {
	readonly messageDigest: Uint8Array;
	readonly contentTypeOid: string;
} {
	const outer = readElement(signedAttrsDer);
	if (outer.tag !== 0xa0) {
		throw new Error('signedAttrs must use IMPLICIT [0] tag');
	}
	const fields: ParsedSignedAttributeFields = {};
	for (const attr of childrenOf(signedAttrsDer, outer)) {
		parseSignedAttributeRequirement(signedAttrsDer, attr, fields);
	}
	if (fields.messageDigest === undefined) {
		throw new Error('Missing messageDigest attribute in signedAttrs');
	}
	if (fields.contentTypeOid === undefined) {
		throw new Error('Missing contentType attribute in signedAttrs');
	}
	return { messageDigest: fields.messageDigest, contentTypeOid: fields.contentTypeOid };
}

function parseSignedAttributeRequirement(
	signedAttrsDer: Uint8Array,
	attr: DerElement,
	fields: ParsedSignedAttributeFields,
): void {
	const attrDer = signedAttrsDer.slice(attr.start - attr.headerLength, attr.end);
	const parts = readSequenceChildren(attrDer);
	const oid = parts[0];
	const values = parts[1];
	if (oid === undefined || values === undefined || parts.length !== 2 || values.tag !== 0x31) {
		throw new Error('Malformed signedAttrs attribute');
	}
	const attrOid = decodeObjectIdentifier(oid.value);
	const valueElements = childrenOf(attrDer, values);
	if (attrOid === OIDS.cmsMessageDigest) {
		fields.messageDigest = parseUniqueSignedAttributeOctetString(
			fields.messageDigest,
			valueElements,
			'messageDigest',
		);
	}
	if (attrOid === OIDS.cmsContentType) {
		fields.contentTypeOid = parseUniqueSignedAttributeOid(
			fields.contentTypeOid,
			valueElements,
			'contentType',
		);
	}
}

function parseUniqueSignedAttributeOctetString(
	existing: Uint8Array | undefined,
	valueElements: readonly DerElement[],
	label: string,
): Uint8Array {
	if (existing !== undefined || valueElements.length !== 1) {
		throw new Error(`${label} attribute must appear exactly once with one value`);
	}
	const value = requireElement(valueElements[0], `${label} attribute value`);
	if (value.tag !== 0x04) {
		throw new Error(`${label} attribute value must use OCTET STRING`);
	}
	return value.value;
}

function parseUniqueSignedAttributeOid(
	existing: string | undefined,
	valueElements: readonly DerElement[],
	label: string,
): string {
	if (existing !== undefined || valueElements.length !== 1) {
		throw new Error(`${label} attribute must appear exactly once with one value`);
	}
	const value = requireElement(valueElements[0], `${label} attribute value`);
	if (value.tag !== 0x06) {
		throw new Error(`${label} attribute value must use OBJECT IDENTIFIER`);
	}
	return decodeObjectIdentifier(value.value);
}

/** Replaces the IMPLICIT [0] tag (0xa0) with SET OF (0x31) per RFC 5652 Section 5.4. */
function retagSignedAttrsAsSet(signedAttrsDer: Uint8Array): Uint8Array {
	const copy = new Uint8Array(signedAttrsDer);
	copy[0] = 0x31;
	return copy;
}

/**
 * Check the required attributes against the content. The signature covers
 * the received attribute encoding with only its outer tag changed to SET.
 */
export async function signedAttributeBytesForVerification(
	signedAttrsDer: Uint8Array,
	digestAlgorithmOid: string,
	content: Uint8Array,
	encapsulatedContentTypeOid: string,
): Promise<
	| { readonly ok: true; readonly value: Uint8Array }
	| ReturnType<typeof failureResult<DecodeFailureCode | 'message_digest_mismatch'>>
> {
	let signedAttributes: { readonly messageDigest: Uint8Array; readonly contentTypeOid: string };
	try {
		signedAttributes = parseSignedAttributeRequirements(signedAttrsDer);
	} catch (error) {
		rethrowIfInvariant(error);
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? failureResult('malformed', 'Malformed signedAttrs in SignedData')
			: failureResult(refusal.code, refusal.message);
	}
	if (signedAttributes.contentTypeOid !== encapsulatedContentTypeOid) {
		return failureResult('malformed', 'SignedData contentType attribute does not match');
	}
	let actualDigest: Uint8Array;
	try {
		const hash = digestAlgorithmHash(digestAlgorithmOid);
		actualDigest = new Uint8Array(await getCrypto().subtle.digest(hash, toArrayBuffer(content)));
	} catch {
		return failureResult('malformed', 'Unsupported digest algorithm in SignedData');
	}
	if (!equalDigestBytes(actualDigest, signedAttributes.messageDigest)) {
		return failureResult(
			'message_digest_mismatch',
			'Content digest does not match messageDigest attribute',
		);
	}
	try {
		return { ok: true, value: retagSignedAttrsAsSet(signedAttrsDer) };
	} catch {
		return failureResult('malformed', 'Malformed signedAttrs in SignedData');
	}
}
