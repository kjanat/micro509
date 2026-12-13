/**
 * Read OCSP requests, optional nonces and signature fields.
 *
 * @module
 */

import { decodeAlgorithmFields } from '#micro509/internal/asn1/algorithm-identifier';
import {
	childrenOf,
	decodeNonNegativeIntegerNumber,
	extractBitStringValue,
	requireElement,
} from '#micro509/internal/asn1/asn1';
import { DECODE_REFUSAL_CODES, decodeFailureResult } from '#micro509/internal/asn1/decode-refusal';
import type { DerElement } from '#micro509/internal/asn1/der';
import { DEFAULT_MAX_DER_DEPTH, readSequenceChildren } from '#micro509/internal/asn1/der';
import { pemDecodeOrThrow } from '#micro509/pem/pem';
import { rethrowIfInvariant, successResult } from '#micro509/result/result';
import { parseOcspCertId } from '#micro509/revocation/ocsp/cert-id';
import type {
	OcspRequestSource,
	ParsedOcspRequest,
	ParseOcspRequestResult,
} from '#micro509/revocation/ocsp/model';
import { parseOcspNonceFromExtensions } from '#micro509/revocation/ocsp/nonce';

/** Throwing core for {@linkcode parseOcspRequestDer}. */
export function parseOcspRequestDerOrThrow(der: Uint8Array): ParsedOcspRequest {
	const top = readSequenceChildren(der, { maxDepth: DEFAULT_MAX_DER_DEPTH });
	if (top.length < 1 || top.length > 2) {
		throw new Error('Malformed OCSP request');
	}
	const tbsRequest = requireElement(top[0], 'tbsRequest');
	const optionalSignature = top[1];
	if (optionalSignature !== undefined && optionalSignature.tag !== 0xa0) {
		throw new Error('Malformed OCSP request');
	}
	if (optionalSignature !== undefined) {
		validateOcspOptionalSignature(der, optionalSignature);
	}
	const tbsChildren = childrenOf(der, tbsRequest);
	let cursor = skipOcspRequestVersion(der, tbsChildren, 0);
	cursor = skipOcspRequestorName(der, tbsChildren, cursor);
	const requestList = requireElement(tbsChildren[cursor], 'requestList');
	if (requestList.tag !== 0x30) {
		throw new Error('requestList must use SEQUENCE');
	}
	if (childrenOf(der, requestList).length === 0) {
		throw new Error('requestList must not be empty');
	}
	const requests = childrenOf(der, requestList).map((request) => {
		const requestChildren = childrenOf(der, request);
		if (requestChildren.length < 1 || requestChildren.length > 2) {
			throw new Error('Malformed OCSP request entry');
		}
		if (requestChildren[1] !== undefined && requestChildren[1].tag !== 0xa0) {
			throw new Error('Malformed OCSP request entry');
		}
		const certId = requireElement(requestChildren[0], 'reqCert');
		return parseOcspCertId(der.slice(certId.start - certId.headerLength, certId.end));
	});
	cursor += 1;
	const extensions = tbsChildren[cursor];
	if (extensions !== undefined && extensions.tag !== 0xa2) {
		throw new Error('Malformed OCSP request');
	}
	if (tbsChildren.length !== cursor + (extensions === undefined ? 0 : 1)) {
		throw new Error('Malformed OCSP request');
	}
	const nonce =
		extensions === undefined ? undefined : parseOcspNonceFromExtensions(der, extensions);
	return {
		der: new Uint8Array(der),
		requests,
		...(nonce === undefined ? {} : { nonce }),
	};
}

function skipOcspRequestVersion(
	der: Uint8Array,
	tbsChildren: readonly DerElement[],
	cursor: number,
): number {
	if (tbsChildren[cursor]?.tag !== 0xa0) return cursor;
	const versionWrapper = requireElement(tbsChildren[cursor], 'version');
	const versionFields = childrenOf(der, versionWrapper);
	const versionElement = requireElement(versionFields[0], 'version');
	if (versionFields.length !== 1 || versionElement.tag !== 0x02) {
		throw new Error('version must use INTEGER');
	}
	if (decodeNonNegativeIntegerNumber(versionElement.value, 'OCSP request version') !== 0) {
		throw new Error('Unsupported OCSP request version');
	}
	return cursor + 1;
}

function skipOcspRequestorName(
	der: Uint8Array,
	tbsChildren: readonly DerElement[],
	cursor: number,
): number {
	const requestorName = tbsChildren[cursor];
	if (requestorName?.tag !== 0xa1) return cursor;
	validateOcspRequestorName(der, requestorName);
	return cursor + 1;
}

/** Decodes a PEM-encoded OCSP request (`-----BEGIN OCSP REQUEST-----`). */
export function parseOcspRequestPemOrThrow(pem: string): ParsedOcspRequest {
	return parseOcspRequestDerOrThrow(pemDecodeOrThrow('OCSP REQUEST', pem));
}

/**
 * Decodes a DER-encoded OCSP request into a structured {@linkcode ParsedOcspRequest}.
 *
 * Returns a typed failure (`code: 'malformed'`) on malformed input. For the
 * throwing form use {@linkcode parseOcspRequestDerOrThrow}.
 */
export function parseOcspRequestDer(der: Uint8Array): ParseOcspRequestResult {
	try {
		return successResult(parseOcspRequestDerOrThrow(der));
	} catch (error) {
		rethrowIfInvariant(error);
		return decodeFailureResult(error, DECODE_REFUSAL_CODES, 'Malformed OCSP request');
	}
}

/**
 * Decodes a PEM-encoded OCSP request (`-----BEGIN OCSP REQUEST-----`).
 *
 * Returns a typed failure (`code: 'malformed'`) on malformed input. For the
 * throwing form use {@linkcode parseOcspRequestPemOrThrow}.
 */
export function parseOcspRequestPem(pem: string): ParseOcspRequestResult {
	try {
		return successResult(parseOcspRequestPemOrThrow(pem));
	} catch (error) {
		rethrowIfInvariant(error);
		return decodeFailureResult(error, DECODE_REFUSAL_CODES, 'Malformed OCSP request');
	}
}

/** Accepts PEM, DER, or already-parsed OCSP request and returns a parsed request. */
export function normalizeOcspRequest(request: OcspRequestSource): ParsedOcspRequest {
	if (typeof request === 'string') {
		return parseOcspRequestPemOrThrow(request);
	}
	if (request instanceof Uint8Array) {
		return parseOcspRequestDerOrThrow(request);
	}
	if (hasReparseableOcspRequestShape(request)) {
		return parseOcspRequestDerOrThrow(new Uint8Array(request.der));
	}
	throw new Error('OCSP request input is malformed');
}

function hasReparseableOcspRequestShape(
	request: ParsedOcspRequest,
): request is ParsedOcspRequest & { readonly der: Uint8Array } {
	return 'der' in request && request.der instanceof Uint8Array;
}

function validateOcspRequestorName(source: Uint8Array, element: DerElement): void {
	const children = childrenOf(source, element);
	const requestorName = requireElement(children[0], 'requestorName');
	if (children.length !== 1 || (requestorName.tag & 0xc0) !== 0x80) {
		throw new Error('requestorName must wrap exactly one GeneralName');
	}
}

function validateOcspOptionalSignature(source: Uint8Array, element: DerElement): void {
	const wrapperChildren = childrenOf(source, element);
	const signatureSequence = requireElement(wrapperChildren[0], 'optionalSignature');
	if (wrapperChildren.length !== 1 || signatureSequence.tag !== 0x30) {
		throw new Error('optionalSignature must wrap exactly one Signature');
	}
	const signatureChildren = childrenOf(source, signatureSequence);
	if (
		signatureChildren.length < 2 ||
		signatureChildren.length > 3 ||
		signatureChildren[0]?.tag !== 0x30 ||
		(signatureChildren[2] !== undefined && signatureChildren[2]?.tag !== 0xa0)
	) {
		throw new Error('Malformed optionalSignature');
	}
	const signatureAlgorithm = requireElement(signatureChildren[0], 'signatureAlgorithm');
	const signatureValue = requireElement(signatureChildren[1], 'signature');
	const certificates = signatureChildren[2];
	validateAlgorithmIdentifierShape(source, signatureAlgorithm, 'optionalSignature algorithm');
	extractBitStringValue(signatureValue);
	if (certificates !== undefined) {
		const certificateChildren = childrenOf(source, certificates);
		if (certificateChildren.length !== 1 || certificateChildren[0]?.tag !== 0x30) {
			throw new Error('optionalSignature certs must use SEQUENCE OF Certificate');
		}
	}
}

function validateAlgorithmIdentifierShape(
	source: Uint8Array,
	element: DerElement,
	label: string,
): void {
	const children = childrenOf(source, element);
	if (
		element.tag !== 0x30 ||
		children.length < 1 ||
		children.length > 2 ||
		children[0]?.tag !== 0x06
	) {
		throw new Error(`${label} must use AlgorithmIdentifier SEQUENCE`);
	}
	decodeAlgorithmFields(children, `${label} OID`);
}
