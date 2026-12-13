/**
 * Read OCSP responses, signed ResponseData and embedded certificates.
 *
 * @module
 */

import {
	decodeAlgorithmFields,
	encodedAlgorithmIdentifier,
} from '#micro509/internal/asn1/algorithm-identifier';
import {
	childrenOf,
	decodeNonNegativeIntegerBigInt,
	decodeNonNegativeIntegerNumber,
	decodeObjectIdentifier,
	parseTime,
	requireElement,
	signatureBits,
	toHex,
} from '#micro509/internal/asn1/asn1';
import { DECODE_REFUSAL_CODES, decodeFailureResult } from '#micro509/internal/asn1/decode-refusal';
import type { DerElement } from '#micro509/internal/asn1/der';
import {
	DEFAULT_MAX_DER_DEPTH,
	readElement,
	readSequenceChildren,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import { describeSignatureAlgorithm } from '#micro509/internal/crypto/algorithm-names';
import { DIGESTS } from '#micro509/internal/crypto/digests';
import { pemDecodeOrThrow } from '#micro509/pem/pem';
import { rethrowIfInvariant, successResult } from '#micro509/result/result';
import { parseOcspCertId, serializeCertId } from '#micro509/revocation/ocsp/cert-id';
import type {
	OcspResponseStatus,
	ParsedOcspCertStatus,
	ParsedOcspResponderId,
	ParsedOcspResponse,
	ParsedOcspSingleResponse,
	ParseOcspResponseResult,
} from '#micro509/revocation/ocsp/model';
import { parseOcspNonceFromExtensions } from '#micro509/revocation/ocsp/nonce';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import { parseCertificateDerOrThrow } from '#micro509/x509/certificate/read';
import type { ParsedName } from '#micro509/x509/names/model';
import { readName } from '#micro509/x509/names/read';

/** Throwing core for {@linkcode parseOcspResponseDer}. */
export function parseOcspResponseDerOrThrow(der: Uint8Array): ParsedOcspResponse {
	const top = readSequenceChildren(der, { maxDepth: DEFAULT_MAX_DER_DEPTH });
	if (top.length < 1 || top.length > 2) {
		throw new Error('Malformed OCSP response');
	}
	const statusElement = requireElement(top[0], 'responseStatus');
	if (statusElement.tag !== 0x0a) {
		throw new Error('responseStatus must use ENUMERATED');
	}
	const responseStatus = ocspResponseStatusFromCode(
		decodeNonNegativeIntegerNumber(statusElement.value, 'OCSP responseStatus'),
	);
	const responseBytes = top[1];
	if (responseBytes === undefined) {
		return { der: new Uint8Array(der), responseStatus };
	}
	if (responseBytes.tag !== 0xa0) {
		throw new Error('Malformed OCSP response');
	}
	const responseBytesWrapper = childrenOf(der, responseBytes);
	const bytesSequence = requireElement(responseBytesWrapper[0], 'responseBytes');
	if (responseBytesWrapper.length !== 1 || bytesSequence.tag !== 0x30) {
		throw new Error('Malformed OCSP response');
	}
	const responseBytesChildren = childrenOf(der, bytesSequence);
	if (responseBytesChildren.length !== 2) {
		throw new Error('responseBytes must contain responseType and response');
	}
	const responseType = requireElement(responseBytesChildren[0], 'responseType');
	const response = requireElement(responseBytesChildren[1], 'response');
	if (response.tag !== 0x04) {
		throw new Error('response must use OCTET STRING');
	}
	const responseTypeOid = decodeObjectIdentifier(responseType.value);
	if (responseTypeOid !== OIDS.ocspBasicResponse) {
		return { der: new Uint8Array(der), responseStatus, responseTypeOid };
	}
	const basicResponse = response.value;
	const basicChildren = readSequenceChildren(basicResponse);
	if (basicChildren.length < 3 || basicChildren.length > 4) {
		throw new Error('Malformed BasicOCSPResponse');
	}
	const responseData = requireElement(basicChildren[0], 'responseData');
	const signatureAlgorithm = requireElement(basicChildren[1], 'signatureAlgorithm');
	const signatureValue = requireElement(basicChildren[2], 'signatureValue');
	const certificatesElement = basicChildren[3];
	if (certificatesElement !== undefined && certificatesElement.tag !== 0xa0) {
		throw new Error('Malformed BasicOCSPResponse');
	}
	const signatureAlgorithmChildren = childrenOf(basicResponse, signatureAlgorithm);
	const { oid: signatureAlgorithmOid, parametersDer: signatureAlgorithmParametersDer } =
		encodedAlgorithmIdentifier(
			basicResponse,
			decodeAlgorithmFields(signatureAlgorithmChildren, 'signatureAlgorithm OID'),
		);
	const responseDataDer = basicResponse.slice(
		responseData.start - responseData.headerLength,
		responseData.end,
	);
	const signedResponseData = parseSignedOcspResponseData(responseDataDer);
	return {
		der: new Uint8Array(der),
		responseStatus,
		responseTypeOid,
		responseDataDer,
		responderId: signedResponseData.responderId,
		signatureAlgorithmOid,
		...(signatureAlgorithmParametersDer === undefined ? {} : { signatureAlgorithmParametersDer }),
		signatureAlgorithmName: describeSignatureAlgorithm(
			signatureAlgorithmOid,
			signatureAlgorithmParametersDer,
		),
		...signatureBits(signatureValue),
		producedAt: signedResponseData.producedAt,
		responses: signedResponseData.responses,
		...(signedResponseData.nonce === undefined ? {} : { nonce: signedResponseData.nonce }),
		...(certificatesElement?.tag === 0xa0
			? {
					certificates: parseEmbeddedCertificates(basicResponse, certificatesElement),
				}
			: {}),
	};
}

/**
 * Decodes a PEM-encoded OCSP response (`-----BEGIN OCSP RESPONSE-----`).
 *
 * @example
 * ```ts
 * import { parseOcspResponsePemOrThrow } from 'micro509';
 *
 * const resp = parseOcspResponsePemOrThrow(pemString);
 * if (resp.responseStatus === 'successful') {
 *   for (const entry of resp.responses ?? []) {
 *     console.log(entry.certId.serialNumberHex, entry.certStatus);
 *   }
 * }
 * ```
 */
export function parseOcspResponsePemOrThrow(pem: string): ParsedOcspResponse {
	return parseOcspResponseDerOrThrow(pemDecodeOrThrow('OCSP RESPONSE', pem));
}

/**
 * Decodes a DER-encoded OCSP response into a structured {@linkcode ParsedOcspResponse}.
 *
 * Returns a typed failure (`code: 'malformed'`) on malformed input. For the
 * throwing form use {@linkcode parseOcspResponseDerOrThrow}.
 */
export function parseOcspResponseDer(der: Uint8Array): ParseOcspResponseResult {
	try {
		return successResult(parseOcspResponseDerOrThrow(der));
	} catch (error) {
		rethrowIfInvariant(error);
		return decodeFailureResult(error, DECODE_REFUSAL_CODES, 'Malformed OCSP response');
	}
}

/**
 * Decodes a PEM-encoded OCSP response (`-----BEGIN OCSP RESPONSE-----`).
 *
 * Returns a typed failure (`code: 'malformed'`) on malformed input. For the
 * throwing form use {@linkcode parseOcspResponsePemOrThrow}.
 */
export function parseOcspResponsePem(pem: string): ParseOcspResponseResult {
	try {
		return successResult(parseOcspResponsePemOrThrow(pem));
	} catch (error) {
		rethrowIfInvariant(error);
		return decodeFailureResult(error, DECODE_REFUSAL_CODES, 'Malformed OCSP response');
	}
}

/** Accepts PEM, DER, or already-parsed OCSP response and returns a parsed response. */
export function normalizeOcspResponse(
	response: string | Uint8Array | ParsedOcspResponse,
): ParsedOcspResponse {
	if (typeof response === 'string') {
		return parseOcspResponsePemOrThrow(response);
	}
	if (response instanceof Uint8Array) {
		return parseOcspResponseDerOrThrow(response);
	}
	if (hasReparseableOcspResponseShape(response)) {
		return parseOcspResponseDerOrThrow(new Uint8Array(response.der));
	}
	throw new Error('OCSP response input is malformed');
}

function parseSignedOcspResponseData(responseDataDer: Uint8Array): {
	readonly responderId: ParsedOcspResponderId;
	readonly producedAt: Date;
	readonly responses: readonly ParsedOcspSingleResponse[];
	readonly nonce?: string;
} {
	const responseDataChildren = readSequenceChildren(responseDataDer);
	if (responseDataChildren.length < 3 || responseDataChildren.length > 5) {
		throw new Error('Malformed OCSP responseData');
	}
	let index = 0;
	if (responseDataChildren[index]?.tag === 0xa0) {
		const versionWrapper = requireElement(responseDataChildren[index], 'version');
		const versionFields = childrenOf(responseDataDer, versionWrapper);
		const versionElement = requireElement(versionFields[0], 'version');
		if (versionFields.length !== 1 || versionElement.tag !== 0x02) {
			throw new Error('version must use INTEGER');
		}
		if (decodeNonNegativeIntegerNumber(versionElement.value, 'OCSP response version') !== 0) {
			throw new Error('Unsupported OCSP response version');
		}
		index += 1;
	}
	const responderIdElement = requireElement(responseDataChildren[index], 'responderID');
	const responderId = parseOcspResponderId(responseDataDer, responderIdElement);
	index += 1;
	const producedAtElement = requireElement(responseDataChildren[index], 'producedAt');
	const responsesElement = requireElement(responseDataChildren[index + 1], 'responses');
	if (responsesElement.tag !== 0x30) {
		throw new Error('responses must use SEQUENCE');
	}
	if (childrenOf(responseDataDer, responsesElement).length === 0) {
		throw new Error('responses must not be empty');
	}
	const responseExtensions = responseDataChildren[index + 2];
	if (responseExtensions !== undefined && responseExtensions.tag !== 0xa1) {
		throw new Error('Malformed OCSP responseData');
	}
	if (responseDataChildren.length !== index + 2 + (responseExtensions === undefined ? 0 : 1)) {
		throw new Error('Malformed OCSP responseData');
	}
	const nonce =
		responseExtensions === undefined
			? undefined
			: parseOcspNonceFromExtensions(responseDataDer, responseExtensions);
	const parsedResponses = childrenOf(responseDataDer, responsesElement).map((singleResponse) =>
		parseSingleResponse(responseDataDer, singleResponse),
	);
	assertUniqueOcspResponseCertIds(parsedResponses);
	return {
		responderId,
		producedAt: parseTime(producedAtElement),
		responses: parsedResponses,
		...(nonce === undefined ? {} : { nonce }),
	};
}

/** Decodes a SingleResponse from its ASN.1 element within the ResponseData. */
function parseSingleResponse(source: Uint8Array, element: DerElement): ParsedOcspSingleResponse {
	const children = childrenOf(source, element);
	if (children.length < 3 || children.length > 5) {
		throw new Error('Malformed OCSP SingleResponse');
	}
	const certId = requireElement(children[0], 'certId');
	const certStatus = requireElement(children[1], 'certStatus');
	const thisUpdate = requireElement(children[2], 'thisUpdate');
	let cursor = 3;
	const nextUpdateElement = children[cursor]?.tag === 0xa0 ? children[cursor] : undefined;
	if (nextUpdateElement !== undefined) {
		validateOcspSingleResponseNextUpdate(source, nextUpdateElement);
		cursor += 1;
	}
	const singleExtensions = children[cursor];
	if (singleExtensions !== undefined && singleExtensions.tag !== 0xa1) {
		throw new Error('Malformed OCSP SingleResponse');
	}
	if (children.length !== cursor + (singleExtensions === undefined ? 0 : 1)) {
		throw new Error('Malformed OCSP SingleResponse');
	}
	return {
		certId: parseOcspCertId(source.slice(certId.start - certId.headerLength, certId.end)),
		thisUpdate: parseTime(thisUpdate),
		...parseOcspSingleResponseNextUpdate(source, nextUpdateElement),
		...parseOcspCertStatusFields(source, certStatus),
	};
}

function parseOcspSingleResponseNextUpdate(
	source: Uint8Array,
	nextUpdateElement: DerElement | undefined,
): { readonly nextUpdate?: Date } {
	return nextUpdateElement === undefined
		? {}
		: {
				nextUpdate: parseTime(
					requireElement(childrenOf(source, nextUpdateElement)[0], 'nextUpdate'),
				),
			};
}

function parseOcspCertStatusFields(
	source: Uint8Array,
	certStatus: DerElement,
): ParsedOcspCertStatus {
	if (certStatus.tag === 0x80) {
		if (certStatus.value.length !== 0) {
			throw new Error('OCSP good certStatus must be empty');
		}
		return { certStatus: 'good' };
	}
	if (certStatus.tag === 0x82) {
		if (certStatus.value.length !== 0) {
			throw new Error('OCSP unknown certStatus must be empty');
		}
		return { certStatus: 'unknown' };
	}
	if (certStatus.tag !== 0xa1) {
		throw new Error(`Unsupported OCSP certStatus tag: ${String(certStatus.tag)}`);
	}
	const revokedInfo = childrenOf(source, certStatus);
	if (revokedInfo.length < 1 || revokedInfo.length > 2) {
		throw new Error('Malformed OCSP revoked certStatus');
	}
	return {
		certStatus: 'revoked',
		revokedAt: parseTime(requireElement(revokedInfo[0], 'revocationTime')),
		...parseOcspRevocationReason(source, revokedInfo[1]),
	};
}

function parseOcspRevocationReason(
	source: Uint8Array,
	reason: DerElement | undefined,
): { readonly revocationReasonCode?: bigint } {
	if (reason === undefined) {
		return {};
	}
	if (reason.tag !== 0xa0) {
		throw new Error('Malformed OCSP revoked certStatus');
	}
	const reasonChildren = childrenOf(source, reason);
	const enumerated = requireElement(reasonChildren[0], 'revocationReason');
	if (reasonChildren.length !== 1 || enumerated.tag !== 0x0a) {
		throw new Error('revocationReason must use ENUMERATED');
	}
	return {
		revocationReasonCode: decodeNonNegativeIntegerBigInt(enumerated.value, 'OCSP revocationReason'),
	};
}

/** Decodes a ResponderID from its context-tagged ASN.1 element (byName [1] or byKeyHash [2]). */
function parseOcspResponderId(source: Uint8Array, element: DerElement): ParsedOcspResponderId {
	switch (element.tag) {
		case 0xa2: {
			const inner = childrenOf(source, element);
			if (inner.length !== 1) {
				throw new Error('ResponderID byKey must wrap exactly one OCTET STRING');
			}
			const keyHash = requireElement(inner[0], 'ResponderID byKey');
			if (keyHash.tag !== 0x04) {
				throw new Error('ResponderID byKey must wrap an OCTET STRING');
			}
			// KeyHash is the SHA-1 hash of the responder's public key (RFC 6960 §4.2.1).
			if (keyHash.value.length !== DIGESTS['SHA-1'].bytes) {
				throw new Error('ResponderID byKey must be a 20-byte SHA-1 KeyHash');
			}
			return { type: 'byKeyHash', keyHashHex: toHex(keyHash.value) };
		}
		case 0xa1:
			if (childrenOf(source, element).length !== 1) {
				throw new Error('ResponderID byName must wrap exactly one Name');
			}
			return {
				type: 'byName',
				name: parseResponderName(
					source,
					requireElement(childrenOf(source, element)[0], 'ResponderID byName'),
				),
			};
		default:
			throw new Error(`Unsupported OCSP responderID tag: ${String(element.tag)}`);
	}
}

/** Decodes a Name SEQUENCE from the ResponderID byName form. */
function parseResponderName(source: Uint8Array, element: DerElement): ParsedName {
	if (element.tag !== 0x30) {
		throw new Error('ResponderID byName must use Name SEQUENCE');
	}
	return readName(source, element);
}

/** Decodes the optional `certs [0]` field from a BasicOCSPResponse. */
function parseEmbeddedCertificates(
	source: Uint8Array,
	element: DerElement,
): readonly ParsedCertificate[] {
	const certificates: ParsedCertificate[] = [];
	// certs [0] EXPLICIT SEQUENCE OF Certificate (RFC 6960 §4.2.1): the single
	// child of [0] is the SEQUENCE whose elements are the certificates.
	const sequenceElement = childrenOf(source, element)[0];
	if (sequenceElement === undefined || sequenceElement.tag !== 0x30) {
		throw new Error('Malformed BasicOCSPResponse certs');
	}
	let offset = sequenceElement.start;
	while (offset < sequenceElement.end) {
		const child = readElement(source, offset);
		certificates.push(parseCertificateDerOrThrow(source.slice(offset, child.end)));
		offset = child.end;
	}
	return certificates;
}

/** Maps an integer response-status code to its {@linkcode OcspResponseStatus} string. */
function ocspResponseStatusFromCode(code: number | undefined): OcspResponseStatus {
	switch (code) {
		case 0:
			return 'successful';
		case 1:
			return 'malformedRequest';
		case 2:
			return 'internalError';
		case 3:
			return 'tryLater';
		case 5:
			return 'sigRequired';
		case 6:
			return 'unauthorized';
		default:
			throw new Error(`Unsupported OCSP responseStatus value: ${String(code)}`);
	}
}

function hasReparseableOcspResponseShape(
	response: ParsedOcspResponse,
): response is ParsedOcspResponse & { readonly der: Uint8Array } {
	return 'der' in response && response.der instanceof Uint8Array;
}

function assertUniqueOcspResponseCertIds(responses: readonly ParsedOcspSingleResponse[]): void {
	const seen = new Set<string>();
	for (const response of responses) {
		const key = serializeCertId(response.certId);
		if (seen.has(key)) {
			throw new Error('Duplicate OCSP response CertID');
		}
		seen.add(key);
	}
}

function validateOcspSingleResponseNextUpdate(source: Uint8Array, element: DerElement): void {
	const children = childrenOf(source, element);
	const nextUpdate = requireElement(children[0], 'nextUpdate');
	if (children.length !== 1 || (nextUpdate.tag !== 0x17 && nextUpdate.tag !== 0x18)) {
		throw new Error('nextUpdate must wrap exactly one time value');
	}
}
