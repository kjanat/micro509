/**
 * Decode certification requests and extensionRequest attributes.
 *
 * @module
 */

import {
	childrenOf,
	decodeIntegerNumber,
	decodeObjectIdentifier,
	requireElement,
	signatureBits,
} from '#micro509/internal/asn1/asn1';
import { DECODE_REFUSAL_CODES, decodeFailureResult } from '#micro509/internal/asn1/decode-refusal';
import type { DerElement } from '#micro509/internal/asn1/der';
import { DEFAULT_MAX_DER_DEPTH, readSequenceChildren } from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import {
	describePublicKeyAlgorithm,
	describeSignatureAlgorithm,
} from '#micro509/internal/crypto/algorithm-names';
import { pemDecodeOrThrow } from '#micro509/pem/pem';
import { rethrowIfInvariant, successResult } from '#micro509/result/result';
import { parseAlgorithmIdentifier, parseSubjectPublicKeyInfo } from '#micro509/x509/algorithms';
import type {
	ParseCertificateSigningRequestResult,
	ParsedCertificateSigningRequest,
} from '#micro509/x509/csr/model';
import type { ExtensionDecoderMap, ParseOptions } from '#micro509/x509/extensions/model';
import type { ParsedExtensions } from '#micro509/x509/extensions/read';
import { parseExtensionSequence, projectExtensionFields } from '#micro509/x509/extensions/read';
import { parseName } from '#micro509/x509/names/read';

interface ParsedCertificationRequestInfoFields {
	readonly version: number;
	readonly subject: DerElement;
	readonly subjectPublicKeyInfo: DerElement;
	readonly attributes: DerElement;
}

/**
 * Decode a DER-encoded PKCS#10 CSR into a {@linkcode ParsedCertificateSigningRequest}.
 *
 * @param der Raw DER bytes of a PKCS#10 certificate signing request.
 * @param options Custom extension decoders to apply during parsing.
 */
export function parseCertificateSigningRequestDerOrThrow<
	TMap extends ExtensionDecoderMap = Record<never, never>,
>(der: Uint8Array, options?: ParseOptions<TMap>): ParsedCertificateSigningRequest<TMap> {
	const topLevel = readSequenceChildren(der, { maxDepth: DEFAULT_MAX_DER_DEPTH });
	if (topLevel.length !== 3) {
		throw new Error('Malformed CertificationRequest');
	}
	const certificationRequestInfo = requireElement(topLevel[0], 'CertificationRequestInfo');
	const signatureAlgorithm = requireElement(topLevel[1], 'signatureAlgorithm');
	const signatureValue = requireElement(topLevel[2], 'signatureValue');
	const fields = parseCertificationRequestInfoFields(der, certificationRequestInfo);
	const parsedExtensions = parseRequestedExtensions(der, fields.attributes);
	const parsedSpki = parseSubjectPublicKeyInfo(der, fields.subjectPublicKeyInfo);
	const parsedSignatureAlgorithm = parseAlgorithmIdentifier(der, signatureAlgorithm);
	const extensionFields = projectExtensionFields(parsedExtensions, options);

	return {
		version: fields.version,
		certificationRequestInfoDer: der.slice(
			certificationRequestInfo.start - certificationRequestInfo.headerLength,
			certificationRequestInfo.end,
		),
		subjectPublicKeyInfoDer: der.slice(
			fields.subjectPublicKeyInfo.start - fields.subjectPublicKeyInfo.headerLength,
			fields.subjectPublicKeyInfo.end,
		),
		...signatureBits(signatureValue),
		subject: parseName(der, fields.subject),
		signatureAlgorithmOid: parsedSignatureAlgorithm.oid,
		signatureAlgorithmName: describeSignatureAlgorithm(
			parsedSignatureAlgorithm.oid,
			parsedSignatureAlgorithm.parametersDer,
		),
		...(parsedSignatureAlgorithm.parametersDer !== undefined
			? { signatureAlgorithmParametersDer: parsedSignatureAlgorithm.parametersDer }
			: {}),
		publicKeyAlgorithmOid: parsedSpki.oid,
		publicKeyAlgorithmName: describePublicKeyAlgorithm(parsedSpki.oid, parsedSpki.parametersOid),
		...(parsedSpki.parametersDer !== undefined
			? { publicKeyAlgorithmParametersDer: parsedSpki.parametersDer }
			: {}),
		...(parsedSpki.parametersOid !== undefined
			? { publicKeyParametersOid: parsedSpki.parametersOid }
			: {}),
		requestedExtensions: parsedExtensions.all,
		...extensionFields,
	};
}

function parseCertificationRequestInfoFields(
	der: Uint8Array,
	certificationRequestInfo: DerElement,
): ParsedCertificationRequestInfoFields {
	const criChildren = childrenOf(der, certificationRequestInfo);
	if (criChildren.length !== 4) {
		throw new Error('Malformed CertificationRequestInfo');
	}
	const versionElement = requireElement(criChildren[0], 'version');
	if (versionElement.tag !== 0x02) {
		throw new Error('version must use INTEGER');
	}
	const version = decodeIntegerNumber(versionElement.value) + 1;
	if (version !== 1) {
		throw new Error(`Unsupported CertificationRequestInfo version: ${String(version)}`);
	}
	const attributes = requireElement(criChildren[3], 'attributes');
	if (attributes.tag !== 0xa0) {
		throw new Error('CertificationRequestInfo attributes must use [0]');
	}
	return {
		version,
		subject: requireElement(criChildren[1], 'subject'),
		subjectPublicKeyInfo: requireElement(criChildren[2], 'subjectPublicKeyInfo'),
		attributes,
	};
}

/**
 * Decode a DER-encoded PKCS#10 CSR into a {@linkcode ParsedCertificateSigningRequest}.
 *
 * @param der Raw DER bytes of a PKCS#10 certificate signing request.
 * @param options Custom extension decoders to apply during parsing.
 */
export function parseCertificateSigningRequestDer<
	TMap extends ExtensionDecoderMap = Record<never, never>,
>(der: Uint8Array, options?: ParseOptions<TMap>): ParseCertificateSigningRequestResult<TMap> {
	try {
		return successResult(parseCertificateSigningRequestDerOrThrow(der, options));
	} catch (error) {
		rethrowIfInvariant(error);
		return decodeFailureResult(
			error,
			DECODE_REFUSAL_CODES,
			'Malformed certificate signing request',
		);
	}
}

/**
 * Decode a PEM-encoded PKCS#10 CSR into a {@linkcode ParsedCertificateSigningRequest}.
 *
 * @param pem PEM string with a CERTIFICATE REQUEST block.
 * @param options Custom extension decoders to apply during parsing.
 */
export function parseCertificateSigningRequestPemOrThrow<
	TMap extends ExtensionDecoderMap = Record<never, never>,
>(pem: string, options?: ParseOptions<TMap>): ParsedCertificateSigningRequest<TMap> {
	return parseCertificateSigningRequestDerOrThrow(
		pemDecodeOrThrow('CERTIFICATE REQUEST', pem),
		options,
	);
}

/**
 * Decode a PEM-encoded PKCS#10 CSR into a {@linkcode ParsedCertificateSigningRequest}.
 *
 * @param pem PEM string with a CERTIFICATE REQUEST block.
 * @param options Custom extension decoders to apply during parsing.
 */
export function parseCertificateSigningRequestPem<
	TMap extends ExtensionDecoderMap = Record<never, never>,
>(pem: string, options?: ParseOptions<TMap>): ParseCertificateSigningRequestResult<TMap> {
	try {
		return successResult(parseCertificateSigningRequestPemOrThrow(pem, options));
	} catch (error) {
		rethrowIfInvariant(error);
		return decodeFailureResult(
			error,
			DECODE_REFUSAL_CODES,
			'Malformed certificate signing request',
		);
	}
}

/** Extract extensions from the CSR extensionRequest attribute. */
function parseRequestedExtensions(source: Uint8Array, attributes: DerElement): ParsedExtensions {
	let requestedExtensions: ParsedExtensions | undefined;
	for (const attribute of childrenOf(source, attributes)) {
		if (attribute.tag !== 0x30) {
			throw new Error('CSR attribute must use SEQUENCE');
		}
		const attributeChildren = childrenOf(source, attribute);
		if (attributeChildren.length !== 2) {
			throw new Error('Malformed CSR attribute');
		}
		const oid = requireElement(attributeChildren[0], 'attribute OID');
		if (oid.tag !== 0x06) {
			throw new Error('CSR attribute type must use OBJECT IDENTIFIER');
		}
		const valuesSet = requireElement(attributeChildren[1], 'attribute values');
		if (valuesSet.tag !== 0x31) {
			throw new Error('CSR attribute values must use SET');
		}
		const values = childrenOf(source, valuesSet);
		if (values.length === 0) {
			throw new Error('CSR attribute values must not be empty');
		}
		if (decodeObjectIdentifier(oid.value) !== OIDS.extensionRequest) {
			continue;
		}
		if (requestedExtensions !== undefined) {
			throw new Error('extensionRequest attribute must not repeat');
		}
		if (values.length !== 1) {
			throw new Error('extensionRequest attribute must contain exactly one value');
		}
		const requested = requireElement(values[0], 'requested extensions');
		requestedExtensions = parseExtensionSequence(source, requested, 'csr');
	}
	return requestedExtensions ?? { all: [] };
}
