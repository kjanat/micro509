/**
 * Build OCSP requests and issue signed OCSP responses using matching CertID and nonce encodings.
 *
 * @module
 */

import {
	bitString,
	concatBytes,
	enumeratedFromNumber,
	explicitContext,
	generalizedTime,
	objectIdentifier,
	octetString,
	sequence,
	tlv,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import { getVerifySignatureConfigResult } from '#micro509/internal/crypto/sig-verify';
import {
	encodeAlgorithmIdentifier,
	getSignatureAlgorithm,
	signBytes,
} from '#micro509/internal/crypto/signing';
import { base64Encode } from '#micro509/internal/shared/base64';
import { pemEncode } from '#micro509/pem/pem';
import { throwMicro509Error } from '#micro509/result/result';
import { encodeOcspCertId, hashOcspPublicKey } from '#micro509/revocation/ocsp/cert-id';
import type {
	CreateOcspRequestInput,
	CreateOcspResponseInput,
	CreateOcspSingleResponseInput,
	OcspEncoderErrorCode,
	OcspHashAlgorithm,
	OcspRequestMaterial,
	OcspResponseMaterial,
} from '#micro509/revocation/ocsp/model';
import { encodeOcspNonceExtensions } from '#micro509/revocation/ocsp/nonce';
import { normalizeCertificate } from '#micro509/revocation/source';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';

/**
 * Builds a DER-encoded OCSP request containing one or more CertID entries
 * and an optional nonce extension.
 *
 * @example
 * ```ts
 * import { createOcspRequest } from 'micro509';
 *
 * const req = await createOcspRequest({
 *   requests: [{ certificate: leafPem, issuerCertificate: caPem }],
 *   hashAlgorithm: 'SHA-256',
 *   nonce: crypto.getRandomValues(new Uint8Array(16)),
 * });
 * // POST req.der to the OCSP responder URI
 * ```
 */
export async function createOcspRequest(
	input: CreateOcspRequestInput,
): Promise<OcspRequestMaterial> {
	const hashAlgorithm = input.hashAlgorithm ?? 'SHA-256';
	const requestEntries: Uint8Array[] = [];
	for (const request of input.requests) {
		const certificate = normalizeCertificate(request.certificate);
		const issuer = normalizeCertificate(request.issuerCertificate);
		requestEntries.push(sequence([await encodeOcspCertId(certificate, issuer, hashAlgorithm)]));
	}
	const tbsRequestFields: Uint8Array[] = [sequence(requestEntries)];
	if (input.nonce !== undefined) {
		tbsRequestFields.push(explicitContext(2, encodeOcspNonceExtensions(input.nonce)));
	}
	const der = sequence([sequence(tbsRequestFields)]);
	return {
		der,
		pem: pemEncode('OCSP REQUEST', der),
		base64: base64Encode(der),
	};
}

/** Throws a {@link ResultError} for an OCSP encoder input-validation failure. */
function throwOcspEncoderError(code: OcspEncoderErrorCode, message: string): never {
	throwMicro509Error(code, message);
}

function assertOcspDate(date: Date | undefined, field: string): void {
	if (date !== undefined && Number.isNaN(date.getTime())) {
		throwOcspEncoderError('invalid_date', `${field} must be a valid date`);
	}
}

function assertOcspRevocationReasonCode(code: number | undefined): void {
	if (code !== undefined && !(Number.isSafeInteger(code) && code >= 0)) {
		throwOcspEncoderError(
			'invalid_revocation_reason_code',
			'revocationReasonCode must be a non-negative integer',
		);
	}
}

/**
 * Signs and encodes an OCSP BasicResponse with a `successful` status.
 *
 * The responder is identified by key hash (SHA-1 of the signer's SubjectPublicKey).
 * Use `includedCertificates` to embed the responder's chain for relying parties.
 *
 * @example
 * ```ts
 * import { createOcspResponse } from 'micro509';
 *
 * const resp = await createOcspResponse({
 *   signerPrivateKey: responderPrivateKey,
 *   signerCertificate: responderCertPem,
 *   responses: [
 *     {
 *       certificate: leafPem,
 *       issuerCertificate: caPem,
 *       certStatus: 'good',
 *       thisUpdate: new Date('2025-01-01'),
 *       nextUpdate: new Date('2025-01-08'),
 *     },
 *   ],
 *   nonce: requestNonce,
 * });
 * // resp.der, resp.pem, resp.base64
 * ```
 */
export async function createOcspResponse(
	input: CreateOcspResponseInput,
): Promise<OcspResponseMaterial> {
	const signerCertificate = normalizeCertificate(input.signerCertificate);
	const signatureAlgorithm = getSignatureAlgorithm(input.signerPrivateKey);
	// RFC 8410 §12: "the same public key cannot be used for both ECDH and EdDSA",
	// so a responder must not name a certificate whose subject public key cannot
	// verify the algorithm the signer key produces.
	if (
		!getVerifySignatureConfigResult(
			signatureAlgorithm.algorithmOid,
			signatureAlgorithm.parameters,
			signerCertificate.publicKeyAlgorithmOid,
			signerCertificate.publicKeyParametersOid,
			'signer',
		).ok
	) {
		throwOcspEncoderError(
			'signer_certificate_key_mismatch',
			'signerCertificate must carry a public key that verifies the signer key algorithm',
		);
	}
	const producedAt = input.producedAt ?? new Date();
	assertOcspDate(producedAt, 'producedAt');
	const hashAlgorithm = input.hashAlgorithm ?? 'SHA-256';
	const responses: Uint8Array[] = [];
	for (const response of input.responses) {
		assertOcspDate(response.thisUpdate, 'thisUpdate');
		assertOcspDate(response.nextUpdate, 'nextUpdate');
		assertOcspDate(response.revokedAt, 'revokedAt');
		assertOcspRevocationReasonCode(response.revocationReasonCode);
		const certificate = normalizeCertificate(response.certificate);
		const issuer = normalizeCertificate(response.issuerCertificate);
		responses.push(await encodeSingleResponse(certificate, issuer, response, hashAlgorithm));
	}
	const responderKeyHash = await hashOcspPublicKey(
		'SHA-1',
		signerCertificate.subjectPublicKeyInfoDer,
	);
	const responseDataFields: Uint8Array[] = [
		explicitContext(2, octetString(responderKeyHash)),
		generalizedTime(producedAt),
		sequence(responses),
	];
	if (input.nonce !== undefined) {
		responseDataFields.push(explicitContext(1, encodeOcspNonceExtensions(input.nonce)));
	}
	const responseData = sequence(responseDataFields);
	const signature = await signBytes(input.signerPrivateKey, signatureAlgorithm, responseData);
	const includedCertificates =
		input.includedCertificates === undefined
			? []
			: await Promise.all(input.includedCertificates.map(normalizeCertificate));
	const basicResponseFields: Uint8Array[] = [
		responseData,
		encodeAlgorithmIdentifier(signatureAlgorithm),
		bitString(signature),
	];
	if (includedCertificates.length > 0) {
		// certs [0] EXPLICIT SEQUENCE OF Certificate (RFC 6960 §4.2.1).
		basicResponseFields.push(
			explicitContext(0, sequence(includedCertificates.map((certificate) => certificate.der))),
		);
	}
	const basicResponse = sequence(basicResponseFields);
	const der = sequence([
		tlv(0x0a, Uint8Array.of(0x00)),
		explicitContext(
			0,
			sequence([objectIdentifier(OIDS.ocspBasicResponse), octetString(basicResponse)]),
		),
	]);
	return {
		der,
		pem: pemEncode('OCSP RESPONSE', der),
		base64: base64Encode(der),
	};
}

/** DER-encodes a SingleResponse (certId, certStatus, thisUpdate, optional nextUpdate). */
async function encodeSingleResponse(
	certificate: ParsedCertificate,
	issuer: ParsedCertificate,
	input: CreateOcspSingleResponseInput,
	hashAlgorithm: OcspHashAlgorithm,
): Promise<Uint8Array> {
	const certId = await encodeOcspCertId(certificate, issuer, hashAlgorithm);
	const certStatus = encodeOcspCertStatus(input);
	return sequence([
		certId,
		certStatus,
		generalizedTime(input.thisUpdate ?? new Date()),
		...(input.nextUpdate === undefined
			? []
			: [explicitContext(0, generalizedTime(input.nextUpdate))]),
	]);
}

/** DER-encodes the CertStatus CHOICE (good [0], revoked [1], unknown [2]). */
function encodeOcspCertStatus(input: CreateOcspSingleResponseInput): Uint8Array {
	switch (input.certStatus) {
		case 'good':
			return tlv(0x80, new Uint8Array());
		case 'unknown':
			return tlv(0x82, new Uint8Array());
		case 'revoked': {
			const revokedFields: Uint8Array[] = [
				generalizedTime(input.revokedAt ?? input.thisUpdate ?? new Date()),
			];
			if (input.revocationReasonCode !== undefined) {
				revokedFields.push(explicitContext(0, enumeratedFromNumber(input.revocationReasonCode)));
			}
			return tlv(0xa1, concatBytes(revokedFields));
		}
		default: {
			const _exhaustive: never = input;
			throw new Error(`Unhandled CertStatus type: ${String(_exhaustive)}`);
		}
	}
}
