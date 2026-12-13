/**
 * Encode and decode CertID values and compute issuer hashes from the original key and name bytes.
 *
 * @module
 */

import { decodeAlgorithmFields } from '#micro509/internal/asn1/algorithm-identifier';
import {
	childrenOf,
	hexToBytes,
	requireElement,
	toArrayBuffer,
	toHex,
} from '#micro509/internal/asn1/asn1';
import {
	DEFAULT_MAX_DER_DEPTH,
	integer,
	nullValue,
	objectIdentifier,
	octetString,
	readElement,
	readRootElement,
	sequence,
} from '#micro509/internal/asn1/der';
import { publicKeyPayload } from '#micro509/internal/asn1/spki';
import { describeHashAlgorithm } from '#micro509/internal/crypto/algorithm-names';
import { DIGESTS, digestByOid } from '#micro509/internal/crypto/digests';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import type {
	OcspHashAlgorithm,
	OcspIssuerKey,
	ParsedOcspCertId,
	ParsedOcspResponse,
	ParsedOcspSingleResponse,
	ResolvedOcspKey,
} from '#micro509/revocation/ocsp/model';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';

/** The name and key a CertID for `issuer` hashes (RFC 6960 §4.1.1). */
export function certIdIssuerKey(issuer: ResolvedOcspKey): OcspIssuerKey {
	return issuer.kind === 'certificate'
		? issuer.certificate
		: { ...issuer.trustAnchor, subject: issuer.certificateIssuer };
}

/** DER-encodes a CertID SEQUENCE (hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber). */
export async function encodeOcspCertId(
	certificate: ParsedCertificate,
	issuer: ParsedCertificate,
	hashAlgorithm: OcspHashAlgorithm,
): Promise<Uint8Array> {
	const hashAlgorithmOid =
		hashAlgorithm === 'SHA-1' ? DIGESTS['SHA-1'].oid : DIGESTS['SHA-256'].oid;
	const parsed = await buildParsedOcspCertId(hashAlgorithmOid, issuer, certificate.serialNumberHex);
	return sequence([
		sequence([objectIdentifier(hashAlgorithmOid), nullValue()]),
		octetString(hexToBytes(parsed.issuerNameHashHex)),
		octetString(hexToBytes(parsed.issuerKeyHashHex)),
		integer(hexToBytes(parsed.serialNumberHex)),
	]);
}

/** Computes issuer name/key hashes for a CertID given the hash algorithm OID and issuer certificate. */
export async function buildParsedOcspCertId(
	hashAlgorithmOid: string,
	issuer: OcspIssuerKey,
	serialNumberHex: string,
): Promise<ParsedOcspCertId> {
	const hashAlgorithm = ocspHashAlgorithmFromOid(hashAlgorithmOid);
	return {
		hashAlgorithmOid,
		hashAlgorithmName: describeHashAlgorithm(hashAlgorithmOid),
		issuerNameHashHex: toHex(await digestBytes(hashAlgorithm, hexToBytes(issuer.subject.derHex))),
		issuerKeyHashHex: toHex(await hashOcspPublicKey(hashAlgorithm, issuer.subjectPublicKeyInfoDer)),
		serialNumberHex,
	};
}

/** Hashes `bytes` with the given WebCrypto algorithm name. */
async function digestBytes(algorithm: OcspHashAlgorithm, bytes: Uint8Array): Promise<Uint8Array> {
	return new Uint8Array(await getCrypto().subtle.digest(algorithm, toArrayBuffer(bytes)));
}

/** Decodes a DER-encoded CertID SEQUENCE into a {@linkcode ParsedOcspCertId}. */
export function parseOcspCertId(der: Uint8Array): ParsedOcspCertId {
	const root = readRootElement(der, { maxDepth: DEFAULT_MAX_DER_DEPTH });
	if (root.tag !== 0x30) {
		throw new Error('CertID must use SEQUENCE');
	}
	const children = childrenOf(der, root);
	if (children.length !== 4) {
		throw new Error(
			'CertID must contain hashAlgorithm, issuerNameHash, issuerKeyHash, and serialNumber',
		);
	}
	const hashAlgorithm = requireElement(children[0], 'hashAlgorithm');
	if (hashAlgorithm.tag !== 0x30) {
		throw new Error('hashAlgorithm must use SEQUENCE');
	}
	const algorithmChildren = childrenOf(der, hashAlgorithm);
	if (algorithmChildren.length < 1 || algorithmChildren.length > 2) {
		throw new Error('Malformed hashAlgorithm');
	}
	const { oid: hashAlgorithmOid } = decodeAlgorithmFields(algorithmChildren, 'hashAlgorithm OID');
	if (requireElement(children[1], 'issuerNameHash').tag !== 0x04) {
		throw new Error('issuerNameHash must use OCTET STRING');
	}
	if (requireElement(children[2], 'issuerKeyHash').tag !== 0x04) {
		throw new Error('issuerKeyHash must use OCTET STRING');
	}
	const serialNumber = requireElement(children[3], 'serialNumber');
	if (serialNumber.tag !== 0x02) {
		throw new Error('serialNumber must use INTEGER');
	}
	return {
		hashAlgorithmOid,
		hashAlgorithmName: describeHashAlgorithm(hashAlgorithmOid),
		issuerNameHashHex: toHex(requireElement(children[1], 'issuerNameHash').value),
		issuerKeyHashHex: toHex(requireElement(children[2], 'issuerKeyHash').value),
		serialNumberHex: toHex(serialNumber.value),
	};
}

/** CertID and ResponderID both hash the key bits without the unused-bit count. */
export function hashOcspPublicKey(
	algorithm: OcspHashAlgorithm,
	spkiDer: Uint8Array,
): Promise<Uint8Array> {
	const top = childrenOf(spkiDer, readElement(spkiDer));
	const bitStringElement = requireElement(top[1], 'subjectPublicKey BIT STRING');
	return digestBytes(
		algorithm,
		publicKeyPayload(bitStringElement, 'SPKI missing subjectPublicKey BIT STRING'),
	);
}

/** Maps a hash algorithm OID to the WebCrypto algorithm name. Throws on unsupported OIDs. */
function ocspHashAlgorithmFromOid(oid: string): OcspHashAlgorithm {
	const name = digestByOid(oid)?.name;
	if (name === 'SHA-1' || name === 'SHA-256') return name;
	throw new Error(`Unsupported OCSP hash algorithm OID: ${oid}`);
}

/** Produces a colon-delimited canonical string for CertID set comparison. */
export function serializeCertId(certId: ParsedOcspCertId): string {
	return [
		certId.hashAlgorithmOid,
		certId.issuerNameHashHex,
		certId.issuerKeyHashHex,
		certId.serialNumberHex,
	].join(':');
}

/** Locate a target serial. A match only establishes status after issuer and signature validation. */
export function findOcspEntry(
	response: ParsedOcspResponse,
	certificate: ParsedCertificate,
): ParsedOcspSingleResponse | undefined {
	return response.responses?.find(
		(entry) =>
			entry.certId.serialNumberHex.toLowerCase() === certificate.serialNumberHex.toLowerCase(),
	);
}
