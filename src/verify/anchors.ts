/**
 * Bare trust anchors and their certificate and key representations.
 *
 * @module
 */

import { DECODE_REFUSAL_CODES, rethrowDecodeRefusal } from '#micro509/internal/asn1/decode-refusal';
import { readSequenceChildren, sequence } from '#micro509/internal/asn1/der';
import { bytesEqual } from '#micro509/internal/shared/bytes';
import { reparseCertificateForTrust } from '#micro509/verify/certificates';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import { compareDistinguishedNames } from '#micro509/x509/names/compare';
import type { ParsedName } from '#micro509/x509/names/model';

/**
 * Bare trust anchor — subject identity and public key material without a
 * full certificate. Used when the root CA certificate is unavailable but
 * its key is known. Build from a certificate with {@linkcode trustAnchorFromCertificate}.
 */
export interface TrustAnchor {
	/** Parsed subject distinguished name. Used for semantic issuer matching (RFC 5280 §7.1). */
	readonly subject: ParsedName;
	/** DER-encoded SubjectPublicKeyInfo used to verify signatures from this anchor. */
	readonly subjectPublicKeyInfoDer: Uint8Array;
	/** OID of the public key algorithm (e.g. `1.2.840.10045.2.1` for EC). */
	readonly publicKeyAlgorithmOid: string;
	/** OID of the key parameters, when algorithm-specific (e.g. named curve OID for EC). */
	readonly publicKeyParametersOid?: string;
	/** Hex-encoded subject key identifier for AKI matching. */
	readonly subjectKeyIdentifier?: string;
}

/** Extracts a {@linkcode TrustAnchor} from a parsed certificate, copying the subject, SPKI, and key identifiers. */
export function trustAnchorFromCertificate(certificate: ParsedCertificate): TrustAnchor {
	let normalizedCertificate: ParsedCertificate;
	try {
		normalizedCertificate = reparseCertificateForTrust(certificate);
	} catch (error) {
		rethrowDecodeRefusal(error, DECODE_REFUSAL_CODES);
		throw new Error('certificate input is malformed');
	}
	return {
		subject: normalizedCertificate.subject,
		subjectPublicKeyInfoDer: normalizedCertificate.subjectPublicKeyInfoDer,
		publicKeyAlgorithmOid: normalizedCertificate.publicKeyAlgorithmOid,
		...(normalizedCertificate.publicKeyParametersOid === undefined
			? {}
			: { publicKeyParametersOid: normalizedCertificate.publicKeyParametersOid }),
		...(normalizedCertificate.subjectKeyIdentifier === undefined
			? {}
			: { subjectKeyIdentifier: normalizedCertificate.subjectKeyIdentifier }),
	};
}

/** Whether `certificate` carries `anchor`'s name and public key: the anchor's own certificate. */
export function carriesTrustAnchorKey(
	certificate: ParsedCertificate,
	anchor: TrustAnchor,
): boolean {
	return (
		compareDistinguishedNames(certificate.subject, anchor.subject) &&
		bytesEqual(certificate.subjectPublicKeyInfoDer, anchor.subjectPublicKeyInfoDer)
	);
}

/**
 * `anchor` with `parametersDer` in its SubjectPublicKeyInfo: the trust anchor
 * information of RFC 5280 §6.1.1 (d) for a key whose path supplies its
 * parameters (§6.1.4 (e)).
 */
export function withWorkingParameters(anchor: TrustAnchor, parametersDer: Uint8Array): TrustAnchor {
	const spki = anchor.subjectPublicKeyInfoDer;
	const [algorithm, subjectPublicKey] = readSequenceChildren(spki);
	if (algorithm === undefined || subjectPublicKey === undefined) {
		throw new Error('SubjectPublicKeyInfo lacks its algorithm or key');
	}
	const algorithmDer = spki.subarray(algorithm.start - algorithm.headerLength, algorithm.end);
	const [oid] = readSequenceChildren(algorithmDer);
	if (oid === undefined) throw new Error('AlgorithmIdentifier lacks its OID');
	return {
		...anchor,
		subjectPublicKeyInfoDer: sequence([
			sequence([algorithmDer.subarray(oid.start - oid.headerLength, oid.end), parametersDer]),
			spki.subarray(subjectPublicKey.start - subjectPublicKey.headerLength, subjectPublicKey.end),
		]),
	};
}
