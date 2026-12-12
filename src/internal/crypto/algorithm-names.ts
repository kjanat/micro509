/**
 * Human-readable algorithm labels for parsed OIDs.
 *
 * Shared by certificate, revocation, and PKCS parse surfaces so callers can
 * display meaningful algorithm names without memorizing dotted-decimal OIDs.
 *
 * @module
 */

import { OIDS } from '#micro509/internal/asn1/oids';
import { digestByOid, sha2SignatureByOid } from '#micro509/internal/crypto/digests';
import { primeEcByOid } from '#micro509/internal/crypto/prime-ec';
import { parseRsaPssParameters } from '#micro509/internal/crypto/rsa-pss';
import { safeCurveByOid } from '#micro509/internal/crypto/safe-curves';

/** Convert a hash or message-digest OID into a human-readable name. */
export function describeHashAlgorithm(oid: string): string {
	return digestByOid(oid)?.name ?? `Unknown (${oid})`;
}

/** Convert a signature AlgorithmIdentifier into a human-readable name. */
export function describeSignatureAlgorithm(
	oid: string,
	parametersDer: Uint8Array | undefined,
): string {
	const signature = sha2SignatureByOid(oid);
	if (signature !== undefined) {
		const label = signature.kind === 'rsa' ? 'RSA PKCS#1 v1.5' : 'ECDSA';
		return `${label} with ${signature.hash}`;
	}
	switch (oid) {
		case OIDS.sha1WithRSAEncryption:
			return 'RSA PKCS#1 v1.5 with SHA-1';
		case OIDS.rsassaPss: {
			const parsed = parseRsaPssParameters(parametersDer);
			return parsed.ok ? `RSA-PSS with ${parsed.value.hash}` : 'RSA-PSS';
		}
		case OIDS.ecdsaWithSHA1:
			return 'ECDSA with SHA-1';
		case OIDS.ecdsaWithSHA224:
			return 'ECDSA with SHA-224';
		default: {
			const curve = safeCurveByOid(oid);
			return curve?.family === 'edwards' ? curve.name : `Unknown (${oid})`;
		}
	}
}

/** Convert a SubjectPublicKeyInfo algorithm identifier into a human-readable name. */
export function describePublicKeyAlgorithm(oid: string, parametersOid: string | undefined): string {
	switch (oid) {
		case OIDS.rsaEncryption:
			return 'RSA';
		case OIDS.rsassaPss:
			return 'RSA-PSS';
		case OIDS.ecPublicKey: {
			const curve = primeEcByOid(parametersOid);
			return curve === undefined ? 'EC' : `EC ${curve.name}`;
		}
		default:
			return safeCurveByOid(oid)?.name ?? `Unknown (${oid})`;
	}
}
