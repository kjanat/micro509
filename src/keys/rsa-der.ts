/** RSA AlgorithmIdentifiers for temporary WebCrypto imports. @module */

import { readAlgorithmIdentifier } from '#micro509/internal/asn1/algorithm-identifier';
import {
	concatBytes,
	nullValue,
	objectIdentifier,
	readElementView,
	sequence,
	sequenceParts,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import { RSA_ALGORITHMS } from '#micro509/internal/crypto/rsa';

/** RFC 4055 §1.2 specifies NULL parameters for rsaEncryption. */
export function rsaEncryptionIdentifier(): Uint8Array {
	return sequence([objectIdentifier(OIDS.rsaEncryption), nullValue()]);
}

/**
 * WebCrypto 2017 §21.4 and §22.4 export PSS and OAEP with the old hash in
 * the algorithm identifier. Level 2 exports generic RSA, ready for import.
 * Use only on a fresh WebCrypto export for an explicit digest change.
 * Never rewrite the algorithm restrictions on a certificate or input file.
 */
export function rsaRebindDer(
	der: Uint8Array<ArrayBuffer>,
	format: 'pkcs8' | 'spki',
	scheme: string,
): Uint8Array<ArrayBuffer> {
	const outer = readElementView(der);
	const first = readElementView(der, outer.start);
	// PrivateKeyInfo starts with a version. SubjectPublicKeyInfo starts with the algorithm.
	const algorithm = format === 'pkcs8' ? readElementView(der, first.end) : first;
	const { oid } = readAlgorithmIdentifier(der, algorithm);
	if (oid === OIDS.rsaEncryption) return der;

	const pss = scheme === RSA_ALGORITHMS.pss && oid === OIDS.rsassaPss;
	const oaep = scheme === RSA_ALGORITHMS.oaep && oid === OIDS.rsaesOaep;
	if (!pss && !oaep) throw new Error('Unexpected RSA export algorithm');

	// Only the wrapper changes. Borrow the original payload until the single
	// output allocation so the caller can wipe every copy of the key.
	const before = der.subarray(outer.start, algorithm.start - algorithm.headerLength);
	const after = der.subarray(algorithm.end);
	return concatBytes(sequenceParts([before, rsaEncryptionIdentifier(), after]));
}
