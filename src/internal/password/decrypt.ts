/** Password-protected AES-CBC decryption shared by PBES2 and traditional PEM. @module */

import { toArrayBuffer } from '#micro509/internal/asn1/asn1';
import { getCrypto, runProviderOperation } from '#micro509/internal/crypto/webcrypto';
import { wrongPasswordError } from '#micro509/internal/password/errors';
import { rethrowIfInvariant, throwMicro509Error } from '#micro509/result/result';

/** Derivation failures say nothing about the password. Only CBC rejection can indicate bad padding. */
export async function decryptPasswordProtectedData(
	deriveKey: () => Promise<CryptoKey>,
	iv: Uint8Array,
	ciphertext: Uint8Array,
	rejectionMessage: string,
): Promise<Uint8Array> {
	const key = await runProviderOperation(
		'WebCrypto could not derive the decryption key',
		deriveKey,
	);
	try {
		const plaintext = await getCrypto().subtle.decrypt(
			{ name: 'AES-CBC', iv: toArrayBuffer(iv) },
			key,
			toArrayBuffer(ciphertext),
		);
		return new Uint8Array(plaintext);
	} catch (error) {
		rethrowIfInvariant(error);
		// WebCrypto cannot distinguish a wrong password from corrupted ciphertext.
		if (error instanceof DOMException && error.name === 'OperationError') {
			throw wrongPasswordError(rejectionMessage);
		}
		throwMicro509Error('provider_failure', 'WebCrypto could not decrypt the key material');
	}
}
