/**
 * Compare the digests in CMS signed attributes and PKCS#12 MacData.
 *
 * @module
 */

/** Visit every byte when the digest lengths agree. */
export function equalDigestBytes(left: Uint8Array, right: Uint8Array): boolean {
	if (left.length !== right.length) {
		return false;
	}
	let result = 0;
	for (let index = 0; index < left.length; index += 1) {
		result |= (left[index] ?? 0) ^ (right[index] ?? 0);
	}
	return result === 0;
}
