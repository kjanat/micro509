/** Byte equality for public encodings. Stops at the first difference. */
export function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
	if (left.length !== right.length) {
		return false;
	}
	for (let index = 0; index < left.length; index += 1) {
		if (left[index] !== right[index]) {
			return false;
		}
	}
	return true;
}

/** Compares two optional byte arrays; two absent values are equal. */
export function optionalBytesEqual(
	left: Uint8Array | undefined,
	right: Uint8Array | undefined,
): boolean {
	if (left === undefined || right === undefined) {
		return left === right;
	}
	return bytesEqual(left, right);
}
