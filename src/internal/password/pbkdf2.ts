/**
 * PBKDF2 parameters (RFC 8018 Appendix A.2) and WebCrypto derivation.
 *
 * @module
 */

import { toArrayBuffer } from '#micro509/internal/asn1/asn1';
import type { DerElement } from '#micro509/internal/asn1/der';
import {
	integerFromNumber,
	objectIdentifier,
	octetString,
	readSequenceChildren,
	sequence,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import type { DIGESTS } from '#micro509/internal/crypto/digests';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';

export const WEBCRYPTO_MAX_PBKDF2_ITERATIONS = 0xffff_ffff;

export type Pbkdf2Hash = keyof typeof DIGESTS;

/**
 * Identify the optional INTEGER before the PRF. Keep the original elements so
 * each profile can check salt choices, defaults, trailing fields and integer
 * bounds in the order required by its diagnostics.
 */
export function readPbkdf2Fields(
	der: Uint8Array,
	label: string,
): {
	readonly salt: DerElement;
	readonly iterationCount: DerElement;
	readonly keyLength: DerElement | undefined;
	readonly prf: DerElement | undefined;
	readonly hasTrailingFields: boolean;
} {
	const fields = readSequenceChildren(der);
	const [salt, iterationCount, third] = fields;
	if (salt === undefined || iterationCount === undefined || iterationCount.tag !== 0x02) {
		throw new Error(`Malformed ${label}`);
	}
	const keyLength = third?.tag === 0x02 ? third : undefined;
	const prfIndex = keyLength === undefined ? 2 : 3;
	return {
		salt,
		iterationCount,
		keyLength,
		prf: fields[prfIndex],
		hasTrailingFields: fields.length > prfIndex + 1,
	};
}

/** Both writers emit keyLength. A caller selecting the default PRF omits its encoding. */
export function encodePbkdf2AlgorithmIdentifier(
	salt: Uint8Array,
	iterations: number,
	keyLength: number,
	prf: Uint8Array | undefined,
): Uint8Array {
	return sequence([
		objectIdentifier(OIDS.pbkdf2),
		sequence([
			octetString(salt),
			integerFromNumber(iterations),
			integerFromNumber(keyLength),
			...(prf === undefined ? [] : [prf]),
		]),
	]);
}

export function isPbkdf2IterationCount(iterations: number): boolean {
	return (
		Number.isInteger(iterations) && iterations >= 1 && iterations <= WEBCRYPTO_MAX_PBKDF2_ITERATIONS
	);
}

export function assertPbkdf2IterationCount(iterations: number): void {
	if (!isPbkdf2IterationCount(iterations)) {
		throw new RangeError(
			`Invalid iterations: must be an integer from 1 to ${WEBCRYPTO_MAX_PBKDF2_ITERATIONS}, got ${iterations}`,
		);
	}
}

function importPbkdf2Password(
	password: Uint8Array,
	usage: 'deriveBits' | 'deriveKey',
): Promise<CryptoKey> {
	return getCrypto().subtle.importKey('raw', toArrayBuffer(password), 'PBKDF2', false, [usage]);
}

/** Derive a non-extractable key without exposing the raw key bytes. */
export async function derivePbkdf2Key(
	password: Uint8Array,
	salt: Uint8Array,
	iterations: number,
	hash: Pbkdf2Hash,
	algorithm: AesDerivedKeyParams,
	usages: KeyUsage[],
): Promise<CryptoKey> {
	assertPbkdf2IterationCount(iterations);
	const passwordKey = await importPbkdf2Password(password, 'deriveKey');
	return getCrypto().subtle.deriveKey(
		{ name: 'PBKDF2', salt: toArrayBuffer(salt), iterations, hash },
		passwordKey,
		algorithm,
		false,
		usages,
	);
}

export async function derivePbkdf2Bytes(
	password: Uint8Array,
	salt: Uint8Array,
	iterations: number,
	hash: Pbkdf2Hash,
	length: number,
): Promise<Uint8Array> {
	assertPbkdf2IterationCount(iterations);
	const passwordKey = await importPbkdf2Password(password, 'deriveBits');
	return new Uint8Array(
		await getCrypto().subtle.deriveBits(
			{ name: 'PBKDF2', salt: toArrayBuffer(salt), iterations, hash },
			passwordKey,
			length * 8,
		),
	);
}
