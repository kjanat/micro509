/** AES-CBC identifiers and sizes shared by PBES2 and traditional PEM. @module */

import { OIDS } from '#micro509/internal/asn1/oids';

/** All AES key sizes use a 128-bit block. */
export const AES_BLOCK_BYTES = 16;

/** AES-CBC cipher names with an explicit key size. */
export type AesCbcCipher = 'AES-128-CBC' | 'AES-192-CBC' | 'AES-256-CBC';

export interface AesCbcProfile {
	readonly name: AesCbcCipher;
	readonly oid: string;
	readonly keyLengthBits: number;
	readonly keyLengthBytes: number;
}

function aesCbc(bits: 128 | 192 | 256, oid: string): AesCbcProfile {
	return { name: `AES-${bits}-CBC`, oid, keyLengthBits: bits, keyLengthBytes: bits / 8 };
}

const profiles = [
	aesCbc(128, OIDS.aes128Cbc),
	aesCbc(192, OIDS.aes192Cbc),
	aesCbc(256, OIDS.aes256Cbc),
];

/** Resolve an exact cipher name, including names read from DEK-Info. */
export function aesCbcByName(name: string | undefined): AesCbcProfile | undefined {
	return profiles.find((profile) => profile.name === name);
}

/** Resolve the encryption scheme identifier in PBES2 parameters. */
export function aesCbcByOid(oid: string): AesCbcProfile | undefined {
	return profiles.find((profile) => profile.oid === oid);
}
