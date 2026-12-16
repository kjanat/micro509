/** SHA digest sizes and identifiers. Callers select the profiles their protocol admits. @module */

import { OIDS } from '#micro509/internal/asn1/oids';
import type { DigestName, Sha2DigestName } from '#micro509/internal/crypto/digest-names';
import { DIGEST_BYTES, isSha2DigestName } from '#micro509/internal/crypto/digest-names';

interface DigestProfile<Name extends DigestName> {
	readonly name: Name;
	readonly oid: string;
	readonly bytes: (typeof DIGEST_BYTES)[Name];
	readonly blockBytes: number;
	readonly hmac: `HMAC-${Name}`;
	readonly hmacOid: string;
}

function digest<Name extends DigestName>(
	name: Name,
	oid: string,
	blockBytes: number,
	hmacOid: string,
): DigestProfile<Name> {
	return { name, oid, bytes: DIGEST_BYTES[name], blockBytes, hmac: `HMAC-${name}`, hmacOid };
}

type Sha2Profiles = {
	readonly [Name in Sha2DigestName]: DigestProfile<Name> & {
		readonly rsaOid: string;
		readonly ecdsaOid: string;
	};
};

const sha2: Sha2Profiles = {
	'SHA-256': {
		...digest('SHA-256', OIDS.sha256, 64, OIDS.hmacWithSHA256),
		rsaOid: OIDS.sha256WithRSAEncryption,
		ecdsaOid: OIDS.ecdsaWithSHA256,
	},
	'SHA-384': {
		...digest('SHA-384', OIDS.sha384, 128, OIDS.hmacWithSHA384),
		rsaOid: OIDS.sha384WithRSAEncryption,
		ecdsaOid: OIDS.ecdsaWithSHA384,
	},
	'SHA-512': {
		...digest('SHA-512', OIDS.sha512, 128, OIDS.hmacWithSHA512),
		rsaOid: OIDS.sha512WithRSAEncryption,
		ecdsaOid: OIDS.ecdsaWithSHA512,
	},
};

/** SHA-2 profiles with fixed RSA PKCS#1 v1.5 and ECDSA signature OIDs. */
export type Sha2Digest = Sha2Profiles[Sha2DigestName];

/** Digest and HMAC parameters indexed by WebCrypto hash name. */
export const DIGESTS: Sha2Profiles & { readonly 'SHA-1': DigestProfile<'SHA-1'> } = {
	'SHA-1': digest('SHA-1', OIDS.sha1, 64, OIDS.hmacWithSHA1),
	...sha2,
};

type Digest = (typeof DIGESTS)[DigestName];
const allDigests = Object.values(DIGESTS);
const sha2Digests = Object.values(sha2);

/** Look up only the SHA-2 hashes with signature profiles. */
export function sha2ByName(name: unknown): Sha2Digest | undefined {
	return isSha2DigestName(name) ? sha2[name] : undefined;
}

/** Resolve an ASN.1 digest identifier, including SHA-1 for legacy formats. */
export function digestByOid(oid: string | undefined): Digest | undefined {
	return allDigests.find((digest) => digest.oid === oid);
}

/** Resolve an HMAC identifier independently of digest and signature identifiers. */
export function hmacByOid(oid: string): Digest | undefined {
	return allDigests.find((digest) => digest.hmacOid === oid);
}

/** Look up the digest underlying a named HMAC. */
export function hmacByName(name: string): Digest | undefined {
	return allDigests.find((digest) => digest.hmac === name);
}

/** A fixed signature OID chooses its own hash, independently of the key's curve. */
export function sha2SignatureByOid(
	oid: string,
): { readonly kind: 'rsa' | 'ecdsa'; readonly hash: Sha2Digest['name'] } | undefined {
	for (const digest of sha2Digests) {
		if (oid === digest.rsaOid) return { kind: 'rsa', hash: digest.name };
		if (oid === digest.ecdsaOid) return { kind: 'ecdsa', hash: digest.name };
	}
	return undefined;
}
