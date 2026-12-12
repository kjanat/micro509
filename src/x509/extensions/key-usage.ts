/**
 * Key Usage flags and Extended Key Usage identifiers.
 *
 * @module
 */

import { decodeObjectIdentifier } from '#micro509/internal/asn1/asn1';
import {
	DEFAULT_MAX_DER_DEPTH,
	objectIdentifier,
	readSequenceChildren,
	sequence,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import { encodeKeyUsageExtension, parseKeyUsageExtension } from '#micro509/x509/extensions/bits';
import { throwExtensionEncoderError, validateOid } from '#micro509/x509/extensions/errors';
import type {
	ExtendedKeyUsage,
	KeyUsage,
	KnownExtendedKeyUsage,
	ParsedBitFlags,
} from '#micro509/x509/extensions/model';

/** Map from well-known EKU names to their dotted-decimal OIDs. */
const EXTENDED_KEY_USAGE_OIDS: Record<KnownExtendedKeyUsage, string> = {
	serverAuth: OIDS.serverAuth,
	clientAuth: OIDS.clientAuth,
	codeSigning: OIDS.codeSigning,
	emailProtection: OIDS.emailProtection,
	timeStamping: OIDS.timeStamping,
	ocspSigning: OIDS.ocspSigning,
};

/**
 * DER-encode a Key Usage BIT STRING from an array of {@linkcode KeyUsage} flags.
 *
 * @param usages Flags to set in the bit string.
 */
export function encodeKeyUsage(usages: readonly KeyUsage[]): Uint8Array {
	return encodeKeyUsageExtension(usages);
}

/**
 * DER-encode an Extended Key Usage SEQUENCE OF OIDs.
 *
 * @param usages EKU purposes to encode.
 */
export function encodeExtendedKeyUsage(usages: readonly ExtendedKeyUsage[]): Uint8Array {
	if (usages.length === 0) {
		throwExtensionEncoderError('extended_key_usage_empty', 'extendedKeyUsage must not be empty');
	}
	return sequence(usages.map((usage) => objectIdentifier(getExtendedKeyUsageOid(usage))));
}

/**
 * Resolve an {@linkcode ExtendedKeyUsage} to its dotted-decimal OID.
 *
 * @param usage Well-known string or custom OID object.
 */
export function getExtendedKeyUsageOid(usage: ExtendedKeyUsage): string {
	if (typeof usage === 'string') {
		return EXTENDED_KEY_USAGE_OIDS[usage];
	}
	return validateOid(usage.value);
}

/**
 * Map a dotted-decimal OID to an {@linkcode ExtendedKeyUsage} value.
 *
 * Returns a well-known string for recognized OIDs, or `{ type: 'oid', value }` otherwise.
 */
export function parseExtendedKeyUsageOid(oid: string): ExtendedKeyUsage {
	switch (oid) {
		case OIDS.serverAuth:
			return 'serverAuth';
		case OIDS.clientAuth:
			return 'clientAuth';
		case OIDS.codeSigning:
			return 'codeSigning';
		case OIDS.emailProtection:
			return 'emailProtection';
		case OIDS.timeStamping:
			return 'timeStamping';
		case OIDS.ocspSigning:
			return 'ocspSigning';
	}
	return { type: 'oid', value: oid };
}

/** Decodes the Key Usage BIT STRING extension value. */
export function parseKeyUsage(bytes: Uint8Array): ParsedBitFlags<KeyUsage> {
	return parseKeyUsageExtension(bytes);
}

/** Decodes the Extended Key Usage SEQUENCE OF OIDs. */
export function parseExtendedKeyUsage(bytes: Uint8Array): readonly ExtendedKeyUsage[] {
	const children = readSequenceChildren(bytes, { maxDepth: DEFAULT_MAX_DER_DEPTH });
	if (children.length === 0) {
		throw new Error('extendedKeyUsage must not be empty');
	}
	return children.map((element) => {
		if (element.tag !== 0x06) {
			throw new Error('extendedKeyUsage entry must use OBJECT IDENTIFIER');
		}
		return parseExtendedKeyUsageOid(decodeObjectIdentifier(element.value));
	});
}
