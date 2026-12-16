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
import type { ExtendedKeyUsage, KeyUsage, ParsedBitFlags } from '#micro509/x509/extensions/model';
import { KNOWN_EXTENDED_KEY_USAGES } from '#micro509/x509/extensions/model';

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
		if (!KNOWN_EXTENDED_KEY_USAGES.includes(usage)) {
			throwExtensionEncoderError(
				'unknown_extended_key_usage',
				'Expected a named extended key usage or an explicit OID',
			);
		}
		return OIDS[usage];
	}
	return validateOid(usage.value);
}

/**
 * Map a dotted-decimal OID to an {@linkcode ExtendedKeyUsage} value.
 *
 * Returns a well-known string for recognized OIDs, or `{ type: 'oid', value }` otherwise.
 */
export function parseExtendedKeyUsageOid(oid: string): ExtendedKeyUsage {
	return (
		KNOWN_EXTENDED_KEY_USAGES.find((name) => OIDS[name] === oid) ?? { type: 'oid', value: oid }
	);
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
