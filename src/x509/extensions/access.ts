/**
 * Authority information access and the noRevAvail marker.
 *
 * @module
 */

import { childrenOf, decodeObjectIdentifier, requireElement } from '#micro509/internal/asn1/asn1';
import {
	DEFAULT_MAX_DER_DEPTH,
	objectIdentifier,
	readRootElement,
	sequence,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import { encodeSubjectAltName } from '#micro509/x509/extensions/alternative-names';
import { throwExtensionEncoderError, validateOid } from '#micro509/x509/extensions/errors';
import type {
	AuthorityInfoAccessMethod,
	AuthorityInformationAccess,
	AuthorityInformationAccessInput,
	KnownAuthorityInfoAccessMethod,
} from '#micro509/x509/extensions/model';
import { parseGeneralName } from '#micro509/x509/names/general';

/** Decode a noRevAvail extension value, which RFC 9608 §2 defines as NULL. */
export function decodeNoRevAvail(valueDer: Uint8Array): true {
	const element = readRootElement(valueDer, { maxDepth: DEFAULT_MAX_DER_DEPTH });
	if (element.tag !== 0x05 || element.value.length !== 0) {
		throw new Error('noRevAvail must be NULL');
	}
	return true;
}

/** Map from well-known AIA method names to their dotted-decimal OIDs. */
const AUTHORITY_INFO_ACCESS_METHOD_OIDS: Record<KnownAuthorityInfoAccessMethod, string> = {
	ocsp: OIDS.ocspAccessMethod,
	caIssuers: OIDS.caIssuersAccessMethod,
};

/**
 * DER-encode an Authority Information Access SEQUENCE.
 *
 * @param entries AIA entries (OCSP, caIssuers, or custom) to encode.
 */
export function encodeAuthorityInfoAccess(
	entries: readonly AuthorityInformationAccessInput[],
): Uint8Array {
	assertAuthorityInfoAccessProfile(entries);
	return sequence(
		entries.map((entry) =>
			sequence([
				objectIdentifier(getAuthorityInfoAccessMethodOid(entry.method)),
				encodeSubjectAltName(entry.location),
			]),
		),
	);
}

/**
 * @internal RFC 5280 §4.2.2.1 and RFC 6960 §3.1 rules for Authority Information
 * Access: at least one entry, and an id-ad-ocsp location that is a URI.
 *
 * The method OID is resolved before the URI check so a custom-OID wrapper cannot
 * smuggle a non-URI OCSP location past the input union.
 */
export function assertAuthorityInfoAccessProfile(
	entries: readonly AuthorityInformationAccess[],
): void {
	if (entries.length === 0) {
		throwExtensionEncoderError(
			'authority_info_access_empty',
			'authorityInfoAccess must not be empty',
		);
	}
	for (const entry of entries) {
		const methodOid = getAuthorityInfoAccessMethodOid(entry.method);
		if (methodOid === OIDS.ocspAccessMethod && entry.location.type !== 'uri') {
			throwExtensionEncoderError(
				'authority_info_access_ocsp_not_uri',
				'authorityInfoAccess OCSP location must be a URI',
			);
		}
	}
}

/**
 * Resolve an {@linkcode AuthorityInfoAccessMethod} to its dotted-decimal OID.
 *
 * @param method Well-known string or custom OID object.
 */
export function getAuthorityInfoAccessMethodOid(method: AuthorityInfoAccessMethod): string {
	if (typeof method === 'string') {
		return AUTHORITY_INFO_ACCESS_METHOD_OIDS[method];
	}
	return validateOid(method.value);
}

/**
 * Map a dotted-decimal OID to an {@linkcode AuthorityInfoAccessMethod} value.
 *
 * Returns `'ocsp'` or `'caIssuers'` for recognized OIDs, or `{ type: 'oid', value }` otherwise.
 */
export function parseAuthorityInfoAccessMethodOid(oid: string): AuthorityInfoAccessMethod {
	switch (oid) {
		case OIDS.ocspAccessMethod:
			return 'ocsp';
		case OIDS.caIssuersAccessMethod:
			return 'caIssuers';
	}
	return { type: 'oid', value: oid };
}

/** Decodes the Authority Information Access extension value. */
export function parseAuthorityInfoAccess(bytes: Uint8Array): readonly AuthorityInformationAccess[] {
	const sequenceElement = requireElement(
		readRootElement(bytes, { maxDepth: DEFAULT_MAX_DER_DEPTH }),
		'authorityInfoAccess sequence',
	);
	if (sequenceElement.tag !== 0x30) {
		throw new Error('authorityInfoAccess must use SEQUENCE');
	}
	const accessDescriptions = childrenOf(bytes, sequenceElement);
	if (accessDescriptions.length === 0) {
		throw new Error('authorityInfoAccess must not be empty');
	}
	return accessDescriptions.map((element) => {
		if (element.tag !== 0x30) {
			throw new Error('authorityInfoAccess entry must use SEQUENCE');
		}
		const children = childrenOf(bytes, element);
		if (children.length !== 2) {
			throw new Error('authorityInfoAccess entry must contain method and location only');
		}
		const method = requireElement(children[0], 'authorityInfoAccess method');
		const location = requireElement(children[1], 'authorityInfoAccess location');
		if (method.tag !== 0x06) {
			throw new Error('authorityInfoAccess method must use OBJECT IDENTIFIER');
		}
		return {
			method: parseAuthorityInfoAccessMethodOid(decodeObjectIdentifier(method.value)),
			location: parseGeneralName(bytes, location),
		};
	});
}
