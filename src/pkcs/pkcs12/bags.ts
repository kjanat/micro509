/**
 * PKCS#12 SafeBag encoding and decoding, including bag attributes.
 *
 * @module
 */

import { decodeObjectIdentifier, decodeString, toHex } from '#micro509/internal/asn1/asn1';
import type { BerElement } from '#micro509/internal/asn1/ber';
import {
	berEncoding,
	berPrimitiveContent,
	berSequenceChildren,
	berToDefiniteLength,
} from '#micro509/internal/asn1/ber';
import {
	bmpString,
	explicitContext,
	objectIdentifier,
	octetString,
	readElement,
	readRootElement,
	sequence,
	setOf,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import { extractContextChild, extractContextOctetString } from '#micro509/pkcs/pkcs12/ber';
import { throwMicro509Error } from '#micro509/result/result';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import { parseCertificateDerOrThrow } from '#micro509/x509/certificate/read';

/** PEM string or DER bytes for a certificate to include in a PFX bag. */
export type PfxCertificateSource = string | Uint8Array | ParsedCertificate;
/** A WebCrypto private key or raw PKCS#8 DER bytes for a PFX key bag. */
export type PfxPrivateKeySource = CryptoKey | Uint8Array;

/** Optional metadata attached to a certificate or key bag inside a PFX. */
export interface PfxBagAttributesInput {
	/**
	 * Human-readable label stored as a BMPString attribute of 1 to 255 characters
	 * (RFC 2985 §5.5.1), none of them a surrogate, U+FFFE or U+FFFF.
	 */
	readonly friendlyName?: string;
	/** Opaque identifier linking a certificate bag to its corresponding key bag. */
	readonly localKeyId?: Uint8Array;
}

/** A certificate to embed in a PFX container. Input for {@linkcode createPfx}. */
export interface PfxCertificateBagInput {
	/** Certificate as PEM text or DER bytes. */
	readonly certificate: PfxCertificateSource;
	/** Optional bag-level attributes (friendly name, local key ID). */
	readonly attributes?: PfxBagAttributesInput;
}

/** A private key to embed in a PFX container. Input for {@linkcode createPfx}. */
export interface PfxPrivateKeyBagInput {
	/** Private key as a WebCrypto `CryptoKey` or raw PKCS#8 DER bytes. */
	readonly privateKey: PfxPrivateKeySource;
	/** Optional bag-level attributes (friendly name, local key ID). */
	readonly attributes?: PfxBagAttributesInput;
}

/** A single PKCS#12 bag attribute as decoded by {@linkcode parsePfxDer}. */
export interface ParsedPfxAttribute {
	/** Dotted-decimal OID identifying this attribute type. */
	readonly oid: string;
	/**
	 * Hex of each received attribute value, re-encoded with definite lengths.
	 * Universal constructed strings are joined into primitive strings. SET OF
	 * order and implicitly tagged constructed strings stay as received.
	 */
	readonly valuesHex: readonly string[];
}

/** Decoded bag attributes for a single SafeBag inside a PFX. */
export interface ParsedPfxBagAttributes {
	/** All raw attributes as OID + hex-encoded values. */
	readonly entries: readonly ParsedPfxAttribute[];
	/** Decoded BMPString friendly-name attribute, if present. */
	readonly friendlyName?: string;
	/** Hex-encoded localKeyId attribute, if present. */
	readonly localKeyId?: string;
}

/**
 * Discriminated union of SafeBag types decoded from a PFX container.
 *
 * Use `kind` to narrow: `'certificate'` | `'privateKey'` | `'unknown'`.
 */
export type ParsedPfxBag =
	| {
			/** Bag contains an X.509 certificate. */
			readonly kind: 'certificate';
			/** Dotted-decimal OID of the bag type. */
			readonly bagId: string;
			/** Decoded bag-level attributes. */
			readonly attributes: ParsedPfxBagAttributes;
			/** Parsed certificate from the certBag. */
			readonly certificate: ParsedCertificate;
	  }
	| {
			/** Bag contains a PKCS#8 private key. */
			readonly kind: 'privateKey';
			/** Dotted-decimal OID of the bag type. */
			readonly bagId: string;
			/** Decoded bag-level attributes. */
			readonly attributes: ParsedPfxBagAttributes;
			/** Raw DER-encoded PKCS#8 PrivateKeyInfo. */
			readonly pkcs8Der: Uint8Array;
	  }
	| {
			/** Bag type not recognized by this library. */
			readonly kind: 'unknown';
			/** Dotted-decimal OID of the bag type. */
			readonly bagId: string;
			/** Decoded bag-level attributes. */
			readonly attributes: ParsedPfxBagAttributes;
			/**
			 * The received bag value, re-encoded with definite lengths. Universal
			 * constructed strings are joined into primitive strings. SET OF order and
			 * implicitly tagged constructed strings stay as received.
			 */
			readonly valueDer: Uint8Array;
	  };

/** Bag attribute input that {@linkcode createPfx} refuses by throwing a `ResultError`. */
export type PfxEncoderErrorCode = 'invalid_friendly_name';

/** Encodes a certBag SafeBag wrapping a DER certificate with optional attributes. */
export function createCertificateBag(
	certificateDer: Uint8Array,
	attributes: PfxBagAttributesInput | undefined,
): Uint8Array {
	const certBag = sequence([
		objectIdentifier(OIDS.x509CertificateBagType),
		explicitContext(0, octetString(certificateDer)),
	]);
	return sequence([
		objectIdentifier(OIDS.pkcs12CertBag),
		explicitContext(0, certBag),
		...encodeBagAttributes(attributes),
	]);
}

/** Encodes a keyBag SafeBag wrapping PKCS#8 DER with optional attributes. */
export function createPrivateKeyBag(
	pkcs8Der: Uint8Array,
	attributes: PfxBagAttributesInput | undefined,
): Uint8Array {
	return sequence([
		objectIdentifier(OIDS.pkcs12KeyBag),
		explicitContext(0, pkcs8Der),
		...encodeBagAttributes(attributes),
	]);
}

/** DER-encodes optional friendlyName / localKeyId into a SET OF SEQUENCE. */
function encodeBagAttributes(attributes: PfxBagAttributesInput | undefined): readonly Uint8Array[] {
	if (attributes === undefined) {
		return [];
	}
	const out: Uint8Array[] = [];
	if (attributes.friendlyName !== undefined) {
		out.push(
			sequence([
				objectIdentifier(OIDS.friendlyName),
				setOf([encodeFriendlyName(attributes.friendlyName)]),
			]),
		);
	}
	if (attributes.localKeyId !== undefined) {
		out.push(
			sequence([objectIdentifier(OIDS.localKeyId), setOf([octetString(attributes.localKeyId)])]),
		);
	}
	return out.length === 0 ? [] : [setOf(out)];
}

/** RFC 2985 §5.5.1: `pkcs-9-ub-friendlyName`. */
const MAX_FRIENDLY_NAME_LENGTH = 255;

function encodeFriendlyName(friendlyName: string): Uint8Array {
	const refuse = (): never =>
		throwMicro509Error<PfxEncoderErrorCode>(
			'invalid_friendly_name',
			'friendlyName must be a BMPString of 1 to 255 characters, none of them a surrogate, U+FFFE or U+FFFF',
		);
	if (friendlyName.length === 0 || friendlyName.length > MAX_FRIENDLY_NAME_LENGTH) {
		return refuse();
	}
	try {
		return bmpString(friendlyName);
	} catch {
		return refuse();
	}
}

/** Decodes a single SafeBag into a {@linkcode ParsedPfxBag} discriminated union. */
export function parseSafeBag(source: Uint8Array, bag: BerElement): ParsedPfxBag {
	const children = berSequenceChildren(bag);
	const bagId = children[0];
	const bagValue = children[1];
	const attributeSet = children[2];
	if (bagId === undefined || bagValue === undefined || children.length > 3) {
		throw new Error('Malformed SafeBag');
	}
	const bagOid = decodeObjectIdentifier(berPrimitiveContent(source, bagId, 0x06));
	const attributes = parseBagAttributes(source, attributeSet);
	const value = extractContextChild(bagValue);
	if (bagOid === OIDS.pkcs12CertBag) {
		const certBagChildren = berSequenceChildren(value);
		const certType = certBagChildren[0];
		const certValue = certBagChildren[1];
		if (
			certType === undefined ||
			certValue === undefined ||
			certBagChildren.length !== 2 ||
			decodeObjectIdentifier(berPrimitiveContent(source, certType, 0x06)) !==
				OIDS.x509CertificateBagType
		) {
			throw new Error('Malformed certBag');
		}
		return {
			kind: 'certificate',
			bagId: bagOid,
			attributes,
			certificate: parseCertificateDerOrThrow(extractContextOctetString(source, certValue)),
		};
	}
	if (bagOid === OIDS.pkcs12KeyBag) {
		const pkcs8Der = berEncoding(source, value);
		readRootElement(pkcs8Der);
		return {
			kind: 'privateKey',
			bagId: bagOid,
			attributes,
			pkcs8Der,
		};
	}
	return {
		kind: 'unknown',
		bagId: bagOid,
		attributes,
		valueDer: berToDefiniteLength(source, value),
	};
}

/** Decodes the SET OF attributes attached to a SafeBag. */
function parseBagAttributes(
	source: Uint8Array,
	attributeSet: BerElement | undefined,
): ParsedPfxBagAttributes {
	if (attributeSet === undefined) {
		return { entries: [] };
	}
	if (attributeSet.tag !== 0x31) {
		throw new Error('Malformed PFX bag attributes');
	}
	const entries: ParsedPfxAttribute[] = [];
	let friendlyName: string | undefined;
	let localKeyId: string | undefined;
	for (const attribute of attributeSet.children) {
		const parts = berSequenceChildren(attribute);
		const oid = parts[0];
		const values = parts[1];
		if (oid === undefined || values === undefined || parts.length !== 2 || values.tag !== 0x31) {
			throw new Error('Malformed PFX bag attribute');
		}
		const attrOid = decodeObjectIdentifier(berPrimitiveContent(source, oid, 0x06));
		const rawValues = values.children.map((value) => berToDefiniteLength(source, value));
		entries.push({
			oid: attrOid,
			valuesHex: rawValues.map((value) => toHex(value)),
		});
		if (attrOid === OIDS.friendlyName) {
			const firstValue = rawValues[0];
			if (friendlyName !== undefined || rawValues.length !== 1 || firstValue === undefined) {
				throw new Error('Malformed friendlyName attribute');
			}
			friendlyName = decodeFriendlyName(firstValue);
			continue;
		}
		if (attrOid === OIDS.localKeyId) {
			const firstValue = rawValues[0];
			if (localKeyId !== undefined || rawValues.length !== 1 || firstValue === undefined) {
				throw new Error('Malformed localKeyId attribute');
			}
			localKeyId = decodeLocalKeyId(firstValue);
		}
	}
	return {
		entries,
		...(friendlyName === undefined ? {} : { friendlyName }),
		...(localKeyId === undefined ? {} : { localKeyId }),
	};
}

function decodeLocalKeyId(der: Uint8Array): string {
	const element = readElement(der);
	if (element.tag !== 0x04) {
		throw new Error('localKeyId must use OCTET STRING');
	}
	return toHex(element.value);
}

/** RFC 2985 §5.5.1: a friendlyName value is a BMPString of SIZE (1..255). */
function decodeFriendlyName(der: Uint8Array): string {
	const element = readElement(der);
	if (element.tag !== 0x1e) {
		throw new Error('friendlyName must be a BMPString');
	}
	const friendlyName = decodeString(0x1e, element.value);
	if (friendlyName.length < 1 || friendlyName.length > MAX_FRIENDLY_NAME_LENGTH) {
		throw new Error('friendlyName must hold 1 to 255 characters');
	}
	return friendlyName;
}
