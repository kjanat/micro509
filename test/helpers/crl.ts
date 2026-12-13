import {
	bitString,
	concatBytes,
	explicitContext,
	implicitConstructedContext,
	integer,
	readElement,
	readSequenceChildren,
	sequence,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import {
	encodeAlgorithmIdentifier,
	getSignatureAlgorithm,
	signBytes,
} from '#micro509/internal/crypto/signing';
import type { GeneralName } from '#micro509/x509';
import { encodeSubjectAltName } from '#micro509/x509';
import {
	childAt,
	childrenOf,
	decodeObjectIdentifier,
	encodeExtension,
	hexToBytes,
	sliceElement,
} from '#test/helpers/der';

/**
 * Encode a CRLDistributionPoints value with an arbitrary cRLIssuer, bypassing the
 * builder's RFC 5280 §4.2.1.13 directoryName validation. Feeds the parser and
 * revocation scanner the non-conformant inputs the conformant builder refuses to emit.
 */
export function encodeUncheckedCrlDistributionPoints(
	points: readonly {
		readonly fullNameUri?: string;
		readonly relativeNameSetDer?: Uint8Array;
		readonly crlIssuerDer?: Uint8Array;
		readonly crlIssuer?: readonly GeneralName[];
	}[],
): Uint8Array {
	return sequence(
		points.map((point) => {
			const fields: Uint8Array[] = [];
			if (point.fullNameUri !== undefined) {
				fields.push(
					implicitConstructedContext(
						0,
						implicitConstructedContext(
							0,
							encodeSubjectAltName({ type: 'uri', value: point.fullNameUri }),
						),
					),
				);
			}
			if (point.relativeNameSetDer !== undefined) {
				const set = readElement(point.relativeNameSetDer);
				fields.push(
					implicitConstructedContext(
						0,
						implicitConstructedContext(1, point.relativeNameSetDer.slice(set.start, set.end)),
					),
				);
			}
			const crlIssuerDer =
				point.crlIssuerDer ??
				(point.crlIssuer === undefined
					? undefined
					: concatBytes(point.crlIssuer.map(encodeSubjectAltName)));
			if (crlIssuerDer !== undefined) {
				fields.push(implicitConstructedContext(2, crlIssuerDer));
			}
			return sequence(fields);
		}),
	);
}

export interface RevokedEntryCertificateIssuerOverride {
	readonly entryIndex: number;
	readonly names: readonly GeneralName[];
}

export async function withoutCrlNextUpdate(
	crlDer: Uint8Array,
	signerPrivateKey: CryptoKey,
): Promise<Uint8Array> {
	const tbsDer = childAt(crlDer, 0);
	const tbsChildren = readSequenceChildren(tbsDer);
	const nextUpdateIndex = tbsChildren[0]?.tag === 0x02 ? 4 : 3;
	const nextUpdate = tbsChildren[nextUpdateIndex];
	if (nextUpdate === undefined || (nextUpdate.tag !== 0x17 && nextUpdate.tag !== 0x18)) {
		throw new Error('CRL has no nextUpdate');
	}
	const trimmedTbsDer = sequence(
		tbsChildren
			.filter((_, index) => index !== nextUpdateIndex)
			.map((child) => sliceElement(tbsDer, child)),
	);
	const signatureAlgorithm = getSignatureAlgorithm(signerPrivateKey);
	const signatureValue = await signBytes(signerPrivateKey, signatureAlgorithm, trimmedTbsDer);
	return sequence([
		trimmedTbsDer,
		encodeAlgorithmIdentifier(signatureAlgorithm),
		bitString(signatureValue),
	]);
}

export async function withCrlExtension(
	crlDer: Uint8Array,
	signerPrivateKey: CryptoKey,
	oid: string,
	valueDer: Uint8Array,
	critical: boolean,
): Promise<Uint8Array> {
	const tbsDer = childAt(crlDer, 0);
	const tbsChildren = readSequenceChildren(tbsDer);
	const added = encodeExtension(oid, valueDer, critical);
	const wrapper = tbsChildren.find((child) => child.tag === 0xa0);
	const existing =
		wrapper === undefined
			? []
			: childrenOf(tbsDer, wrapper).flatMap((list) =>
					childrenOf(tbsDer, list).map((entry) => sliceElement(tbsDer, entry)),
				);
	const extensions = explicitContext(0, sequence([...existing, added]));
	const rebuiltTbsDer = sequence([
		...tbsChildren
			.filter((child) => child.tag !== 0xa0)
			.map((child) => sliceElement(tbsDer, child)),
		extensions,
	]);
	const signatureAlgorithm = getSignatureAlgorithm(signerPrivateKey);
	const signatureValue = await signBytes(signerPrivateKey, signatureAlgorithm, rebuiltTbsDer);
	return sequence([
		rebuiltTbsDer,
		encodeAlgorithmIdentifier(signatureAlgorithm),
		bitString(signatureValue),
	]);
}

/** Re-signs a CRL with `issuerDer` as its issuer Name. */
export async function withCrlIssuer(
	crlDer: Uint8Array,
	signerPrivateKey: CryptoKey,
	issuerDer: Uint8Array,
): Promise<Uint8Array> {
	const tbsDer = childAt(crlDer, 0);
	const tbsChildren = readSequenceChildren(tbsDer);
	const issuerIndex = tbsChildren[0]?.tag === 0x02 ? 2 : 1;
	const rebuiltTbsDer = sequence(
		tbsChildren.map((child, index) =>
			index === issuerIndex ? issuerDer : sliceElement(tbsDer, child),
		),
	);
	const signatureAlgorithm = getSignatureAlgorithm(signerPrivateKey);
	const signatureValue = await signBytes(signerPrivateKey, signatureAlgorithm, rebuiltTbsDer);
	return sequence([
		rebuiltTbsDer,
		encodeAlgorithmIdentifier(signatureAlgorithm),
		bitString(signatureValue),
	]);
}

export async function addRevokedEntryCertificateIssuers(
	crlDer: Uint8Array,
	signerPrivateKey: CryptoKey,
	overrides: readonly RevokedEntryCertificateIssuerOverride[],
): Promise<Uint8Array> {
	const top = readSequenceChildren(crlDer);
	const tbsCertList = top[0];
	if (tbsCertList === undefined) {
		throw new Error('CRL missing TBSCertList');
	}
	const tbsDer = sliceElement(crlDer, tbsCertList);
	const tbsChildren = readSequenceChildren(tbsDer);
	let cursor = 3;
	if (tbsChildren[0]?.tag === 0x02) {
		cursor += 1;
	}
	const maybeNextUpdate = tbsChildren[cursor];
	if (
		maybeNextUpdate !== undefined &&
		(maybeNextUpdate.tag === 0x17 || maybeNextUpdate.tag === 0x18)
	) {
		cursor += 1;
	}
	const revokedCertificates = tbsChildren[cursor];
	if (revokedCertificates === undefined || revokedCertificates.tag !== 0x30) {
		throw new Error('CRL missing revokedCertificates sequence');
	}
	const rebuiltEntries = childrenOf(tbsDer, revokedCertificates).map((entry, entryIndex) => {
		const entryDer = sliceElement(tbsDer, entry);
		const entryChildren = readSequenceChildren(entryDer);
		const serialNumber = entryChildren[0];
		const revocationDate = entryChildren[1];
		if (serialNumber === undefined || revocationDate === undefined) {
			throw new Error('Revoked certificate entry is incomplete');
		}
		const override = overrides.find((candidate) => candidate.entryIndex === entryIndex);
		if (override === undefined) {
			return entryDer;
		}
		const existingExtensions = entryChildren[2];
		const encodedExtensions =
			existingExtensions === undefined
				? []
				: childrenOf(tbsDer, existingExtensions).map((extension) =>
						sliceElement(entryDer, extension),
					);
		const certificateIssuerExtension = encodeExtension(
			OIDS.certificateIssuer,
			sequence(override.names.map((name) => encodeSubjectAltName(name))),
			true,
		);
		return sequence([
			sliceElement(entryDer, serialNumber),
			sliceElement(entryDer, revocationDate),
			sequence([...encodedExtensions, certificateIssuerExtension]),
		]);
	});
	const rebuiltTbsChildren = tbsChildren.map((child, childIndex) =>
		childIndex === cursor ? sequence(rebuiltEntries) : sliceElement(tbsDer, child),
	);
	const rebuiltTbsDer = sequence(rebuiltTbsChildren);
	const signatureAlgorithm = getSignatureAlgorithm(signerPrivateKey);
	const signatureValue = await signBytes(signerPrivateKey, signatureAlgorithm, rebuiltTbsDer);
	return sequence([
		rebuiltTbsDer,
		encodeAlgorithmIdentifier(signatureAlgorithm),
		bitString(signatureValue),
	]);
}

/** Re-signs a CRL with the cRLReason of every revoked entry set to the raw ENUMERATED `code`. */
export async function withRevokedEntryReasonCode(
	crlDer: Uint8Array,
	signerPrivateKey: CryptoKey,
	code: number | bigint,
	critical = false,
): Promise<Uint8Array> {
	const tbsDer = childAt(crlDer, 0);
	const tbsChildren = readSequenceChildren(tbsDer);
	const revokedIndex = tbsChildren.findIndex((child, index) => {
		const previous = tbsChildren[index - 1]?.tag;
		return child.tag === 0x30 && (previous === 0x17 || previous === 0x18);
	});
	const revokedCertificates = tbsChildren[revokedIndex];
	if (revokedCertificates === undefined) {
		throw new Error('CRL missing revokedCertificates sequence');
	}
	const hex = BigInt(code).toString(16);
	const enumerated = concatBytes([
		Uint8Array.of(0x0a),
		integer(hexToBytes(hex.length % 2 === 0 ? hex : `0${hex}`)).subarray(1),
	]);
	const reason = encodeExtension(OIDS.cRLReason, enumerated, critical);
	const rebuiltEntries = childrenOf(tbsDer, revokedCertificates).map((entry) => {
		const entryDer = sliceElement(tbsDer, entry);
		const [serialNumber, revocationDate, extensions] = readSequenceChildren(entryDer);
		if (serialNumber === undefined || revocationDate === undefined) {
			throw new Error('Revoked certificate entry is incomplete');
		}
		const kept = (extensions === undefined ? [] : childrenOf(entryDer, extensions))
			.map((extension) => sliceElement(entryDer, extension))
			.filter((extensionDer) => {
				const oid = readSequenceChildren(extensionDer)[0];
				return oid === undefined || decodeObjectIdentifier(oid.value) !== OIDS.cRLReason;
			});
		return sequence([
			sliceElement(entryDer, serialNumber),
			sliceElement(entryDer, revocationDate),
			sequence([...kept, reason]),
		]);
	});
	const rebuiltTbsDer = sequence(
		tbsChildren.map((child, index) =>
			index === revokedIndex ? sequence(rebuiltEntries) : sliceElement(tbsDer, child),
		),
	);
	const signatureAlgorithm = getSignatureAlgorithm(signerPrivateKey);
	const signatureValue = await signBytes(signerPrivateKey, signatureAlgorithm, rebuiltTbsDer);
	return sequence([
		rebuiltTbsDer,
		encodeAlgorithmIdentifier(signatureAlgorithm),
		bitString(signatureValue),
	]);
}
