/**
 * Issue a signed X.509 v2 complete or delta CRL with its extensions and revoked entries.
 *
 * @module
 */

import { hexToBytes } from '#micro509/internal/asn1/asn1';
import { DECODE_REFUSAL_CODES, rethrowDecodeRefusal } from '#micro509/internal/asn1/decode-refusal';
import {
	bitString,
	explicitContext,
	generalizedTime,
	implicitConstructedContext,
	implicitPrimitiveContext,
	integer,
	integerFromNumber,
	sequence,
	time,
	tlv,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import {
	encodeAlgorithmIdentifier,
	getSignatureAlgorithm,
	signBytes,
} from '#micro509/internal/crypto/signing';
import { base64Encode } from '#micro509/internal/shared/base64';
import { pemEncode } from '#micro509/pem/pem';
import { throwMicro509Error } from '#micro509/result/result';
import type {
	CertificateRevocationListMaterial,
	CreateCertificateRevocationListInput,
	CrlCertificateSource,
	RevokedCertificateInput,
} from '#micro509/revocation/crl/model';
import { REVOCATION_REASON_CODES } from '#micro509/revocation/crl/reasons';
import { normalizeCertificate } from '#micro509/revocation/source';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import { encodeExtension } from '#micro509/x509/extensions';
import { encodeDistributionPointReasonFlagsContent } from '#micro509/x509/extensions/bits';
import {
	encodeCrlDistributionPoints,
	encodeDistributionPointName,
} from '#micro509/x509/extensions/distribution-points';
import {
	encodeAuthorityKeyIdentifier,
	issuerKeyIdentifier,
} from '#micro509/x509/extensions/key-identifiers';
import type { DistributionPoint, IssuingDistributionPoint } from '#micro509/x509/extensions/model';
import { encodeName, isNameInputEmpty } from '#micro509/x509/names/encode';

/**
 * Signs and encodes an X.509 v2 CRL.
 *
 * Always embeds the Authority Key Identifier and CRLNumber extensions
 * (RFC 5280 §5.2), plus delta CRL indicator, issuing distribution point and
 * freshest-CRL extensions as configured.
 *
 * @example
 * ```ts
 * import { createCertificateRevocationList } from 'micro509';
 *
 * const crl = await createCertificateRevocationList({
 *   issuer: { commonName: 'Example CA' },
 *   signerPrivateKey: caPrivateKey,
 *   issuerCertificate: caCertificatePem,
 *   thisUpdate: new Date('2025-01-01'),
 *   nextUpdate: new Date('2025-02-01'),
 *   crlNumber: 42,
 *   revokedCertificates: [
 *     { serialNumber: revokedSerial, reasonCode: 'keyCompromise' },
 *   ],
 * });
 * // crl.pem, crl.der, crl.base64
 * ```
 */
export async function createCertificateRevocationList(
	input: CreateCertificateRevocationListInput,
): Promise<CertificateRevocationListMaterial> {
	if (isNameInputEmpty(input.issuer)) {
		throwCrlEncoderError(
			'issuer_distinguished_name_empty',
			'issuer must be a non-empty distinguished name',
		);
	}
	const issuerCertificate = issuerCertificateOf(input.issuerCertificate);
	const crlNumber = encodeCrlNumber(input.crlNumber, 'crlNumber');
	const baseCrlNumber =
		input.baseCrlNumber === undefined
			? undefined
			: encodeCrlNumber(input.baseCrlNumber, 'baseCrlNumber');
	const signatureAlgorithm = getSignatureAlgorithm(input.signerPrivateKey);
	const thisUpdate = input.thisUpdate ?? new Date();
	const nextUpdate = input.nextUpdate;
	assertCrlDate(thisUpdate, 'thisUpdate');
	assertCrlDate(nextUpdate, 'nextUpdate');
	for (const entry of input.revokedCertificates ?? []) {
		assertCrlDate(entry.revocationDate, 'revocationDate');
		assertCrlDate(entry.invalidityDate, 'invalidityDate');
	}
	if (Math.floor(nextUpdate.getTime() / 1000) <= Math.floor(thisUpdate.getTime() / 1000)) {
		throwCrlEncoderError(
			'next_update_not_after_this_update',
			'nextUpdate must be at least one second later than thisUpdate',
		);
	}
	const extensions = buildCrlExtensions(
		issuerCertificate,
		crlNumber,
		baseCrlNumber,
		input.issuingDistributionPoint,
		input.freshestCrlDistributionPoints,
	);
	const revoked = input.revokedCertificates ?? [];
	const revokedSequence =
		revoked.length === 0
			? []
			: [sequence(revoked.map((entry) => createRevokedCertificate(entry, thisUpdate)))];
	const tbsCertList = sequence([
		integerFromNumber(1),
		encodeAlgorithmIdentifier(signatureAlgorithm),
		encodeName(input.issuer),
		time(thisUpdate),
		time(nextUpdate),
		...revokedSequence,
		explicitContext(0, sequence(extensions)),
	]);
	const signatureValue = await signBytes(input.signerPrivateKey, signatureAlgorithm, tbsCertList);
	const der = sequence([
		tbsCertList,
		encodeAlgorithmIdentifier(signatureAlgorithm),
		bitString(signatureValue),
	]);
	return {
		der,
		pem: pemEncode('X509 CRL', der),
		base64: base64Encode(der),
	};
}

/** Assembles the CRL-level v2 extensions (AKI, CRLNumber, deltaCRLIndicator, IDP, freshestCRL). */
function buildCrlExtensions(
	issuerCertificate: ParsedCertificate,
	crlNumber: Uint8Array,
	baseCrlNumber?: Uint8Array,
	issuingDistributionPoint?: IssuingDistributionPoint,
	freshestCrlDistributionPoints?: readonly DistributionPoint[],
): Uint8Array[] {
	const extensions: Uint8Array[] = [
		encodeExtension(
			OIDS.authorityKeyIdentifier,
			encodeAuthorityKeyIdentifier(issuerKeyIdentifier(issuerCertificate)),
		),
		encodeExtension(OIDS.cRLNumber, crlNumber),
	];
	if (baseCrlNumber !== undefined) {
		extensions.push(encodeExtension(OIDS.deltaCRLIndicator, baseCrlNumber, true));
	}
	if (issuingDistributionPoint !== undefined) {
		extensions.push(
			encodeExtension(
				OIDS.issuingDistributionPoint,
				encodeIssuingDistributionPoint(issuingDistributionPoint),
				true,
			),
		);
	}
	if (freshestCrlDistributionPoints !== undefined && freshestCrlDistributionPoints.length > 0) {
		extensions.push(
			encodeExtension(OIDS.freshestCRL, encodeCrlDistributionPoints(freshestCrlDistributionPoints)),
		);
	}
	return extensions;
}

/** DER-encodes a single revokedCertificate SEQUENCE (serial, date, optional extensions). */
function createRevokedCertificate(entry: RevokedCertificateInput, thisUpdate: Date): Uint8Array {
	const extensions = buildRevokedCertificateExtensions(entry);
	return sequence([
		integer(entry.serialNumber),
		time(entry.revocationDate ?? thisUpdate),
		...(extensions.length === 0 ? [] : [sequence(extensions)]),
	]);
}

/** Encodes CRL entry extensions (reasonCode, invalidityDate). */
function buildRevokedCertificateExtensions(entry: RevokedCertificateInput): Uint8Array[] {
	const extensions: Uint8Array[] = [];
	if (entry.reasonCode !== undefined) {
		extensions.push(
			encodeExtension(
				OIDS.cRLReason,
				tlv(0x0a, Uint8Array.of(REVOCATION_REASON_CODES[entry.reasonCode])),
			),
		);
	}
	if (entry.invalidityDate !== undefined) {
		extensions.push(encodeExtension(OIDS.invalidityDate, generalizedTime(entry.invalidityDate)));
	}
	return extensions;
}

/** Machine-readable reason a CRL encoder rejected its construction input. */
export type CrlEncoderErrorCode =
	| 'crl_number_invalid'
	| 'distribution_point_full_name_empty'
	| 'issuer_certificate_invalid'
	| 'issuer_distinguished_name_empty'
	| 'invalid_date'
	| 'next_update_not_after_this_update';

/** Throws a {@link ResultError} for a CRL encoder input-validation failure. */
function throwCrlEncoderError(code: CrlEncoderErrorCode, message: string): never {
	throwMicro509Error(code, message);
}

/** The parsed issuer certificate of a CRL being built. */
function issuerCertificateOf(source: CrlCertificateSource): ParsedCertificate {
	try {
		return normalizeCertificate(source);
	} catch (error) {
		rethrowDecodeRefusal(error, DECODE_REFUSAL_CODES);
		return throwCrlEncoderError(
			'issuer_certificate_invalid',
			'issuerCertificate must be a PEM, DER or parsed certificate',
		);
	}
}

/** RFC 5280 §5.2.3: "Conforming CRL issuers MUST NOT use CRLNumber values longer than 20 octets." */
const CRL_NUMBER_MAX_OCTETS = 20;

/** RFC 5280 §5.2.3 `CRLNumber ::= INTEGER (0..MAX)` as a DER INTEGER of at most 20 content octets. */
function encodeCrlNumber(value: number | bigint, field: 'crlNumber' | 'baseCrlNumber'): Uint8Array {
	const crlNumber =
		typeof value === 'bigint' ? value : Number.isSafeInteger(value) ? BigInt(value) : -1n;
	const hex = crlNumber.toString(16);
	const magnitude = crlNumber < 0n ? undefined : hexToBytes(hex.length % 2 === 0 ? hex : `0${hex}`);
	const first = magnitude?.[0];
	if (
		magnitude === undefined ||
		first === undefined ||
		magnitude.length + (first >= 0x80 ? 1 : 0) > CRL_NUMBER_MAX_OCTETS
	) {
		throwCrlEncoderError(
			'crl_number_invalid',
			`${field} must be a non-negative integer of at most ${String(CRL_NUMBER_MAX_OCTETS)} octets (RFC 5280 §5.2.3)`,
		);
	}
	return integer(magnitude);
}

function assertCrlDate(date: Date | undefined, field: string): void {
	if (date !== undefined && Number.isNaN(date.getTime())) {
		throwCrlEncoderError('invalid_date', `${field} must be a valid date`);
	}
}

/** DER-encodes an IssuingDistributionPoint extension value. Throws on mutually-exclusive scope flags. */
function encodeIssuingDistributionPoint(value: IssuingDistributionPoint): Uint8Array {
	const certificateScopeFlags = [
		value.onlyContainsUserCerts === true,
		value.onlyContainsCACerts === true,
		value.onlyContainsAttributeCerts === true,
	].filter(Boolean).length;
	if (certificateScopeFlags > 1) {
		throw new Error(
			'IssuingDistributionPoint can assert at most one of user, CA, or attribute cert scope',
		);
	}
	const fields: Uint8Array[] = [];
	if (value.distributionPoint !== undefined) {
		fields.push(
			implicitConstructedContext(0, encodeDistributionPointName(value.distributionPoint)),
		);
	}
	if (value.onlyContainsUserCerts) {
		fields.push(implicitPrimitiveContext(1, Uint8Array.of(0xff)));
	}
	if (value.onlyContainsCACerts) {
		fields.push(implicitPrimitiveContext(2, Uint8Array.of(0xff)));
	}
	if (value.onlySomeReasons !== undefined && value.onlySomeReasons.length > 0) {
		fields.push(
			implicitPrimitiveContext(3, encodeDistributionPointReasonFlagsContent(value.onlySomeReasons)),
		);
	}
	if (value.indirectCrl) {
		fields.push(implicitPrimitiveContext(4, Uint8Array.of(0xff)));
	}
	if (value.onlyContainsAttributeCerts) {
		fields.push(implicitPrimitiveContext(5, Uint8Array.of(0xff)));
	}
	return sequence(fields);
}
