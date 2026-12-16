/**
 * Create X.509 certificates from typed names, extensions, and WebCrypto keys.
 *
 * Use this module to issue a certificate from an existing issuer key pair or to
 * generate a self-signed certificate in one step.
 *
 * @module
 */

import { hexToBytes } from '#micro509/internal/asn1/asn1';
import { DECODE_REFUSAL_CODES, rethrowDecodeRefusal } from '#micro509/internal/asn1/decode-refusal';
import {
	bitString,
	explicitContext,
	integer,
	integerFromNumber,
	sequence,
	time,
} from '#micro509/internal/asn1/der';
import type { SignatureProfileInput } from '#micro509/internal/crypto/signing';
import {
	encodeAlgorithmIdentifier,
	getSignatureAlgorithm,
	signBytes,
} from '#micro509/internal/crypto/signing';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import { base64Encode } from '#micro509/internal/shared/base64';
import type { KeyAlgorithmInput } from '#micro509/keys/algorithms';
import type { KeyPairMaterial } from '#micro509/keys/generate';
import { generateKeyPair } from '#micro509/keys/generate';
import { exportSpkiDer } from '#micro509/keys/spki';
import { pemEncode } from '#micro509/pem/pem';
import { throwMicro509Error } from '#micro509/result/result';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import { buildCertificateExtensions } from '#micro509/x509/extensions/build';
import {
	buildSubjectKeyIdentifier,
	issuerKeyIdentifier,
} from '#micro509/x509/extensions/key-identifiers';
import type { CertificateExtensionsInput } from '#micro509/x509/extensions/model';
import { encodeName, isNameInputEmpty } from '#micro509/x509/names/encode';
import type { NameInput } from '#micro509/x509/names/model';
import { parseCertificateFromSource } from '#micro509/x509/source';

export type { SignatureProfileInput };

/** Machine-readable reason a certificate builder rejected its construction input. */
export type CreateCertificateErrorCode =
	| 'issuer_certificate_invalid'
	| 'issuer_distinguished_name_empty'
	| 'serial_number_not_positive'
	| 'serial_number_too_long'
	| 'validity_date_invalid'
	| 'validity_not_after_before_not_before';

/**
 * Configures the certificate validity window.
 *
 * If `notAfter` is omitted, it is derived from `notBefore` plus `days`. If both
 * `notAfter` and `days` are omitted, the certificate is valid for 30 days.
 */
export interface ValidityInput {
	/**
	 * Start of the validity window.
	 *
	 * Defaults to the current time.
	 */
	readonly notBefore?: Date;
	/**
	 * End of the validity window.
	 *
	 * Must be later than `notBefore`.
	 */
	readonly notAfter?: Date;
	/**
	 * Number of days to add to `notBefore` when `notAfter` is omitted.
	 */
	readonly days?: number;
}

/** Input for {@linkcode createCertificate} with an explicit issuer distinguished name. */
export interface CreateCertificateInput {
	/**
	 * Issuer distinguished name.
	 */
	readonly issuer: NameInput;
	/**
	 * Subject distinguished name.
	 */
	readonly subject: NameInput;
	/**
	 * Subject public key to encode into the certificate.
	 */
	readonly publicKey: CryptoKey;
	/**
	 * Private key used to sign the certificate.
	 */
	readonly signerPrivateKey: CryptoKey;
	/**
	 * Certificate of the issuer. Its subject key identifier becomes the
	 * authority key identifier (RFC 5280 §4.2.1.1, §4.2.1.2). An issuer
	 * certificate without one yields a key identifier derived from its public
	 * key. Omit it to leave the authority key identifier out.
	 */
	readonly issuerCertificate?: string | Uint8Array | ParsedCertificate;
	/**
	 * Validity window configuration.
	 */
	readonly validity?: ValidityInput;
	/**
	 * DER integer bytes for the certificate serial number.
	 *
	 * RFC 5280 §4.1.2.2 requires a positive value of at most 20 octets.
	 * When omitted, a random positive 16-byte serial number is generated.
	 */
	readonly serialNumber?: Uint8Array;
	/**
	 * X.509 extensions to encode into the certificate.
	 */
	readonly extensions?: CertificateExtensionsInput;
	/**
	 * Signature algorithm override.
	 *
	 * When omitted, the library selects a compatible profile from the signing
	 * key.
	 */
	readonly signature?: SignatureProfileInput;
}

/** Omit the issuer name to copy the certificate's subject DER exactly. */
export interface CreateCertificateFromIssuerInput
	extends Omit<CreateCertificateInput, 'issuer' | 'issuerCertificate'> {
	/** An explicit name selects {@linkcode CreateCertificateInput} instead. */
	readonly issuer?: never;
	/** Certificate supplying both the issuer name and authority key identifier. */
	readonly issuerCertificate: NonNullable<CreateCertificateInput['issuerCertificate']>;
}

/**
 * Input for {@linkcode createSelfSignedCertificate}.
 */
export type CreateSelfSignedCertificateInput = CreateSelfSignedCertificateBase &
	SelfSignedKeySource;

/**
 * Where {@linkcode createSelfSignedCertificate} gets its key pair.
 *
 * Supplying `keyPair` makes `algorithm` unreachable, since generation is skipped.
 */
export type SelfSignedKeySource =
	| {
			/**
			 * Existing key pair to reuse for both subject and issuer.
			 */
			readonly keyPair: KeyPairMaterial;
			/**
			 * Unavailable in this variant; the supplied `keyPair` is used as-is.
			 */
			readonly algorithm?: never;
	  }
	| {
			/**
			 * Generate a new key pair for both subject and issuer.
			 */
			readonly keyPair?: never;
			/**
			 * Key generation parameters. Defaults to the {@linkcode generateKeyPair} default.
			 */
			readonly algorithm?: KeyAlgorithmInput;
	  };

/** Fields common to both {@linkcode SelfSignedKeySource} variants. */
export interface CreateSelfSignedCertificateBase {
	/**
	 * Subject distinguished name used as both subject and issuer.
	 */
	readonly subject: NameInput;
	/**
	 * Validity window configuration.
	 */
	readonly validity?: ValidityInput;
	/**
	 * DER integer bytes for the certificate serial number.
	 *
	 * RFC 5280 §4.1.2.2 requires a positive value of at most 20 octets.
	 * When omitted, a random positive 16-byte serial number is generated.
	 */
	readonly serialNumber?: Uint8Array;
	/**
	 * X.509 extensions to encode into the certificate.
	 */
	readonly extensions?: CertificateExtensionsInput;
	/**
	 * Signature algorithm override.
	 */
	readonly signature?: SignatureProfileInput;
}

/**
 * Encoded certificate material in common interchange formats.
 */
export interface CertificateMaterial {
	/**
	 * DER-encoded certificate bytes.
	 */
	readonly der: Uint8Array;
	/**
	 * PEM-encoded certificate.
	 */
	readonly pem: string;
	/**
	 * Base64 encoding of {@linkcode der} without PEM armor.
	 */
	readonly base64: string;
}

/**
 * Result returned by {@linkcode createSelfSignedCertificate}.
 */
export interface SelfSignedCertificateResult {
	/**
	 * Encoded certificate outputs.
	 */
	readonly certificate: CertificateMaterial;
	/**
	 * Key pair used to issue the certificate.
	 */
	readonly keyPair: KeyPairMaterial;
}

/**
 * Create a self-signed certificate.
 *
 * Reuses `input.keyPair` when provided; otherwise generates a new key pair from
 * `input.algorithm`. The returned certificate uses `input.subject` as both
 * issuer and subject.
 *
 * @example
 * ```ts
 * const { certificate, keyPair } = await createSelfSignedCertificate({
 * 	subject: { commonName: 'example.com' },
 * 	algorithm: { kind: 'ecdsa', curve: 'P-256' },
 * });
 * ```
 *
 * @param input Certificate subject, key, validity, and extension settings.
 * @returns The certificate plus the key pair used to sign it.
 */
export async function createSelfSignedCertificate(
	input: CreateSelfSignedCertificateInput,
): Promise<SelfSignedCertificateResult> {
	const keyPair = input.keyPair ?? (await generateKeyPair(input.algorithm));
	const certificateInput = {
		issuer: input.subject,
		subject: input.subject,
		publicKey: keyPair.publicKey,
		signerPrivateKey: keyPair.privateKey,
		...(input.validity !== undefined ? { validity: input.validity } : {}),
		...(input.serialNumber !== undefined ? { serialNumber: input.serialNumber } : {}),
		...(input.extensions !== undefined ? { extensions: input.extensions } : {}),
		...(input.signature !== undefined ? { signature: input.signature } : {}),
	} satisfies CreateCertificateInput;
	const certificate = await issueCertificate(certificateInput, 'subject');

	return { certificate, keyPair };
}

/**
 * Create an X.509 certificate signed by `input.signerPrivateKey`.
 *
 * Omit `issuer` to copy the exact subject DER of `issuerCertificate`, including
 * repeated attributes and multi-valued RDNs. An explicit `issuer` takes precedence.
 *
 * The certificate encodes `input.subject`, `input.publicKey`, and any supplied
 * extensions. When `serialNumber` is omitted, a random positive serial number is
 * generated. When `validity` is omitted, the certificate is valid from now for
 * 30 days.
 *
 * @example
 * ```ts
 * const certificate = await createCertificate({
 * 	subject: { commonName: 'example.com' },
 * 	publicKey: leafKeys.publicKey,
 * 	signerPrivateKey: issuer.keyPair.privateKey,
 * 	issuerCertificate: issuer.certificate.der,
 * });
 * ```
 *
 * @param input Issuer, subject, key, validity, and extension settings.
 * @returns The encoded certificate material.
 */
export function createCertificate(
	input: CreateCertificateInput | CreateCertificateFromIssuerInput,
): Promise<CertificateMaterial> {
	return issueCertificate(input, 'issuer');
}

/**
 * Signs a certificate whose authority key identifier comes from
 * `input.issuerCertificate`, or from its own subject key when `authority` is
 * `'subject'` (RFC 5280 §4.2.1.1).
 */
async function issueCertificate(
	input: CreateCertificateInput | CreateCertificateFromIssuerInput,
	authority: 'issuer' | 'subject',
): Promise<CertificateMaterial> {
	const subjectPublicKeyInfo = await exportSpkiDer(input.publicKey);
	const issuerCertificate =
		input.issuerCertificate === undefined
			? undefined
			: issuerCertificateOf(input.issuerCertificate);
	const authorityKeyIdentifier =
		authority === 'subject'
			? buildSubjectKeyIdentifier(subjectPublicKeyInfo)
			: issuerCertificate === undefined
				? undefined
				: issuerKeyIdentifier(issuerCertificate);
	const signatureAlgorithm = getSignatureAlgorithm(input.signerPrivateKey, input.signature);
	const validity = resolveValidity(input.validity);
	const issuerDer = issuerNameDer(input.issuer, issuerCertificate);
	const subjectIsEmpty = isNameInputEmpty(input.subject);
	const extensions = buildCertificateExtensions(
		subjectPublicKeyInfo,
		authorityKeyIdentifier,
		input.extensions,
		subjectIsEmpty,
	);
	const tbsCertificate = sequence([
		explicitContext(0, integerFromNumber(2)),
		encodeSerialNumber(input.serialNumber),
		encodeAlgorithmIdentifier(signatureAlgorithm),
		issuerDer,
		sequence([time(validity.notBefore), time(validity.notAfter)]),
		encodeName(input.subject),
		subjectPublicKeyInfo,
		explicitContext(3, sequence(extensions)),
	]);

	const signatureValue = await signBytes(
		input.signerPrivateKey,
		signatureAlgorithm,
		tbsCertificate,
	);
	const certificateDer = sequence([
		tbsCertificate,
		encodeAlgorithmIdentifier(signatureAlgorithm),
		bitString(signatureValue),
	]);

	return materializeCertificate(certificateDer);
}

function issuerNameDer(
	issuer: NameInput | undefined,
	certificate: ParsedCertificate | undefined,
): Uint8Array {
	if (issuer !== undefined) {
		if (!isNameInputEmpty(issuer)) return encodeName(issuer);
	} else if (certificate !== undefined && certificate.subject.attributes.length > 0) {
		return hexToBytes(certificate.subject.derHex);
	}
	return throwMicro509Error<CreateCertificateErrorCode>(
		'issuer_distinguished_name_empty',
		'issuer must be a non-empty distinguished name',
	);
}

/** The parsed issuer certificate of a certificate being built. */
function issuerCertificateOf(source: string | Uint8Array | ParsedCertificate): ParsedCertificate {
	try {
		return parseCertificateFromSource(source);
	} catch (error) {
		rethrowDecodeRefusal(error, DECODE_REFUSAL_CODES);
		return throwMicro509Error<CreateCertificateErrorCode>(
			'issuer_certificate_invalid',
			'issuerCertificate must be a PEM, DER or parsed certificate',
		);
	}
}

/**
 * Convert DER bytes into all exported certificate encodings.
 *
 * @param der DER-encoded certificate bytes.
 * @returns DER, PEM, and base64 views of the same certificate.
 */
function materializeCertificate(der: Uint8Array): CertificateMaterial {
	return {
		der,
		pem: pemEncode('CERTIFICATE', der),
		base64: base64Encode(der),
	};
}

/**
 * Normalized validity window used during certificate creation.
 */
interface ResolvedValidity {
	/**
	 * Start of the validity window.
	 */
	readonly notBefore: Date;
	/**
	 * End of the validity window.
	 */
	readonly notAfter: Date;
}

/**
 * Resolve defaults for a certificate validity window.
 *
 * @param input Optional validity settings.
 * @returns A concrete `notBefore` and `notAfter` pair.
 */
function resolveValidity(input: ValidityInput | undefined): ResolvedValidity {
	const notBefore = input?.notBefore ?? new Date();
	const notAfter = input?.notAfter ?? addDays(notBefore, input?.days ?? 30);
	if (Number.isNaN(notBefore.getTime()) || Number.isNaN(notAfter.getTime())) {
		throwMicro509Error<CreateCertificateErrorCode>(
			'validity_date_invalid',
			'notBefore and notAfter must be valid dates',
		);
	}
	if (notAfter.getTime() <= notBefore.getTime()) {
		throwMicro509Error<CreateCertificateErrorCode>(
			'validity_not_after_before_not_before',
			'notAfter must be after notBefore',
		);
	}
	return { notBefore, notAfter };
}

/**
 * Return a new date offset by a whole number of UTC days.
 *
 * @param date Base date.
 * @param days Number of days to add.
 * @returns The shifted date.
 */
function addDays(date: Date, days: number): Date {
	const out = new Date(date.getTime());
	out.setUTCDate(out.getUTCDate() + days);
	return out;
}

/** RFC 5280 §4.1.2.2: conforming CAs must not use serial numbers longer than this. */
const SERIAL_NUMBER_MAX_OCTETS = 20;

/**
 * Encode a certificate serial number as a DER INTEGER.
 *
 * @param serialNumber Serial number bytes, big-endian; a random one is generated when omitted.
 * @returns The DER INTEGER element.
 * @throws a `ResultError` with code `serial_number_not_positive` or
 * `serial_number_too_long` when RFC 5280 §4.1.2.2 forbids the value.
 */
function encodeSerialNumber(serialNumber: Uint8Array | undefined): Uint8Array {
	if (serialNumber === undefined) {
		return integer(randomSerialNumber());
	}
	let start = 0;
	while (start < serialNumber.length && serialNumber[start] === 0) {
		start += 1;
	}
	const magnitude = serialNumber.subarray(start);
	const first = magnitude[0];
	if (first === undefined) {
		throwMicro509Error<CreateCertificateErrorCode>(
			'serial_number_not_positive',
			'serialNumber must be a positive integer',
		);
	}
	if (magnitude.length + (first >= 0x80 ? 1 : 0) > SERIAL_NUMBER_MAX_OCTETS) {
		throwMicro509Error<CreateCertificateErrorCode>(
			'serial_number_too_long',
			`serialNumber must not exceed ${String(SERIAL_NUMBER_MAX_OCTETS)} octets`,
		);
	}
	return integer(magnitude);
}

/**
 * Generate a random positive serial number suitable for certificate issuance.
 *
 * @returns A 16-byte positive serial number.
 */
function randomSerialNumber(): Uint8Array {
	const serial = getCrypto().getRandomValues(new Uint8Array(16));
	const first = serial[0] ?? 0;
	serial[0] = first & 0x7f;
	if ((serial[0] ?? 0) === 0) {
		serial[0] = 1;
	}
	return serial;
}
