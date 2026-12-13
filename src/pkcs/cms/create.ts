/**
 * Create PKCS#7 certificate bags and CMS SignedData.
 *
 * @module
 */

import { hexToBytes, toArrayBuffer, toHex } from '#micro509/internal/asn1/asn1';
import { DECODE_REFUSAL_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
import {
	explicitContext,
	integer,
	integerFromNumber,
	objectIdentifier,
	octetString,
	sequence,
	setOf,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import { DIGESTS } from '#micro509/internal/crypto/digests';
import { ED25519 } from '#micro509/internal/crypto/safe-curves';
import { getVerifySignatureConfigResult } from '#micro509/internal/crypto/sig-verify';
import type {
	SignatureAlgorithmIdentifier,
	SignatureProfileInput,
} from '#micro509/internal/crypto/signing';
import {
	encodeAlgorithmIdentifier,
	getSignatureAlgorithm,
	signBytes,
} from '#micro509/internal/crypto/signing';
import { getCrypto } from '#micro509/internal/crypto/webcrypto';
import { base64Encode } from '#micro509/internal/shared/base64';
import { pemEncode, splitPemBlocksOrThrow } from '#micro509/pem/pem';
import { buildSignedAttributes } from '#micro509/pkcs/cms/attributes';
import type { DecodeRefusalCode, ErrorResult, Micro509Error } from '#micro509/result/result';
import { failureResult } from '#micro509/result/result';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import { parseCertificateDerOrThrow } from '#micro509/x509/certificate/read';

/** PEM text (may contain multiple CERTIFICATE blocks), raw DER bytes, or an already-parsed certificate. */
export type Pkcs7CertificateSource = string | Uint8Array | ParsedCertificate;

/** DER, PEM, and base64 encodings of a PKCS#7 certificate bag. */
export interface Pkcs7CertBagMaterial {
	/** Raw DER-encoded PKCS#7 structure. */
	readonly der: Uint8Array;
	/** PEM-armored PKCS#7 (`-----BEGIN PKCS7-----`). */
	readonly pem: string;
	/** Base64-encoded DER (no PEM armor). */
	readonly base64: string;
}

/** Caller-correctable failure code from {@linkcode createPkcs7CertBag}. */
export type CreatePkcs7CertBagErrorCode = 'invalid_certificate' | DecodeRefusalCode;

/** Error payload for a failed PKCS#7 certificate bag creation. */
export interface CreatePkcs7CertBagFailure extends Micro509Error<CreatePkcs7CertBagErrorCode> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/** Success-or-failure result from {@linkcode createPkcs7CertBag}. */
export type CreatePkcs7CertBagResult =
	| {
			/** Creation succeeded. */
			readonly ok: true;
			/** DER, PEM, and base64 forms of the certificate bag. */
			readonly value: Pkcs7CertBagMaterial;
	  }
	| ErrorResult<CreatePkcs7CertBagErrorCode, Record<never, never>, CreatePkcs7CertBagFailure>;

/**
 * Creates a degenerate PKCS#7 SignedData structure containing only
 * certificates (no signers), returning DER, PEM, and base64 forms, or a
 * typed `invalid_certificate` failure when a certificate source is not
 * valid PEM/DER.
 */
export function createPkcs7CertBag(
	certificates: readonly Pkcs7CertificateSource[],
): CreatePkcs7CertBagResult {
	// normalizeCertificateSource parses untrusted PEM/DER and throws on malformed
	// input — a caller-correctable trust boundary, so map it to a typed failure.
	let certificateDers: Uint8Array[];
	try {
		certificateDers = certificates.flatMap(normalizeCertificateSource);
		for (const der of certificateDers) {
			parseCertificateDerOrThrow(der);
		}
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? createCertBagFailure(
					'invalid_certificate',
					'Each PKCS#7 certificate source must be valid PEM or DER',
				)
			: createCertBagFailure(refusal.code, refusal.message);
	}
	const signedData = sequence([
		integerFromNumber(1),
		setOf([]),
		sequence([objectIdentifier(OIDS.pkcs7Data)]),
		encodeCertificateSet(certificateDers),
		setOf([]),
	]);
	const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
	return {
		ok: true,
		value: { der, pem: pemEncode('PKCS7', der), base64: base64Encode(der) },
	};
}

/** A single signer for {@linkcode createPkcs7SignedData}. */
export interface Pkcs7Signer {
	/**
	 * Signer certificate (PEM text with one CERTIFICATE block, or raw DER).
	 * Embedded in the SignedData certificate set and referenced by the
	 * SignerInfo via issuerAndSerialNumber.
	 */
	readonly certificate: Pkcs7CertificateSource;
	/** Private key matching the certificate's public key, used to sign. */
	readonly privateKey: CryptoKey;
	/**
	 * Signature profile. Defaults to inferring the algorithm from the key
	 * (e.g. ECDSA→ecdsa-with-SHA*, RSA→sha*WithRSAEncryption, Ed25519).
	 * Pass `{ kind: 'rsa-pss' }` to force RSA-PSS padding for an RSA-PSS key.
	 */
	readonly signature?: SignatureProfileInput;
}

/** Input for {@linkcode createPkcs7SignedData}. */
export interface CreatePkcs7SignedDataInput {
	/** Content to encapsulate and sign (the eContent). */
	readonly content: Uint8Array;
	/** One or more signers. Each produces a SignerInfo with signed attributes. */
	readonly signers: readonly Pkcs7Signer[];
	/**
	 * Additional certificates to embed (e.g. intermediates). Signer
	 * certificates are always embedded; duplicate DER is removed.
	 */
	readonly additionalCertificates?: readonly Pkcs7CertificateSource[];
	/**
	 * Encapsulated content type OID.
	 * @default `'1.2.840.113549.1.7.1'` (pkcs7-data)
	 */
	readonly encapsulatedContentTypeOid?: string;
	/**
	 * Omit `eContent` from `encapContentInfo` (RFC 5652 Section 5.2 detached
	 * form). The signature still covers `content` via the messageDigest signed
	 * attribute, but the bytes are not embedded — the verifier must supply them
	 * externally (e.g. git x509 commit signing, S/MIME detached signatures).
	 * @default false
	 */
	readonly detached?: boolean;
}

/** DER, PEM, and base64 encodings of a PKCS#7/CMS SignedData structure. */
export interface Pkcs7SignedDataMaterial {
	/** Raw DER-encoded SignedData ContentInfo. */
	readonly der: Uint8Array;
	/**
	 * PEM-armored ContentInfo. A version 1 SignedData carries the `PKCS7`
	 * label; a version 3 one is outside RFC 2315, whose SignedData version
	 * "shall be 1", so it carries the RFC 7468 Section 9 `CMS` label.
	 */
	readonly pem: string;
	/** Base64-encoded DER (no PEM armor). */
	readonly base64: string;
}

/** Caller-correctable failure codes from {@linkcode createPkcs7SignedData}. */
export type CreatePkcs7SignedDataErrorCode =
	| 'no_signers'
	| 'invalid_signer_certificate'
	| 'invalid_certificate'
	| 'signer_certificate_key_mismatch'
	| 'unsupported_signer_key'
	| DecodeRefusalCode;

/** Error payload for a failed PKCS#7 SignedData creation. */
export interface CreatePkcs7SignedDataFailure
	extends Micro509Error<CreatePkcs7SignedDataErrorCode> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/** Success-or-failure result from {@linkcode createPkcs7SignedData}. */
export type CreatePkcs7SignedDataResult =
	| {
			/** Creation succeeded. */
			readonly ok: true;
			/** DER, PEM, and base64 forms of the SignedData. */
			readonly value: Pkcs7SignedDataMaterial;
	  }
	| ErrorResult<CreatePkcs7SignedDataErrorCode, Record<never, never>, CreatePkcs7SignedDataFailure>;

/**
 * Creates a PKCS#7/CMS SignedData with one or more signers over `content`.
 *
 * Each signer uses the RFC 5652 Section 5.4 signed-attributes flow: the
 * signature covers a `SET OF` authenticated attributes carrying `contentType`
 * and `messageDigest` (the digest of the encapsulated content). By default the
 * content is embedded (attached signature), so the result verifies with
 * {@linkcode verifyPkcs7SignedData} without any external data. With
 * `detached: true` the `eContent` is omitted (RFC 5652 Section 5.2) and the
 * verifier must supply the content externally.
 *
 * The content digest is derived from each signer's key (P-256/RSA-SHA256 →
 * SHA-256, P-384 → SHA-384, P-521 → SHA-512, Ed25519 → SHA-512 per RFC 8419).
 *
 * Returns a {@linkcode CreatePkcs7SignedDataResult}: DER, PEM, and base64
 * forms on success, or a typed failure for caller-correctable input (no
 * signers, a signer source that is not exactly one certificate, a signer
 * certificate whose public key cannot verify the signer key's algorithm, or an
 * unsupported signer key).
 */
export async function createPkcs7SignedData(
	input: CreatePkcs7SignedDataInput,
): Promise<CreatePkcs7SignedDataResult> {
	if (input.signers.length === 0) {
		return createPkcs7Failure('no_signers', 'createPkcs7SignedData requires at least one signer');
	}
	const encapsulatedContentTypeOid = input.encapsulatedContentTypeOid ?? OIDS.pkcs7Data;

	// Snapshot the caller-owned content into a private copy before any await.
	// Every signer's messageDigest and the emitted eContent must derive from the
	// same bytes; reading input.content across awaits could otherwise observe a
	// caller mutation and yield a SignedData whose digest disagrees with its own
	// encapsulated content.
	const content = new Uint8Array(input.content);

	const certificateDers: Uint8Array[] = [];
	const seenCertificates = new Set<string>();
	const addCertificate = (der: Uint8Array): void => {
		const hex = toHex(der);
		if (!seenCertificates.has(hex)) {
			seenCertificates.add(hex);
			certificateDers.push(der);
		}
	};

	const digestAlgorithmOids = new Set<string>();
	const signerInfos: Uint8Array[] = [];
	for (const signer of input.signers) {
		const built = await buildPkcs7SignerInfo(signer, content, encapsulatedContentTypeOid);
		if (!built.ok) return built;
		addCertificate(built.certificateDer);
		digestAlgorithmOids.add(built.digestOid);
		signerInfos.push(built.signerInfoDer);
	}

	for (const source of input.additionalCertificates ?? []) {
		try {
			for (const der of normalizeCertificateSource(source)) {
				parseCertificateDerOrThrow(der);
				addCertificate(der);
			}
		} catch (error) {
			const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
			return refusal === undefined
				? createPkcs7Failure(
						'invalid_certificate',
						'Each additional PKCS#7 certificate source must be valid PEM or DER',
					)
				: createPkcs7Failure(refusal.code, refusal.message);
		}
	}

	// SignedData version: 1 for id-data content, otherwise 3 (RFC 5652 Section 5.1).
	const signedDataVersion = encapsulatedContentTypeOid === OIDS.pkcs7Data ? 1 : 3;
	const signedData = sequence([
		integerFromNumber(signedDataVersion),
		setOf([...digestAlgorithmOids].map((oid) => sequence([objectIdentifier(oid)]))),
		input.detached === true
			? sequence([objectIdentifier(encapsulatedContentTypeOid)])
			: sequence([
					objectIdentifier(encapsulatedContentTypeOid),
					explicitContext(0, octetString(content)),
				]),
		encodeCertificateSet(certificateDers),
		setOf(signerInfos),
	]);
	const der = sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
	// RFC 7468 Section 8 requires PKCS7-labelled data to be an RFC 2315
	// ContentInfo, whose SignedData version "shall be 1"; version 3 is described
	// only by RFC 5652, which Section 9 armors as CMS.
	const label = signedDataVersion === 1 ? 'PKCS7' : 'CMS';
	return {
		ok: true,
		value: { der, pem: pemEncode(label, der), base64: base64Encode(der) },
	};
}

/** One built SignerInfo plus what the SignedData envelope needs from it. */
type Pkcs7SignerInfoBuild =
	| {
			/** Build succeeded. */
			readonly ok: true;
			/** DER-encoded SignerInfo. */
			readonly signerInfoDer: Uint8Array;
			/** Digest algorithm OID for the digestAlgorithms SET. */
			readonly digestOid: string;
			/** Signer certificate DER for the certificate set. */
			readonly certificateDer: Uint8Array;
	  }
	| ErrorResult<CreatePkcs7SignedDataErrorCode, Record<never, never>, CreatePkcs7SignedDataFailure>;

/**
 * Builds one signer's SignerInfo over `content` (RFC 5652 Section 5.4
 * signed-attributes flow). Every throwing step here reacts to
 * caller-correctable input — malformed PEM/DER, unsupported key — so each is
 * mapped to a typed failure rather than rejecting the public Promise.
 */
async function buildPkcs7SignerInfo(
	signer: Pkcs7Signer,
	content: Uint8Array,
	encapsulatedContentTypeOid: string,
): Promise<Pkcs7SignerInfoBuild> {
	// normalizeCertificateSource throws on malformed PEM (stray or truncated markers).
	let signerCertDers: readonly Uint8Array[];
	try {
		signerCertDers = normalizeCertificateSource(signer.certificate);
	} catch {
		return createPkcs7Failure(
			'invalid_signer_certificate',
			'Each PKCS#7 signer certificate source must be valid PEM or DER',
		);
	}
	const signerCertDer = signerCertDers[0];
	if (signerCertDer === undefined || signerCertDers.length !== 1) {
		return createPkcs7Failure(
			'invalid_signer_certificate',
			'Each PKCS#7 signer must provide exactly one certificate',
		);
	}
	let certificate: ParsedCertificate;
	try {
		certificate = parseCertificateDerOrThrow(signerCertDer);
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? createPkcs7Failure(
					'invalid_signer_certificate',
					'Each PKCS#7 signer certificate must be a parseable X.509 certificate',
				)
			: createPkcs7Failure(refusal.code, refusal.message);
	}
	// getSignatureAlgorithm throws only for unsupported/misconfigured keys.
	let signatureAlgorithm: SignatureAlgorithmIdentifier;
	try {
		signatureAlgorithm = getSignatureAlgorithm(signer.privateKey, signer.signature);
	} catch {
		return createPkcs7Failure(
			'unsupported_signer_key',
			'Unsupported signer key or signature profile',
		);
	}
	// RFC 8410 §12: "the same public key cannot be used for both ECDH and EdDSA",
	// so a SignerInfo must not name a certificate whose subject public key cannot
	// verify the algorithm the signer key produces.
	if (
		!getVerifySignatureConfigResult(
			signatureAlgorithm.algorithmOid,
			signatureAlgorithm.parameters,
			certificate.publicKeyAlgorithmOid,
			certificate.publicKeyParametersOid,
			'signer',
		).ok
	) {
		return createPkcs7Failure(
			'signer_certificate_key_mismatch',
			'Each PKCS#7 signer certificate must carry a public key that verifies the signer key algorithm',
		);
	}
	// CMS uses SHA-512 for Ed25519's messageDigest attribute (RFC 8419).
	const hash =
		signatureAlgorithm.algorithmOid === ED25519.oid ? 'SHA-512' : signatureAlgorithm.hash;
	if (hash === undefined) {
		return createPkcs7Failure(
			'unsupported_signer_key',
			'Unsupported signer key algorithm for content digest',
		);
	}
	const digest = DIGESTS[hash];
	const messageDigest = new Uint8Array(
		await getCrypto().subtle.digest(digest.name, toArrayBuffer(content)),
	);
	const { setForSigning, implicitForEmit } = buildSignedAttributes(
		encapsulatedContentTypeOid,
		messageDigest,
	);
	let signature: Uint8Array;
	try {
		signature = await signBytes(signer.privateKey, signatureAlgorithm, setForSigning);
	} catch {
		return createPkcs7Failure(
			'unsupported_signer_key',
			'Signer key could not produce a PKCS#7 signature',
		);
	}
	return {
		ok: true,
		signerInfoDer: sequence([
			integerFromNumber(1),
			sequence([
				hexToBytes(certificate.issuer.derHex),
				integer(hexToBytes(certificate.serialNumberHex)),
			]),
			sequence([objectIdentifier(digest.oid)]),
			implicitForEmit,
			encodeAlgorithmIdentifier(signatureAlgorithm),
			octetString(signature),
		]),
		digestOid: digest.oid,
		certificateDer: signerCertDer,
	};
}

/** RFC 5652 certificates [0] IMPLICIT CertificateSet keeps the DER SET OF ordering. */
function encodeCertificateSet(certificateDers: readonly Uint8Array[]): Uint8Array {
	const certificateSet = new Uint8Array(setOf(certificateDers));
	certificateSet[0] = 0xa0;
	return certificateSet;
}

/** Shorthand for constructing a PKCS#7 certificate bag creation failure result. */
function createCertBagFailure(
	code: CreatePkcs7CertBagErrorCode,
	message: string,
): ErrorResult<CreatePkcs7CertBagErrorCode, Record<never, never>, CreatePkcs7CertBagFailure> {
	return failureResult(code, message);
}

/** Shorthand for constructing a PKCS#7 SignedData creation failure result. */
function createPkcs7Failure(
	code: CreatePkcs7SignedDataErrorCode,
	message: string,
): ErrorResult<CreatePkcs7SignedDataErrorCode, Record<never, never>, CreatePkcs7SignedDataFailure> {
	return failureResult(code, message);
}

/** Converts PEM text to an array of DER certificate blobs, or wraps raw DER. */
function normalizeCertificateSource(source: Pkcs7CertificateSource): readonly Uint8Array[] {
	if (typeof source === 'string') {
		const blocks = splitPemBlocksOrThrow(source)
			.filter((block) => block.label === 'CERTIFICATE')
			.map((block) => new Uint8Array(block.bytes));
		if (blocks.length === 0) {
			throw new Error('Certificate PEM required');
		}
		return blocks;
	}
	if (source instanceof Uint8Array) {
		return [new Uint8Array(source)];
	}
	return [new Uint8Array(source.der)];
}
