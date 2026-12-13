/**
 * Resolve a CMS signer certificate and verify the SignerInfo signature.
 *
 * @module
 */

import { verifySignedDataDetailed } from '#micro509/crypto/verify';
import { DECODE_REFUSAL_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
import type { CallerVerification } from '#micro509/internal/crypto/sig-verify';
import { signedAttributeBytesForVerification } from '#micro509/pkcs/cms/attributes';
import type { ParsedPkcs7SignerInfo } from '#micro509/pkcs/cms/read';
import type { DecodeFailureCode } from '#micro509/result/result';
import { failureResult } from '#micro509/result/result';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';
import { compareDistinguishedNames } from '#micro509/x509/names/compare';

/** A SignerInfo paired with the certificate that verified its signature. */
export interface VerifiedPkcs7Signer {
	/** The SignerInfo whose signature verified. */
	readonly signerInfo: ParsedPkcs7SignerInfo;
	/** The certificate from the SignedData certificate set that verified it. */
	readonly certificate: ParsedCertificate;
}

type SignerFailureCode =
	| DecodeFailureCode
	| 'signer_not_found'
	| 'signature_invalid'
	| 'message_digest_mismatch';

/** Resolves and verifies one signer entry in a parsed PKCS#7 SignedData value. */
export async function verifyPkcs7SignerInfo(
	signerInfo: ParsedPkcs7SignerInfo,
	certificates: readonly ParsedCertificate[],
	content: Uint8Array,
	encapsulatedContentTypeOid: string,
	verification: CallerVerification,
): Promise<
	| { readonly ok: true; readonly value: VerifiedPkcs7Signer }
	| ReturnType<typeof failureResult<SignerFailureCode>>
> {
	const signer = certificates.find((certificate) =>
		signerIdentifierMatches(certificate, signerInfo),
	);
	if (signer === undefined) {
		return failureResult(
			'signer_not_found',
			'Signer certificate not found in SignedData certificates',
		);
	}
	let signedData = content;
	if (signerInfo.hasSignedAttrs) {
		const attributes = await signedAttributeBytesForVerification(
			signerInfo.signedAttrsDer,
			signerInfo.digestAlgorithmOid,
			content,
			encapsulatedContentTypeOid,
		);
		if (!attributes.ok) return attributes;
		signedData = attributes.value;
	}
	try {
		const verificationResult = await verifySignedDataDetailed(
			signerInfo.signatureAlgorithmOid,
			signerInfo.signatureAlgorithmParametersDer,
			signer.publicKeyAlgorithmOid,
			signer.publicKeyParametersOid,
			signer.subjectPublicKeyInfoDer,
			signerInfo.signature,
			0,
			signedData,
			verification,
		);
		if (!verificationResult.ok) {
			return verificationResult.code === 'verification_error'
				? failureResult('malformed', 'SignedData signature verification failed')
				: failureResult('malformed', 'Unsupported signature algorithm in SignedData');
		}
		if (!verificationResult.valid) {
			return failureResult(
				'signature_invalid',
				signerInfo.hasSignedAttrs
					? 'SignedData signature over signedAttrs does not verify'
					: 'SignedData signature does not verify',
			);
		}
		return { ok: true, value: { signerInfo, certificate: signer } };
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? failureResult('malformed', 'Unsupported signature algorithm in SignedData')
			: failureResult(refusal.code, refusal.message);
	}
}

function signerIdentifierMatches(
	certificate: ParsedCertificate,
	signerInfo: ParsedPkcs7SignerInfo,
): boolean {
	const identifier = signerInfo.signerIdentifier;
	if (identifier.type === 'issuerAndSerialNumber') {
		return (
			certificate.serialNumberHex === identifier.serialNumberHex &&
			compareDistinguishedNames(certificate.issuer, identifier.issuer)
		);
	}
	return certificate.subjectKeyIdentifier === identifier.subjectKeyIdentifier;
}
