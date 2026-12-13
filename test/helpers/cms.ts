import { createHash } from 'node:crypto';
import {
	concatBytes,
	explicitContext,
	integer,
	integerFromNumber,
	nullValue,
	objectIdentifier,
	octetString,
	sequence,
	setOf,
	tlv,
} from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import { getSignatureAlgorithm, signBytes } from '#micro509/internal/crypto/signing';
import type { ParsedCertificate } from '#micro509/x509';
import { hexToBytes } from '#test/helpers/der';

export function createSyntheticPkcs7SignedData(
	signer: ParsedCertificate,
	extraCertificateChoices: readonly Uint8Array[] = [],
): Uint8Array {
	const signerInfo = sequence([
		integerFromNumber(1),
		sequence([hexToBytes(signer.issuer.derHex), integer(hexToBytes(signer.serialNumberHex))]),
		sequence([objectIdentifier(OIDS.sha256), nullValue()]),
		sequence([objectIdentifier(OIDS.sha256WithRSAEncryption), nullValue()]),
		octetString(Uint8Array.of(0x01, 0x02, 0x03)),
	]);
	const signedData = sequence([
		integerFromNumber(1),
		setOf([sequence([objectIdentifier(OIDS.sha256), nullValue()])]),
		sequence([objectIdentifier(OIDS.pkcs7Data)]),
		explicitContext(0, concatBytes([signer.der, ...extraCertificateChoices])),
		setOf([signerInfo]),
	]);
	return sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
}

export async function createCmsSignedDataWithSignedAttrs(
	signer: ParsedCertificate,
	privateKey: CryptoKey,
	content: Uint8Array,
): Promise<Uint8Array> {
	// Compute message digest of content (SHA-256)
	const contentDigest = createHash('sha256').update(content).digest();
	// Build signedAttrs as SET OF (tag 0x31) for signing
	const signedAttrsContent = concatBytes([
		// contentType attribute
		sequence([objectIdentifier(OIDS.cmsContentType), setOf([objectIdentifier(OIDS.pkcs7Data)])]),
		// messageDigest attribute
		sequence([
			objectIdentifier(OIDS.cmsMessageDigest),
			setOf([octetString(new Uint8Array(contentDigest))]),
		]),
	]);
	// For signing: SET OF (0x31) tag
	const signedAttrsForSigning = tlv(0x31, signedAttrsContent);
	// For encoding in SignerInfo: IMPLICIT [0] (0xa0) tag
	const signedAttrsImplicit = tlv(0xa0, signedAttrsContent);
	// Sign the SET OF-tagged signedAttrs
	const sigAlgorithm = getSignatureAlgorithm(privateKey);
	const signature = await signBytes(privateKey, sigAlgorithm, signedAttrsForSigning);
	// Build SignerInfo
	const signerInfo = sequence([
		integerFromNumber(1),
		// IssuerAndSerialNumber
		sequence([hexToBytes(signer.issuer.derHex), integer(hexToBytes(signer.serialNumberHex))]),
		// digestAlgorithm
		sequence([objectIdentifier(OIDS.sha256), nullValue()]),
		// signedAttrs [0] IMPLICIT
		signedAttrsImplicit,
		// signatureAlgorithm
		sequence([
			objectIdentifier(sigAlgorithm.algorithmOid),
			...(sigAlgorithm.parameters !== undefined ? [sigAlgorithm.parameters] : []),
		]),
		// signature
		octetString(signature),
	]);
	// Build SignedData
	const signedData = sequence([
		integerFromNumber(1),
		setOf([sequence([objectIdentifier(OIDS.sha256), nullValue()])]),
		// EncapsulatedContentInfo with actual content
		sequence([objectIdentifier(OIDS.pkcs7Data), explicitContext(0, octetString(content))]),
		// certificates [0] IMPLICIT
		explicitContext(0, signer.der),
		// signerInfos
		setOf([signerInfo]),
	]);
	return sequence([objectIdentifier(OIDS.pkcs7SignedData), explicitContext(0, signedData)]);
}
