/**
 * PKCS container APIs: PFX/PKCS#12 and PKCS#7/CMS.
 *
 * Package keys and certificates with {@linkcode createPfx}, then read them with
 * {@linkcode parsePfxDer}. Use {@linkcode createPkcs7SignedData} and
 * {@linkcode verifyPkcs7SignedData} for signed content.
 *
 * @module micro509/pkcs
 */

export type { KdfLimitOptions } from '#micro509/internal/password/budget';
export type {
	CreatePkcs7CertBagErrorCode,
	CreatePkcs7CertBagFailure,
	CreatePkcs7CertBagResult,
	CreatePkcs7SignedDataErrorCode,
	CreatePkcs7SignedDataFailure,
	CreatePkcs7SignedDataInput,
	CreatePkcs7SignedDataResult,
	Pkcs7CertBagMaterial,
	Pkcs7CertificateSource,
	Pkcs7SignedDataMaterial,
	Pkcs7Signer,
} from '#micro509/pkcs/cms/create';
export { createPkcs7CertBag, createPkcs7SignedData } from '#micro509/pkcs/cms/create';
export type {
	ParsedCertificateChoice,
	ParsedPkcs7SignedData,
	ParsedPkcs7SignerInfo,
	ParsedPkcs7SignerInfoBase,
	ParsedSignerIdentifier,
	ParsePkcs7CertBagResult,
	ParsePkcs7ErrorCode,
	ParsePkcs7Failure,
	ParsePkcs7SignedDataResult,
} from '#micro509/pkcs/cms/read';
export {
	parsePkcs7CertBagDer,
	parsePkcs7CertBagPem,
	parsePkcs7SignedDataDer,
	parsePkcs7SignedDataPem,
} from '#micro509/pkcs/cms/read';
export type { VerifiedPkcs7Signer } from '#micro509/pkcs/cms/signers';
export type {
	VerifyPkcs7SignedDataErrorCode,
	VerifyPkcs7SignedDataFailure,
	VerifyPkcs7SignedDataOptions,
	VerifyPkcs7SignedDataResult,
} from '#micro509/pkcs/cms/verify';
export { verifyPkcs7SignedData } from '#micro509/pkcs/cms/verify';
export type {
	ParsedPfxAttribute,
	ParsedPfxBag,
	ParsedPfxBagAttributes,
	PfxBagAttributesInput,
	PfxCertificateBagInput,
	PfxCertificateSource,
	PfxEncoderErrorCode,
	PfxPrivateKeyBagInput,
	PfxPrivateKeySource,
} from '#micro509/pkcs/pkcs12/bags';
export type {
	ParsePkcs12MacDataErrorCode,
	ParsePkcs12MacDataFailure,
	ParsePkcs12MacDataOptions,
	ParsePkcs12MacDataResult,
} from '#micro509/pkcs/pkcs12/mac';
export {
	createPkcs12MacData,
	parsePkcs12MacData,
	parsePkcs12MacDataOrThrow,
} from '#micro509/pkcs/pkcs12/mac';
export type {
	CreatePkcs12MacDataErrorCode,
	ParsedPkcs12MacData,
	Pkcs12MacOptions,
} from '#micro509/pkcs/pkcs12/mac-data';
export type {
	CreatePfxErrorCode,
	CreatePfxFailure,
	CreatePfxInput,
	CreatePfxResult,
	ParsedPfx,
	ParsePfxErrorCode,
	ParsePfxFailure,
	ParsePfxOptions,
	ParsePfxResult,
	PfxEncryptionOptions,
	PfxMaterial,
} from '#micro509/pkcs/pkcs12/pfx';
export { createPfx, parsePfxDer, parsePfxPem } from '#micro509/pkcs/pkcs12/pfx';
