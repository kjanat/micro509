import type {
	CertificateExtensionsInput,
	CreateCertificateErrorCode,
	CreateCertificateFromIssuerInput,
	CreateCertificateInput,
	CreateOcspCertStatusInput,
	CreatePfxInput,
	CreateSelfSignedCertificateBase,
	CreateSelfSignedCertificateInput,
	CrlEncoderErrorCode,
	ExtensionEncoderErrorCode,
	ImportRsaKeyInput,
	KeyAlgorithmInput,
	KeyPairMaterial,
	NameEncoderErrorCode,
	ParsedIssuingDistributionPointScope,
	Result,
	VerifyCertificateChainInput,
} from '#micro509';
import type { SignatureProfileInput } from '#micro509/internal/crypto/signing';
import type { VerifyKeyPairErrorCode } from '#micro509/keys';
import type { ParsedPkcs12MacData } from '#micro509/pkcs';
import type { SshErrorCode } from '#micro509/ssh';

type Assert<Condition extends true> = Condition;
type IsAssignable<Source, Target> = [Source] extends [Target] ? true : false;
type IsNotAssignable<Source, Target> = [Source] extends [Target] ? false : true;

// Existing consumers extend the interface (TS2312) and pass issuer directly (TS2345).
interface TenantCertificate extends CreateCertificateInput {
	readonly tenant: string;
}

type OverrideFields = keyof NonNullable<CertificateExtensionsInput['critical']>;
type CertificateInput = Parameters<typeof import('#micro509').createCertificate>[0];
function passIssuer(
	input: CreateCertificateInput,
	acceptName: (name: import('#micro509').NameInput) => void,
): void {
	acceptName(input.issuer);
}

type RootPkcs12MacData = ParsedPkcs12MacData;
type RootSignatureProfileInput = SignatureProfileInput;

function assertRootTypes(_input: {
	// All signature challenge failures must survive the SSH import boundary.
	readonly sshPairFailures?: Assert<
		IsAssignable<Exclude<VerifyKeyPairErrorCode, 'decryption_failed'>, SshErrorCode>
	>;
	readonly legacyOaepImport?: Assert<
		IsAssignable<{ kind: 'rsa'; scheme: 'oaep'; hash: 'SHA-1' }, ImportRsaKeyInput>
	>;
	readonly noLegacyPssImport?: Assert<
		IsNotAssignable<{ kind: 'rsa'; scheme: 'pss'; hash: 'SHA-1' }, ImportRsaKeyInput>
	>;
	readonly noLegacyPkcs1Import?: Assert<
		IsNotAssignable<{ kind: 'rsa'; scheme: 'pkcs1-v1_5'; hash: 'SHA-1' }, ImportRsaKeyInput>
	>;
	readonly noImplicitLegacyImport?: Assert<
		IsNotAssignable<{ kind: 'rsa'; hash: 'SHA-1' }, ImportRsaKeyInput>
	>;
	readonly noLegacyKeyGeneration?: Assert<
		IsNotAssignable<{ kind: 'rsa'; scheme: 'oaep'; hash: 'SHA-1' }, KeyAlgorithmInput>
	>;
	readonly overridesAreTyped?: Assert<
		IsAssignable<OverrideFields, keyof CertificateExtensionsInput>
	>;
	readonly fixedCriticality?: Assert<
		IsAssignable<Extract<OverrideFields, 'nameConstraints' | 'authorityInfoAccess'>, never>
	>;
	readonly certificate?: Assert<IsAssignable<TenantCertificate, CertificateInput>>;
	readonly issuerRequired: typeof passIssuer;
	readonly derivedIssuer?: Assert<IsAssignable<CreateCertificateFromIssuerInput, CertificateInput>>;
	readonly requiresIssuerSource?: Assert<
		IsNotAssignable<Omit<CreateCertificateInput, 'issuer' | 'issuerCertificate'>, CertificateInput>
	>;
	readonly pfx?: CreatePfxInput;
	readonly verify?: VerifyCertificateChainInput;
	readonly result?: Result<string, number>;
	readonly pkcs12?: RootPkcs12MacData;
	readonly signature?: RootSignatureProfileInput;
	readonly certificateError?: CreateCertificateErrorCode;
	readonly extensionError?: ExtensionEncoderErrorCode;
	readonly nameError?: NameEncoderErrorCode;
	readonly crlError?: CrlEncoderErrorCode;
	readonly selfSignedExistingKeyPair?: Assert<
		IsAssignable<
			CreateSelfSignedCertificateBase & { readonly keyPair: KeyPairMaterial },
			CreateSelfSignedCertificateInput
		>
	>;
	readonly selfSignedGeneratedKeyPair?: Assert<
		IsAssignable<
			CreateSelfSignedCertificateBase & { readonly algorithm: KeyAlgorithmInput },
			CreateSelfSignedCertificateInput
		>
	>;
	readonly selfSignedRejectsBothKeySources?: Assert<
		IsNotAssignable<
			CreateSelfSignedCertificateBase & {
				readonly keyPair: KeyPairMaterial;
				readonly algorithm: KeyAlgorithmInput;
			},
			CreateSelfSignedCertificateInput
		>
	>;
	readonly issuingDistributionPointAcceptsOneScope?: Assert<
		IsAssignable<{ readonly onlyContainsUserCerts: true }, ParsedIssuingDistributionPointScope>
	>;
	readonly issuingDistributionPointRejectsConflictingScopes?: Assert<
		IsNotAssignable<
			{
				readonly onlyContainsUserCerts: true;
				readonly onlyContainsCACerts: true;
			},
			ParsedIssuingDistributionPointScope
		>
	>;
	readonly ocspAcceptsRevocationFieldsForRevoked?: Assert<
		IsAssignable<
			{
				readonly certStatus: 'revoked';
				readonly revokedAt: Date;
				readonly revocationReasonCode: number;
			},
			CreateOcspCertStatusInput
		>
	>;
	readonly ocspRejectsRevokedAtForGood?: Assert<
		IsNotAssignable<
			{
				readonly certStatus: 'good';
				readonly revokedAt: Date;
			},
			CreateOcspCertStatusInput
		>
	>;
	readonly ocspRejectsRevocationReasonForGood?: Assert<
		IsNotAssignable<
			{
				readonly certStatus: 'good';
				readonly revocationReasonCode: number;
			},
			CreateOcspCertStatusInput
		>
	>;
	readonly ocspRejectsRevokedAtForUnknown?: Assert<
		IsNotAssignable<
			{
				readonly certStatus: 'unknown';
				readonly revokedAt: Date;
			},
			CreateOcspCertStatusInput
		>
	>;
	readonly ocspRejectsRevocationReasonForUnknown?: Assert<
		IsNotAssignable<
			{
				readonly certStatus: 'unknown';
				readonly revocationReasonCode: number;
			},
			CreateOcspCertStatusInput
		>
	>;
}): void {}

assertRootTypes({
	issuerRequired: passIssuer,
	certificateError: 'validity_not_after_before_not_before',
	extensionError: 'key_usage_empty',
	nameError: 'invalid_country_code',
	crlError: 'distribution_point_full_name_empty',
	selfSignedExistingKeyPair: true,
	selfSignedGeneratedKeyPair: true,
	selfSignedRejectsBothKeySources: true,
	issuingDistributionPointAcceptsOneScope: true,
	issuingDistributionPointRejectsConflictingScopes: true,
	ocspAcceptsRevocationFieldsForRevoked: true,
	ocspRejectsRevokedAtForGood: true,
	ocspRejectsRevocationReasonForGood: true,
	ocspRejectsRevokedAtForUnknown: true,
	ocspRejectsRevocationReasonForUnknown: true,
});
