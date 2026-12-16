/**
 * Builder checks spanning multiple extensions and the subject public key.
 *
 * @module
 */

import { canonicalizeOid, childrenOf, decodeObjectIdentifier } from '#micro509/internal/asn1/asn1';
import { OIDS } from '#micro509/internal/asn1/oids';
import { spkiAlgorithm } from '#micro509/internal/asn1/spki';
import { safeCurveByOid } from '#micro509/internal/crypto/safe-curves';
import { isResultError } from '#micro509/result/result';
import { getAuthorityInfoAccessMethodOid } from '#micro509/x509/extensions/access';
import {
	assertExtensionCriticality,
	throwExtensionEncoderError,
	validateOid,
} from '#micro509/x509/extensions/errors';
import type {
	AuthorityInformationAccess,
	AuthorityInformationAccessInput,
	BasicConstraints,
	CertificateExtensionsInput,
	ExtensionRegistryContext,
	KeyUsage,
	KnownParsedExtensionAccumulator,
} from '#micro509/x509/extensions/model';
import {
	AUTHORITY_INFO_ACCESS_EXTENSION_DEFINITION,
	BASIC_CONSTRAINTS_EXTENSION_DEFINITION,
	CERT_CSR_EXTENSION_DEFINITIONS,
	getExtensionDefinition,
	KEY_USAGE_EXTENSION_DEFINITION,
	SUBJECT_ALT_NAME_EXTENSION_DEFINITION,
} from '#micro509/x509/extensions/registry';
import type { SubjectAltName } from '#micro509/x509/names/model';

/**
 * RFC 5280 §4.2.1.9: pathLenConstraint requires the keyUsage extension to assert keyCertSign.
 * Absent, empty, or keyCertSign-less keyUsage is rejected. Known extensions supplied through
 * customExtensions participate in the effective view.
 */
export function assertPathLengthKeyUsage(input: CertificateExtensionsInput | undefined): void {
	const basicConstraints = resolveEffectiveBasicConstraints(input);
	if (basicConstraints?.pathLength === undefined) {
		return;
	}
	const keyUsage = resolveEffectiveKeyUsage(input);
	if (keyUsage === undefined || keyUsage.length === 0 || !keyUsage.includes('keyCertSign')) {
		throwExtensionEncoderError(
			'path_length_requires_key_cert_sign',
			'basicConstraints pathLength requires the keyUsage keyCertSign bit',
		);
	}
}

/** RFC 9295 §3: an end-entity id-Ed25519 or id-Ed448 certificate needs one of these. */
const EDWARDS_END_ENTITY_KEY_USAGE = ['nonRepudiation', 'digitalSignature', 'cRLSign'] as const;

/** RFC 9295 §3: bits an id-Ed25519 or id-Ed448 certificate must never assert. */
const EDWARDS_FORBIDDEN_KEY_USAGE = [
	'keyEncipherment',
	'dataEncipherment',
	'keyAgreement',
	'encipherOnly',
	'decipherOnly',
] as const;

/** RFC 9295 §3: bits an id-X25519 or id-X448 certificate must never assert. */
const MONTGOMERY_FORBIDDEN_KEY_USAGE = [
	'digitalSignature',
	'nonRepudiation',
	'keyEncipherment',
	'dataEncipherment',
	'keyCertSign',
	'cRLSign',
] as const;

/**
 * RFC 9295 §3, which replaces RFC 8410 §5, constrains a keyUsage extension on a
 * certificate whose subject key names one of the four 1.3.101 curves.
 *
 * id-X25519 and id-X448 require `keyAgreement`, admit one of `encipherOnly` and
 * `decipherOnly`, and forbid the rest.
 *
 * id-Ed25519 and id-Ed448 split on whether the certificate is a certification
 * authority. A CA MUST assert `keyCertSign` and MAY add `nonRepudiation`,
 * `digitalSignature`, or `cRLSign`. Any other certificate MUST assert at least
 * one of those three and MUST NOT assert `keyCertSign`. Both forbid the key
 * agreement and encipherment bits. A CRL issuer is the case where `cRLSign` is
 * the bit chosen, and a CRL issuer that is also a CA is the CA case, so the two
 * branches cover the section's four paragraphs.
 *
 * The rule binds only a keyUsage that reaches the wire, so an absent one, and an
 * empty one the builder therefore omits, leave the key unconstrained.
 */
export function assertSafeCurveKeyUsage(
	subjectPublicKeyInfo: Uint8Array,
	input: CertificateExtensionsInput | undefined,
): void {
	const keyUsage = resolveEffectiveKeyUsage(input);
	if (keyUsage === undefined || keyUsage.length === 0) {
		return;
	}
	const algorithm = readSubjectKeyAlgorithmOid(subjectPublicKeyInfo);
	if (algorithm === undefined) {
		return;
	}
	const curve = safeCurveByOid(canonicalizeOid(algorithm));
	if (curve?.family === 'montgomery') {
		assertMontgomeryKeyUsage(keyUsage);
		return;
	}
	if (curve?.family === 'edwards') {
		assertEdwardsKeyUsage(keyUsage, resolveEffectiveBasicConstraints(input)?.ca === true);
	}
}

/** The X25519 and X448 half of RFC 9295 §3. */
function assertMontgomeryKeyUsage(keyUsage: readonly KeyUsage[]): void {
	if (!keyUsage.includes('keyAgreement')) {
		throwExtensionEncoderError(
			'montgomery_key_usage_requires_key_agreement',
			'keyUsage on an X25519 or X448 certificate must set keyAgreement',
		);
	}
	const asserted = MONTGOMERY_FORBIDDEN_KEY_USAGE.filter((flag: KeyUsage) =>
		keyUsage.includes(flag),
	);
	if (asserted.length > 0) {
		throwExtensionEncoderError(
			'montgomery_key_usage_forbids_signature_bit',
			`keyUsage on an X25519 or X448 certificate must not set ${asserted.join(', ')}`,
		);
	}
	if (keyUsage.includes('encipherOnly') && keyUsage.includes('decipherOnly')) {
		throwExtensionEncoderError(
			'montgomery_key_usage_forbids_both_cipher_bits',
			'keyUsage on an X25519 or X448 certificate must not set both encipherOnly and decipherOnly',
		);
	}
}

/** The Ed25519 and Ed448 half of RFC 9295 §3. */
function assertEdwardsKeyUsage(
	keyUsage: readonly KeyUsage[],
	isCertificationAuthority: boolean,
): void {
	if (isCertificationAuthority) {
		if (!keyUsage.includes('keyCertSign')) {
			throwExtensionEncoderError(
				'edwards_key_usage_requires_key_cert_sign',
				'keyUsage on an Ed25519 or Ed448 certification authority certificate must set keyCertSign',
			);
		}
	} else if (!EDWARDS_END_ENTITY_KEY_USAGE.some((flag: KeyUsage) => keyUsage.includes(flag))) {
		throwExtensionEncoderError(
			'edwards_key_usage_requires_signing_bit',
			`keyUsage on an Ed25519 or Ed448 certificate must set one of ${EDWARDS_END_ENTITY_KEY_USAGE.join(', ')}`,
		);
	}
	const asserted = EDWARDS_FORBIDDEN_KEY_USAGE.filter((flag: KeyUsage) => keyUsage.includes(flag));
	if (asserted.length > 0) {
		throwExtensionEncoderError(
			'edwards_key_usage_forbids_agreement_bit',
			`keyUsage on an Ed25519 or Ed448 certificate must not set ${asserted.join(', ')}`,
		);
	}
	if (!isCertificationAuthority && keyUsage.includes('keyCertSign')) {
		throwExtensionEncoderError(
			'edwards_key_usage_forbids_key_cert_sign',
			'keyUsage on an Ed25519 or Ed448 end-entity certificate must not set keyCertSign',
		);
	}
}

/** The algorithm OID of a SubjectPublicKeyInfo, or `undefined` when the field is not an OID. */
function readSubjectKeyAlgorithmOid(subjectPublicKeyInfo: Uint8Array): string | undefined {
	const algorithm = spkiAlgorithm(subjectPublicKeyInfo);
	if (algorithm === undefined || algorithm.tag !== 0x30) {
		return undefined;
	}
	const oid = childrenOf(subjectPublicKeyInfo, algorithm)[0];
	return oid?.tag === 0x06 ? decodeObjectIdentifier(oid.value) : undefined;
}

/**
 * RFC 5280 §4.2.1.9: basicConstraints is critical in a CA certificate whose key
 * validates signatures on certificates. Both conjuncts live in other extensions,
 * so the rule sits here rather than in the basicConstraints profile hook.
 *
 * §4.2.1.3 restricts a key only through a keyUsage extension that reaches the
 * wire, so an absent keyUsage, and an empty one the builder therefore omits,
 * leave the key free to validate certificate signatures. Only an emitted keyUsage
 * without keyCertSign takes the certificate out of the clause's scope.
 */
export function assertCaBasicConstraintsCritical(
	input: CertificateExtensionsInput | undefined,
): void {
	const custom = input?.customExtensions?.find((extension) =>
		oidEquals(extension.oid, OIDS.basicConstraints),
	);
	const critical =
		custom === undefined
			? (input?.critical?.basicConstraints ??
				BASIC_CONSTRAINTS_EXTENSION_DEFINITION.defaultCritical)
			: (custom.critical ?? false);
	if (critical || !resolveEffectiveBasicConstraints(input)?.ca) {
		return;
	}
	const keyUsage = resolveEffectiveKeyUsage(input);
	const mayValidateCertificates =
		keyUsage === undefined || keyUsage.length === 0 || keyUsage.includes('keyCertSign');
	if (mayValidateCertificates) {
		assertExtensionCriticality('basicConstraints', true, false);
	}
}

/**
 * RFC 9608 §2 and §3: a certificate carrying noRevAvail is not a CA certificate
 * and carries no cRLDistributionPoints, no freshestCRL, and no id-ad-ocsp
 * authorityInfoAccess entry. Known extensions supplied through customExtensions
 * participate in the effective view.
 */
export function assertNoRevAvailProfile(input: CertificateExtensionsInput | undefined): void {
	if (
		input?.noRevAvail !== true &&
		findCustomExtensionValue(input, OIDS.noRevAvail) === undefined
	) {
		return;
	}
	if (resolveEffectiveBasicConstraints(input)?.ca === true) {
		throwNoRevAvailConflict('basicConstraints with cA TRUE');
	}
	if (
		(input?.crlDistributionPoints?.length ?? 0) > 0 ||
		findCustomExtensionValue(input, OIDS.cRLDistributionPoints) !== undefined
	) {
		throwNoRevAvailConflict('cRLDistributionPoints');
	}
	if (findCustomExtensionValue(input, OIDS.freshestCRL) !== undefined) {
		throwNoRevAvailConflict('freshestCRL');
	}
	if (
		resolveEffectiveAuthorityInfoAccess(input).some(
			(entry) => getAuthorityInfoAccessMethodOid(entry.method) === OIDS.ocspAccessMethod,
		)
	) {
		throwNoRevAvailConflict('an id-ad-ocsp authorityInfoAccess entry');
	}
}

/** The authorityInfoAccess entries the builder will emit: the typed list when non-empty, otherwise a custom-known extension. */
function resolveEffectiveAuthorityInfoAccess(
	input: CertificateExtensionsInput | undefined,
): readonly (AuthorityInformationAccess | AuthorityInformationAccessInput)[] {
	if (input?.authorityInfoAccess !== undefined && input.authorityInfoAccess.length > 0) {
		return input.authorityInfoAccess;
	}
	const custom = findCustomExtensionValue(input, OIDS.authorityInfoAccess);
	return custom === undefined ? [] : AUTHORITY_INFO_ACCESS_EXTENSION_DEFINITION.decode(custom);
}

function throwNoRevAvailConflict(conflict: string): never {
	throwExtensionEncoderError(
		'no_rev_avail_conflict',
		`A certificate carrying noRevAvail must not also carry ${conflict}`,
	);
}

/**
 * Reject invalid JavaScript overrides and resolve contextual defaults once,
 * before either builder encodes extensions. Raw values carry their own flag.
 */
export function resolveCriticalityOverrides(
	input: CertificateExtensionsInput,
	subjectIsEmpty: boolean,
): Partial<Record<keyof KnownParsedExtensionAccumulator, boolean>> {
	const overrides: Partial<Record<keyof KnownParsedExtensionAccumulator, boolean>> = {};
	for (const [field, value] of Object.entries(input.critical ?? {})) {
		if (value === undefined) continue;
		const definition = CERT_CSR_EXTENSION_DEFINITIONS.find((entry) => entry.field === field);
		if (
			definition?.criticality.kind !== 'configurable' ||
			definition.criticality.customOnly ||
			typeof value !== 'boolean'
		) {
			throwExtensionEncoderError(
				'invalid_extension_criticality_override',
				`Invalid criticality override for ${field}`,
			);
		}
		overrides[definition.field] = value;
	}
	if (subjectIsEmpty) {
		assertEmptySubjectHasCriticalSubjectAltName(input);
		overrides.subjectAltNames = true;
	}
	return overrides;
}

/**
 * RFC 5280 §4.2.1.6: an empty subject DN requires a subjectAltName extension
 * present, marked critical, and carrying at least one non-empty GeneralName.
 */
function assertEmptySubjectHasCriticalSubjectAltName(
	input: CertificateExtensionsInput | undefined,
): void {
	if (
		input?.critical?.subjectAltNames !== false &&
		input?.subjectAltNames?.some(subjectAltNameHasIdentity) === true
	) {
		return;
	}
	const criticalCustomSan = input?.customExtensions?.some(
		(extension) =>
			oidEquals(extension.oid, OIDS.subjectAltName) &&
			extension.critical === true &&
			customSubjectAltNameHasIdentity(extension.value),
	);
	if (criticalCustomSan === true) {
		return;
	}
	throwExtensionEncoderError(
		'empty_subject_requires_subject_alt_name',
		'An empty subject requires a critical subjectAltName extension',
	);
}

/**
 * Canonical OID equality: matches even when arcs carry redundant leading zeros.
 *
 * Both sides must be encodable. Callers run after `assertCustomExtensionsValid`,
 * which rejects an OID that cannot be canonicalized.
 */
function oidEquals(candidate: string, known: string): boolean {
	return candidate === known || canonicalizeOid(candidate) === canonicalizeOid(known);
}

/** First customExtensions value whose OID canonically matches `oid`. */
function findCustomExtensionValue(
	input: CertificateExtensionsInput | undefined,
	oid: string,
): Uint8Array | undefined {
	return input?.customExtensions?.find((extension) => oidEquals(extension.oid, oid))?.value;
}

/**
 * Rejects a custom extension carrying a known OID whose payload is not the DER
 * that OID's schema defines, and a known extension offered in the wrong context.
 *
 * Runs before every cross-field guard so the effective-value resolvers below can
 * decode a custom payload without having to tolerate failure.
 */
export function assertCustomExtensionsValid(
	input: CertificateExtensionsInput | undefined,
	context: ExtensionRegistryContext,
): void {
	for (const extension of input?.customExtensions ?? []) {
		const oid = validateOid(extension.oid);
		const definition = getExtensionDefinition(oid);
		if (definition === undefined) {
			continue;
		}
		if (!definition.contexts.includes(context)) {
			throwExtensionEncoderError(
				'extension_not_supported_in_context',
				`Extension ${extension.oid} is not supported in ${context} context`,
			);
		}
		assertKnownExtensionPayload(
			definition,
			new Uint8Array(extension.value),
			extension.critical ?? false,
			extension.oid,
		);
	}
}

/**
 * Decode a custom payload once through its known OID's definition and apply that
 * extension's profile rules to the decoded value and its criticality.
 *
 * A profile violation already carries its own code and propagates unchanged; a
 * decode failure means the payload is not the DER the OID's schema defines.
 */
function assertKnownExtensionPayload(
	definition: {
		readonly oid: string;
		assertDerProfile(valueDer: Uint8Array, critical: boolean): void;
	},
	value: Uint8Array,
	critical: boolean,
	submittedOid: string,
): void {
	try {
		definition.assertDerProfile(value, critical);
	} catch (error) {
		if (isResultError(error)) {
			throw error;
		}
		throwExtensionEncoderError(
			'malformed_known_extension_value',
			`Custom extension ${submittedOid} does not decode as ${definition.oid}`,
		);
	}
}

/** Effective basicConstraints across the typed field and any custom-known extension. */
function resolveEffectiveBasicConstraints(
	input: CertificateExtensionsInput | undefined,
): BasicConstraints | undefined {
	if (input?.basicConstraints !== undefined) {
		return input.basicConstraints;
	}
	const custom = findCustomExtensionValue(input, OIDS.basicConstraints);
	return custom === undefined ? undefined : BASIC_CONSTRAINTS_EXTENSION_DEFINITION.decode(custom);
}

/** Effective keyUsage flags across the typed field and any custom-known extension. */
function resolveEffectiveKeyUsage(
	input: CertificateExtensionsInput | undefined,
): readonly KeyUsage[] | undefined {
	if (input?.keyUsage !== undefined) {
		return input.keyUsage;
	}
	const custom = findCustomExtensionValue(input, OIDS.keyUsage);
	return custom === undefined ? undefined : KEY_USAGE_EXTENSION_DEFINITION.decode(custom).flags;
}

/** Whether a typed GeneralName carries a non-empty identity value. */
function subjectAltNameHasIdentity(name: SubjectAltName): boolean {
	switch (name.type) {
		case 'directoryName':
			return name.derHex.length > 0;
		case 'krb5PrincipalName':
			return name.realm.length > 0 || name.nameString.length > 0;
		default:
			return name.value.length > 0;
	}
}

/** Whether a custom subjectAltName value decodes to at least one non-empty GeneralName. */
function customSubjectAltNameHasIdentity(value: Uint8Array): boolean {
	return SUBJECT_ALT_NAME_EXTENSION_DEFINITION.decode(value).some(subjectAltNameHasIdentity);
}
