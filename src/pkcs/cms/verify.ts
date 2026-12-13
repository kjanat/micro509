/**
 * CMS content and attribute policy and verification of all signers.
 *
 * @module
 */

import { decodeObjectIdentifier } from '#micro509/internal/asn1/asn1';
import { objectIdentifier, readElement } from '#micro509/internal/asn1/der';
import { OIDS } from '#micro509/internal/asn1/oids';
import type { CallerVerification, SignatureVerifiers } from '#micro509/internal/crypto/sig-verify';
import { callerVerification } from '#micro509/internal/crypto/sig-verify';
import type {
	ParsedPkcs7SignedData,
	ParsePkcs7ErrorCode,
	ParsePkcs7SignedDataResult,
} from '#micro509/pkcs/cms/read';
import {
	parsePkcs7SignedDataDer,
	parsePkcs7SignedDataPem,
	x509CertificatesOf,
} from '#micro509/pkcs/cms/read';
import type { VerifiedPkcs7Signer } from '#micro509/pkcs/cms/signers';
import { verifyPkcs7SignerInfo } from '#micro509/pkcs/cms/signers';
import type { ErrorResult, Micro509Error } from '#micro509/result/result';
import { failureResult } from '#micro509/result/result';

/**
 * Error codes for {@linkcode verifyPkcs7SignedData} failures.
 *
 * `detached_content_required` means the SignedData carries no `eContent`
 * (detached signature or degenerate cert bag) and no external content was
 * supplied via {@linkcode VerifyPkcs7SignedDataOptions}.
 * `no_signers` means the SignedData carries no SignerInfo to verify.
 */
export type VerifyPkcs7SignedDataErrorCode =
	| 'invalid_options'
	| 'content_type_mismatch'
	| 'signed_attributes_required'
	| 'signed_attributes_forbidden'
	| 'no_signers'
	| 'signer_not_found'
	| 'signature_invalid'
	| 'message_digest_mismatch'
	| 'detached_content_required'
	| ParsePkcs7ErrorCode;

/** Error payload for a failed {@linkcode verifyPkcs7SignedData} call. */
export interface VerifyPkcs7SignedDataFailure
	extends Micro509Error<VerifyPkcs7SignedDataErrorCode> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/** Options for {@linkcode verifyPkcs7SignedData}. */
export interface VerifyPkcs7SignedDataOptions {
	/** Expected eContentType OID. Defaults to id-data (1.2.840.113549.1.7.1). */
	readonly expectedContentTypeOid?: string;
	/**
	 * Signed-attribute policy for every signer. Defaults to 'required'.
	 * 'allowed' accepts either form for id-data; 'forbidden' accepts only bare
	 * id-data signatures. RFC 5652 §5.3 always requires attributes for other types.
	 */
	readonly signedAttributes?: 'required' | 'allowed' | 'forbidden';
	/**
	 * External content for a detached SignedData (RFC 5652 Section 5.2, absent `eContent`).
	 * Required to verify a detached signature; ignored when the SignedData embeds its own content.
	 */
	readonly content?: Uint8Array;
	/**
	 * Caller verifiers for signature algorithms micro509 does not verify through
	 * WebCrypto, keyed by dotted-decimal signature algorithm OID. One runs only
	 * where a SignerInfo signature would otherwise use unsupported algorithm
	 * parameters, with the parameters in the signer certificate. A key that
	 * micro509 verifies natively, a key that is no OID, or a value that is no
	 * function fails with `invalid_options`.
	 */
	readonly signatureVerifiers?: SignatureVerifiers;
}

/** Success-or-failure result from {@linkcode verifyPkcs7SignedData}. */
export type VerifyPkcs7SignedDataResult =
	| {
			/** Verification succeeded. */
			readonly ok: true;
			/** The verified SignedData structure. */
			readonly value: ParsedPkcs7SignedData;
			/** One entry per SignerInfo, in SignedData order. */
			readonly signers: readonly VerifiedPkcs7Signer[];
	  }
	| ErrorResult<VerifyPkcs7SignedDataErrorCode, Record<never, never>, VerifyPkcs7SignedDataFailure>;

/**
 * Verifies all signer signatures in a PKCS#7 SignedData structure.
 *
 * Accepts PEM text, raw DER, or an already-parsed {@linkcode ParsedPkcs7SignedData}.
 * For each signer, locates the matching certificate in the embedded set and
 * verifies the signature (including signed-attribute digest checks per RFC 5652 Section 5.4).
 * Defaults to id-data and requires signed attributes on every signer. Select
 * `expectedContentTypeOid` from the application's protocol, not the input envelope.
 * Legacy bare id-data signatures require `signedAttributes: 'allowed'` or 'forbidden'.
 * Non-id-data always requires attributes (RFC 5652 §5.3).
 *
 * For a detached SignedData (absent `eContent`), pass the externally-held
 * content via `options.content`; without it, verification fails with the
 * typed `detached_content_required` code. When the SignedData embeds its own
 * content, that embedded content is verified and `options.content` is ignored.
 *
 * @example
 * ```ts
 * import { verifyPkcs7SignedData } from 'micro509';
 *
 * const result = await verifyPkcs7SignedData(pkcs7Pem);
 * if (result.ok) {
 *   for (const { signerInfo, certificate } of result.signers) {
 *     console.log(signerInfo.digestAlgorithmOid, certificate.subject);
 *   }
 * }
 *
 * // Detached signature: supply the content externally
 * const detached = await verifyPkcs7SignedData(cmsBlob, { content: signedBytes });
 * ```
 */
export async function verifyPkcs7SignedData(
	input: string | Uint8Array | ParsedPkcs7SignedData,
	options: VerifyPkcs7SignedDataOptions = {},
): Promise<VerifyPkcs7SignedDataResult> {
	// Snapshot application policy before asynchronous signature verification.
	const policy = resolvePkcs7VerifyPolicy(options);
	if (!policy.ok) return policy;
	const { expectedContentTypeOid, signedAttributes, verification } = policy;
	const parsedResult = normalizePkcs7SignedDataForVerification(input);
	if (!parsedResult.ok) return parsedResult;
	const parsed = parsedResult.value;
	// Snapshot caller-owned external content before any await so every signer
	// verifies against the same bytes (mirrors the create-side content copy).
	const content =
		parsed.encapsulatedContent ??
		(options.content === undefined ? undefined : new Uint8Array(options.content));
	if (content === undefined) {
		return verifyPkcs7Failure(
			'detached_content_required',
			'SignedData has no encapsulated content; supply the detached content via options.content',
		);
	}
	if (parsed.signerInfos.length === 0) {
		return verifyPkcs7Failure('no_signers', 'SignedData contains no signer information');
	}
	if (parsed.encapsulatedContentTypeOid !== expectedContentTypeOid) {
		return verifyPkcs7Failure('content_type_mismatch', 'Unexpected SignedData content type');
	}
	for (const signer of parsed.signerInfos) {
		if (
			!signer.hasSignedAttrs &&
			(signedAttributes === 'required' || parsed.encapsulatedContentTypeOid !== OIDS.pkcs7Data)
		) {
			return verifyPkcs7Failure('signed_attributes_required', 'Signed attributes are required');
		}
		if (signer.hasSignedAttrs && signedAttributes === 'forbidden') {
			return verifyPkcs7Failure('signed_attributes_forbidden', 'Signed attributes are forbidden');
		}
	}
	const signers: VerifiedPkcs7Signer[] = [];
	const certificates = x509CertificatesOf(parsed.certificateChoices);
	for (const signerInfo of parsed.signerInfos) {
		const result = await verifyPkcs7SignerInfo(
			signerInfo,
			certificates,
			content,
			parsed.encapsulatedContentTypeOid,
			verification,
		);
		if (!result.ok) return result;
		signers.push(result.value);
	}
	return { ok: true, value: parsed, signers };
}

/** Normalizes encoded or parsed SignedData into a freshly parsed verification input. */
function normalizePkcs7SignedDataForVerification(
	input: string | Uint8Array | ParsedPkcs7SignedData,
): ParsePkcs7SignedDataResult | VerifyPkcs7SignedDataResult {
	if (typeof input === 'string') return parsePkcs7SignedDataPem(input);
	if (input instanceof Uint8Array) return parsePkcs7SignedDataDer(input);
	if (!hasReparseablePkcs7SignedData(input)) {
		return verifyPkcs7Failure('malformed', 'SignedData parsed input is malformed');
	}
	return parsePkcs7SignedDataDer(new Uint8Array(input.der));
}

/** Validates the caller policy in {@linkcode VerifyPkcs7SignedDataOptions}. */
function resolvePkcs7VerifyPolicy(options: VerifyPkcs7SignedDataOptions):
	| {
			readonly ok: true;
			readonly expectedContentTypeOid: string;
			readonly signedAttributes: NonNullable<VerifyPkcs7SignedDataOptions['signedAttributes']>;
			readonly verification: CallerVerification;
	  }
	| Extract<VerifyPkcs7SignedDataResult, { readonly ok: false }> {
	const signedAttributes = options.signedAttributes ?? 'required';
	if (!['required', 'allowed', 'forbidden'].includes(signedAttributes)) {
		return verifyPkcs7Failure('invalid_options', 'Unknown signed-attribute policy');
	}
	let expectedContentTypeOid: string;
	try {
		expectedContentTypeOid = decodeObjectIdentifier(
			readElement(objectIdentifier(options.expectedContentTypeOid ?? OIDS.pkcs7Data)).value,
		);
	} catch {
		return verifyPkcs7Failure('invalid_options', 'Expected content type must be an OID');
	}
	try {
		const verification = callerVerification(options.signatureVerifiers);
		return { ok: true, expectedContentTypeOid, signedAttributes, verification };
	} catch (error) {
		if (error instanceof RangeError) return verifyPkcs7Failure('invalid_options', error.message);
		throw error;
	}
}

function verifyPkcs7Failure(
	code: VerifyPkcs7SignedDataErrorCode,
	message: string,
): ErrorResult<VerifyPkcs7SignedDataErrorCode, Record<never, never>, VerifyPkcs7SignedDataFailure> {
	return failureResult(code, message);
}

function hasReparseablePkcs7SignedData(
	value: ParsedPkcs7SignedData,
): value is ParsedPkcs7SignedData & { readonly der: Uint8Array } {
	return 'der' in value && value.der instanceof Uint8Array;
}
