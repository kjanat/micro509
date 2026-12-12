/**
 * Verify signed bytes against a SubjectPublicKeyInfo. Try a caller verifier
 * only for a signature that native dispatch does not support.
 *
 * @module
 */

import type { VerifySignatureInput, VerifySignatureResult } from '#micro509/crypto/crypto';
import {
	DECODE_LIMIT_CODES,
	decodeRefusalOf,
	rethrowDecodeRefusal,
} from '#micro509/internal/asn1/decode-refusal';
import { spkiAlgorithmParametersDer } from '#micro509/internal/asn1/spki';
import type {
	CallerVerification,
	SignatureVerifier,
	SignatureVerifierInput,
	VerifySignedDataResult,
} from '#micro509/internal/crypto/sig-verify';
import {
	callerVerification,
	canonicalSignatureOid,
	explicitParameters,
	getVerifySignatureConfigResult,
	NO_CALLER_VERIFICATION,
	verificationError,
	verifyWithConfiguredKey,
} from '#micro509/internal/crypto/sig-verify';
import { importSpkiDerOrThrow } from '#micro509/keys/spki';

/**
 * Verifies a detached signature against the signer's DER `SubjectPublicKeyInfo`.
 *
 * Supports RSA PKCS#1 v1.5 (SHA-256/384/512), RSA-PSS with parsed parameters,
 * ECDSA P-256/P-384/P-521, and Ed25519. When an ECDSA signature fails to
 * verify under one encoding, the alternate DER/raw encoding is retried.
 *
 * Returns a typed union: `{ ok: true, valid }` when verification ran,
 * `unsupported_signature_algorithm_parameters`, `verification_error` or
 * `limit_exceeded` failures otherwise.
 */
export async function verifySignature(input: VerifySignatureInput): Promise<VerifySignatureResult> {
	try {
		return await verifySignedDataDetailed(
			canonicalSignatureOid(input.signatureAlgorithm.oid),
			input.signatureAlgorithm.parametersDer,
			input.publicKeyAlgorithm.oid,
			input.publicKeyAlgorithm.parametersOid,
			input.signerSpkiDer,
			input.signature,
			0,
			input.data,
			callerVerification(input.signatureVerifiers),
		);
	} catch (error) {
		const refusal = decodeRefusalOf(error, DECODE_LIMIT_CODES);
		if (refusal === undefined) {
			throw error;
		}
		return { ok: false, code: refusal.code, reason: refusal.message };
	}
}

/**
 * Verifies a signature against the signer's SPKI and the signed bytes. Returns
 * a typed {@linkcode VerifySignedDataResult} for unsupported algorithms and
 * runtime verification failures.
 *
 * Tries both DER and raw ECDSA encodings when the first attempt fails.
 *
 * @throws `limit_exceeded` on algorithm parameters or a public key that exceed
 * a micro509 decoding limit.
 */
export async function verifySignedDataDetailed(
	signatureAlgorithmOid: string,
	signatureAlgorithmParametersDer: Uint8Array | undefined,
	publicKeyAlgorithmOid: string,
	publicKeyParametersOid: string | undefined,
	subjectPublicKeyInfoDer: Uint8Array,
	signature: Uint8Array,
	signatureUnusedBits: number,
	signedData: Uint8Array,
	caller: CallerVerification = NO_CALLER_VERIFICATION,
): Promise<VerifySignedDataResult> {
	const config = getVerifySignatureConfigResult(
		signatureAlgorithmOid,
		signatureAlgorithmParametersDer,
		publicKeyAlgorithmOid,
		publicKeyParametersOid,
	);
	if (!config.ok) {
		const verifier = caller.verifiers.get(signatureAlgorithmOid);
		if (verifier === undefined) {
			return config;
		}
		const signerParametersDer =
			caller.workingParameters === undefined
				? explicitParameters(spkiAlgorithmParametersDer(subjectPublicKeyInfoDer))
				: caller.workingParameters.parametersDer;
		return await runCallerVerifier(verifier, {
			signatureAlgorithm: {
				oid: signatureAlgorithmOid,
				...(signatureAlgorithmParametersDer === undefined
					? {}
					: { parametersDer: new Uint8Array(signatureAlgorithmParametersDer) }),
			},
			signerSpkiDer: new Uint8Array(subjectPublicKeyInfoDer),
			...(signerParametersDer === undefined
				? {}
				: { signerPublicKeyParametersDer: new Uint8Array(signerParametersDer) }),
			signature: new Uint8Array(signature),
			signatureUnusedBits,
			data: new Uint8Array(signedData),
		});
	}
	if (signatureUnusedBits !== 0) {
		return { ok: true, valid: false };
	}
	try {
		const key = await importSpkiDerOrThrow(subjectPublicKeyInfoDer, config.value.importAlgorithm);
		return await verifyWithConfiguredKey(key, config.value, signature, signedData, 'auto');
	} catch (error) {
		rethrowDecodeRefusal(error, DECODE_LIMIT_CODES);
		return verificationError(
			error instanceof Error ? error.message : 'signature verification failed',
		);
	}
}

async function runCallerVerifier(
	verifier: SignatureVerifier,
	input: SignatureVerifierInput,
): Promise<VerifySignedDataResult> {
	try {
		return { ok: true, valid: (await verifier(input)) === true };
	} catch (error) {
		return verificationError(
			error instanceof Error
				? `signature verifier failed: ${error.message}`
				: 'signature verifier failed',
		);
	}
}
