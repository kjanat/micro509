/**
 * RFC 5280 working key initialization and parameter inheritance along a path.
 *
 * @module
 */

import { spkiAlgorithmParametersDer } from '#micro509/internal/asn1/spki';
import type { CallerVerification } from '#micro509/internal/crypto/sig-verify';
import { explicitParameters } from '#micro509/internal/crypto/sig-verify';
import type { CandidatePath, ValidateCandidatePathInput } from '#micro509/verify/model';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';

/** RFC 5280 §6.1 `working_public_key_parameters`, absent once the path leaves none. */
export type WorkingParameters = NonNullable<CallerVerification['workingParameters']>;

/** RFC 5280 §6.1 `working_public_key_algorithm` and `working_public_key_parameters`. */
export interface WorkingPublicKey {
	/** Dotted-decimal public key algorithm OID. */
	readonly algorithmOid: string;
	/** DER key parameters, absent once the path leaves none. */
	readonly parametersDer: Uint8Array | undefined;
}

/** The working key a trust anchor initializes (RFC 5280 §6.1.2 (g)-(i)). */
export function anchorWorkingKey(anchor: {
	readonly publicKeyAlgorithmOid: string;
	readonly subjectPublicKeyInfoDer: Uint8Array;
}): WorkingPublicKey {
	return {
		algorithmOid: anchor.publicKeyAlgorithmOid,
		parametersDer: explicitParameters(spkiAlgorithmParametersDer(anchor.subjectPublicKeyInfoDer)),
	};
}

/**
 * The working key of `path.chain[index]` along a validated path: its own key
 * parameters, or those it inherits from the root or bare anchor above it.
 */
export function pathWorkingKey(path: CandidatePath, index: number): WorkingPublicKey {
	const certificate = path.chain[index];
	const top = path.chain[path.chain.length - 1];
	if (certificate === undefined || top === undefined) {
		throw new Error(`no certificate at path index ${index}`);
	}
	return {
		algorithmOid: certificate.publicKeyAlgorithmOid,
		parametersDer: pathWorkingParameters(path)(index),
	};
}

/** The working key a certificate used as trust anchor initializes. */
export function certificateWorkingKey(certificate: ParsedCertificate): WorkingPublicKey {
	return {
		algorithmOid: certificate.publicKeyAlgorithmOid,
		parametersDer: explicitParameters(certificate.publicKeyAlgorithmParametersDer),
	};
}

/**
 * RFC 5280 §6.1.4 (e)-(f): the working parameters after processing `path` from
 * index `firstProcessed` down to `issuerIndex`, starting from `start`. A
 * certificate with its own parameters sets them. One without keeps the working
 * parameters when its algorithm matches and clears them when it differs.
 */
export function workingParametersAt(
	path: readonly ParsedCertificate[],
	issuerIndex: number,
	firstProcessed: number,
	start: WorkingPublicKey,
): Uint8Array | undefined {
	let { algorithmOid, parametersDer } = start;
	for (let index = firstProcessed; index >= issuerIndex; index -= 1) {
		const certificate = path[index];
		if (certificate === undefined) return undefined;
		const own = explicitParameters(certificate.publicKeyAlgorithmParametersDer);
		if (own !== undefined) {
			parametersDer = own;
		} else if (certificate.publicKeyAlgorithmOid !== algorithmOid) {
			parametersDer = undefined;
		}
		algorithmOid = certificate.publicKeyAlgorithmOid;
	}
	return parametersDer;
}

/**
 * RFC 5280 §6.1.2 (g)-(i) and §6.1.4 (e)-(f) along `chain`: the working key
 * parameters for the issuer at each index. The terminal certificate or the bare
 * anchor initializes them.
 */
export function pathWorkingParameters(
	input: Pick<ValidateCandidatePathInput, 'chain' | 'anchorCertificateInChain' | 'trustAnchor'>,
): (issuerIndex: number) => Uint8Array | undefined {
	const { chain } = input;
	const top = chain[chain.length - 1];
	if (input.anchorCertificateInChain === false || top === undefined) {
		const start =
			input.trustAnchor === undefined
				? { algorithmOid: '', parametersDer: undefined }
				: anchorWorkingKey(input.trustAnchor);
		return (issuerIndex) => workingParametersAt(chain, issuerIndex, chain.length - 1, start);
	}
	const start = certificateWorkingKey(top);
	return (issuerIndex) => workingParametersAt(chain, issuerIndex, chain.length - 2, start);
}
