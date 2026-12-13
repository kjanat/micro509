/**
 * Extended key usage checks on a verified chain.
 *
 * @module
 */

import { DECODE_REFUSAL_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
import type { DecodeFailureCode, IndexedErrorResult, Micro509Error } from '#micro509/result/result';
import { indexedErrorResult, indexedMicro509Error } from '#micro509/result/result';
import { normalizeValidationChain } from '#micro509/verify/certificates';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';

/** Extended key usage purpose checked by {@linkcode checkExtendedKeyUsage}. */
export type EkuCheckPurpose =
	| 'serverAuth'
	| 'clientAuth'
	| 'codeSigning'
	| 'emailProtection'
	| 'timeStamping'
	| 'ocspSigning';

/** Result of {@linkcode checkExtendedKeyUsage}. Success carries no value; failure identifies the offending certificate. */
export type EkuCheckResult =
	| {
			readonly ok: true;
			readonly value: undefined;
	  }
	| IndexedErrorResult<
			'leaf_eku_missing' | 'intermediate_eku_constraint' | DecodeFailureCode,
			Record<never, never>,
			EkuCheckFailure
	  >;

/** Failure from {@linkcode checkExtendedKeyUsage} with the chain index of the certificate that failed. */
export interface EkuCheckFailure
	extends Micro509Error<'leaf_eku_missing' | 'intermediate_eku_constraint' | DecodeFailureCode> {
	/** Always `false` for failures. */
	readonly ok: false;
	/** Zero-based index into the chain of the certificate that lacks the required EKU. */
	readonly index: number;
}

/**
 * Standalone EKU check against a verified certificate chain.
 * Validates that the leaf has the requested purpose and that
 * intermediate CA EKU constraints (if present) permit it.
 *
 * @example
 * ```ts
 * import { checkExtendedKeyUsage } from 'micro509';
 *
 * const result = checkExtendedKeyUsage(chain, 'serverAuth');
 * if (!result.ok) {
 *   console.error(result.error.code, result.error.message);
 * }
 * ```
 */
export function checkExtendedKeyUsage(
	chain: readonly ParsedCertificate[],
	purpose: EkuCheckPurpose,
): EkuCheckResult {
	const normalized = normalizeValidationChain(chain);
	if (!normalized.ok) {
		const refusal = decodeRefusalOf(normalized.error, DECODE_REFUSAL_CODES);
		return refusal === undefined
			? ekuCheckFailureResult('malformed', 'certificate input is malformed', normalized.index)
			: ekuCheckFailureResult(refusal.code, refusal.message, normalized.index);
	}
	const normalizedChain = normalized.chain;
	const leaf = normalizedChain[0];
	if (leaf === undefined) {
		return ekuCheckFailureResult('leaf_eku_missing', 'chain is empty', 0);
	}
	if (leaf.extendedKeyUsage !== undefined && !leaf.extendedKeyUsage.includes(purpose)) {
		return ekuCheckFailureResult(
			'leaf_eku_missing',
			`leaf certificate does not include EKU ${purpose}`,
			0,
		);
	}
	for (let index = 1; index < normalizedChain.length; index += 1) {
		const intermediate = normalizedChain[index];
		if (intermediate === undefined) {
			continue;
		}
		if (
			intermediate.extendedKeyUsage !== undefined &&
			!intermediate.extendedKeyUsage.includes(purpose)
		) {
			return ekuCheckFailureResult(
				'intermediate_eku_constraint',
				`intermediate CA at index ${String(index)} constrains EKU and does not include ${purpose}`,
				index,
			);
		}
	}
	return { ok: true, value: undefined };
}

/** Constructs an EKU check failure result at the given chain index. */
function ekuCheckFailureResult(
	code: EkuCheckFailure['code'],
	message: string,
	index: number,
): IndexedErrorResult<
	'leaf_eku_missing' | 'intermediate_eku_constraint' | DecodeFailureCode,
	Record<never, never>,
	EkuCheckFailure
> {
	const error: EkuCheckFailure = {
		ok: false,
		...indexedMicro509Error(code, message, index),
		index,
	};
	return indexedErrorResult(error);
}
