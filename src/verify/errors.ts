/**
 * Verification diagnostics and indexed error results.
 *
 * @module
 */

import { DECODE_REFUSAL_CODES, decodeRefusalOf } from '#micro509/internal/asn1/decode-refusal';
import type { IndexedErrorResult } from '#micro509/result/result';
import { indexedErrorResult, indexedMicro509Error } from '#micro509/result/result';
import type {
	VerifyChainFailure,
	VerifyErrorCode,
	VerifyFailureDetails,
	VerifyFailureSource,
} from '#micro509/verify/model';

type VerifyFailureDetailsInput = {
	readonly [K in keyof VerifyFailureDetails]?: VerifyFailureDetails[K] | undefined;
};

/** Constructs a {@linkcode VerifyChainFailure} with the given code, message, optional chain index, and details. */
export function failure(
	code: VerifyErrorCode,
	message: string,
	index?: number,
	details?: VerifyFailureDetails,
): VerifyChainFailure {
	return {
		ok: false,
		...indexedMicro509Error(code, message, index, details),
	};
}

/** Wraps a {@linkcode VerifyChainFailure} into the standard indexed error result shape. */
export function verifyFailureResult(
	error: VerifyChainFailure,
): IndexedErrorResult<VerifyErrorCode, VerifyFailureDetails, VerifyChainFailure> {
	return indexedErrorResult(error);
}

/** Strips `undefined` values from a loose input to produce a clean {@linkcode VerifyFailureDetails}. */
export function detail(input: VerifyFailureDetailsInput): VerifyFailureDetails {
	return {
		...(input.subjectCommonName === undefined
			? {}
			: { subjectCommonName: input.subjectCommonName }),
		...(input.issuerCommonName === undefined ? {} : { issuerCommonName: input.issuerCommonName }),
		...(input.expected === undefined ? {} : { expected: input.expected }),
		...(input.actual === undefined ? {} : { actual: input.actual }),
		...(input.unprocessedSubjectAltNameType === undefined
			? {}
			: { unprocessedSubjectAltNameType: input.unprocessedSubjectAltNameType }),
		...(input.chainCommonNames === undefined ? {} : { chainCommonNames: input.chainCommonNames }),
		...(input.presentedIdentifierTypes === undefined
			? {}
			: { presentedIdentifierTypes: input.presentedIdentifierTypes }),
		...(input.commonNameFallbackReason === undefined
			? {}
			: { commonNameFallbackReason: input.commonNameFallbackReason }),
		...(input.userNoticeField === undefined ? {} : { userNoticeField: input.userNoticeField }),
		...(input.source === undefined ? {} : { source: input.source }),
	};
}

export function certificateSourceFailure(
	error: unknown,
	source: VerifyFailureSource | undefined,
): VerifyChainFailure {
	const refusal = decodeRefusalOf(error, DECODE_REFUSAL_CODES);
	if (refusal !== undefined) {
		return failure(refusal.code, refusal.message, 0, detail({ actual: refusal.message, source }));
	}
	return failure(
		'malformed',
		'certificate source is malformed or leaf source does not contain exactly one certificate',
		0,
		detail({
			actual: error instanceof Error ? error.message : 'certificate source is malformed',
			source,
		}),
	);
}
