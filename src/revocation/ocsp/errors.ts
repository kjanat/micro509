/**
 * Construct typed failures for OCSP validation stages.
 *
 * @module
 */

import type { ErrorResult } from '#micro509/result/result';
import { failureResult } from '#micro509/result/result';
import type {
	ValidateOcspResponseErrorCode,
	ValidateOcspResponseFailure,
} from '#micro509/revocation/ocsp/model';

/** Builds a `ValidateOcspResponseFailureResult`. */
export function validateOcspResponseFailureResult(
	code: ValidateOcspResponseErrorCode,
	message: string,
): ErrorResult<ValidateOcspResponseErrorCode, Record<never, never>, ValidateOcspResponseFailure> {
	return failureResult(code, message);
}
