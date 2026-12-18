/**
 * Caller-supplied initial name constraints for path validation.
 *
 * These types let callers seed the permitted/excluded subtree state
 * before RFC 5280 §6.1 certificate path processing begins.
 *
 * @module
 */

import type { DecodeRefusalCode, Micro509Error } from '#micro509/result/result';
import type { GeneralSubtree, NameConstraintForm } from '#micro509/x509/extensions/model';

/**
 * Input for `createNameConstraintValidationState`.
 *
 * Seeds the name-constraint engine with trust-anchor-level subtree
 * restrictions that apply before any certificate in the chain is processed.
 */
export interface InitialNameConstraintsInput {
	/**
	 * Maximum same-form name/subtree comparisons across one validated path.
	 * Defaults to 65,536. Exhaustion returns `limit_exceeded` at the certificate
	 * requiring another comparison. Must be a positive safe integer.
	 */
	readonly maxNameConstraintChecks?: number;
	/** Subtrees within which all subsequent subject names must fall. Default: unconstrained. */
	readonly permittedSubtrees?: readonly GeneralSubtree[];
	/** Subtrees that no subsequent subject name may fall within. Default: none. */
	readonly excludedSubtrees?: readonly GeneralSubtree[];
}

/**
 * Opaque state seeded from {@linkcode InitialNameConstraintsInput} and consumed
 * by {@linkcode evaluateNameConstraints}.
 */
export interface NameConstraintValidationState {
	readonly maxNameConstraintChecks: number;
	/** Caller-supplied permitted subtree bases (pre-chain). */
	readonly initialPermittedSubtrees: readonly NameConstraintForm[];
	/** Caller-supplied excluded subtree bases (pre-chain). */
	readonly initialExcludedSubtrees: readonly NameConstraintForm[];
}

/** Discriminant codes for name-constraint validation failures. */
export type NameConstraintValidationFailureCode =
	| 'name_constraints_violated'
	| 'unsupported_name_constraints'
	| DecodeRefusalCode;

/** Diagnostic context attached to a name-constraint validation failure. */
export interface NameConstraintValidationFailureDetails {
	/** CN of the certificate whose name violated constraints, if available. */
	readonly subjectCommonName?: string;
	/** The name or constraint-type string that caused the violation. */
	readonly actual?: string;
}

/** A name-constraint check that failed, with the offending certificate's chain index. */
export interface NameConstraintValidationFailure
	extends Micro509Error<
		NameConstraintValidationFailureCode,
		NameConstraintValidationFailureDetails
	> {
	/** Always `false` for failures. */
	readonly ok: false;
	/** Zero-based index into the chain of the certificate that violated constraints. */
	readonly index: number;
}

/** Success or failure outcome of name-constraint evaluation across a chain. */
export type NameConstraintValidationResult =
	| {
			/** All names in the chain satisfy accumulated constraints. */
			readonly ok: true;
	  }
	| NameConstraintValidationFailure;
