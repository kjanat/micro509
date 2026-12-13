/**
 * Certificate policy validation types (RFC 5280 §6.1 / RFC 9618).
 *
 * Caller-facing knobs for controlling policy processing and the constrained
 * policy sets returned by successful path validation.
 *
 * @module
 */

import type { Micro509Error, Result } from '#micro509/result/result';
import type { PolicyQualifierInfo } from '#micro509/x509/extensions/model';

/**
 * Input for the policy-validation engine.
 *
 * All fields are optional — omitted values produce the most permissive
 * behavior (accept any policy, allow mappings, allow anyPolicy).
 */
export interface PolicyValidationInput {
	/**
	 * OIDs the relying party considers acceptable, or `'any'` to accept
	 * whatever the chain asserts. A list holding the anyPolicy OID
	 * (`2.5.29.32.0`) means `'any'`. A list with a malformed OID matches
	 * nothing. Unlike RFC 9618 §5.5, which accepts a path whose
	 * user-constrained policy set is empty while explicit policy is not
	 * required, validation fails when a supplied list is not satisfied, as the
	 * application restriction §5.1 allows. Default: `'any'`.
	 */
	readonly initialPolicySet?: readonly string[] | 'any';
	/** When `true`, the chain must assert at least one acceptable policy. Default: `false`. */
	readonly requireExplicitPolicy?: boolean;
	/** When `true`, policy mappings in CA certificates are ignored. Default: `false`. */
	readonly inhibitPolicyMapping?: boolean;
	/** When `true`, the anyPolicy OID is not treated as matching all policies. Default: `false`. */
	readonly inhibitAnyPolicy?: boolean;
}

/** One policy OID that survives RFC 5280 / RFC 9618 processing. */
export interface ConstrainedPolicy {
	/** Dotted-decimal OID of the surviving policy. */
	readonly policyIdentifier: string;
	/** Qualifier info (CPS URIs, user notices) attached to this policy, if any. */
	readonly policyQualifiers?: readonly PolicyQualifierInfo[];
}

/** Final policy outputs exposed by successful path-validation APIs. */
export interface PolicyValidationOutcome {
	/** Policies valid under the authority's (CA chain) constraints alone. */
	readonly authorityConstrainedPolicies: readonly ConstrainedPolicy[];
	/**
	 * Policies from {@linkcode PolicyValidationInput.initialPolicySet} the chain
	 * establishes, per RFC 9618 §5.5 step (g)(5)-(6). Includes OIDs covered only
	 * by an authority-constrained anyPolicy, so this is not necessarily a subset
	 * of {@linkcode authorityConstrainedPolicies}.
	 */
	readonly userConstrainedPolicies: readonly ConstrainedPolicy[];
}

/**
 * Mutable state threaded through each step of the policy-validation walk.
 *
 * Created by {@linkcode createPolicyValidationState}, consumed by
 * {@linkcode evaluatePolicyChain}.
 */
export interface PolicyValidationState {
	/** Caller-requested acceptable policies, or `'any'`. */
	readonly initialPolicySet: readonly string[] | 'any';
	/** Remaining certificates before explicit-policy enforcement kicks in. */
	explicitPolicy: number;
	/** Remaining certificates before policy mappings are disallowed. */
	inhibitPolicyMapping: number;
	/** Remaining certificates before anyPolicy expansion stops. */
	inhibitAnyPolicy: number;
	/** The RFC 9618 policy graph; `null` when the graph has been emptied. */
	validPolicyGraph: PolicyGraph | null;
}

/** Discriminant codes for policy-validation failures. */
export type PolicyValidationFailureCode =
	| 'explicit_policy_required'
	| 'initial_policy_set_not_satisfied';

/** Diagnostic context for a policy-validation failure. */
export interface PolicyValidationFailureDetails {
	/** Description of the policies the caller expected. */
	readonly expected: string;
	/** Comma-joined OIDs (or `"<none>"`) that actually survived processing. */
	readonly actual: string;
}

/** A policy-validation failure with structured diagnostic details. */
export interface PolicyValidationFailure
	extends Micro509Error<PolicyValidationFailureCode, PolicyValidationFailureDetails> {}

/** Success with {@linkcode PolicyValidationOutcome}, or a {@linkcode PolicyValidationFailure}. */
export type PolicyValidationResult = Result<PolicyValidationOutcome, PolicyValidationFailure>;

/** One node in the RFC 9618 policy graph, keyed by `depth:policyOID`. */
export interface PolicyGraphNode {
	/** Graph depth (0 = root anyPolicy node). */
	depth: number;
	/** The policy OID this node represents at its depth. */
	validPolicy: string;
	/** Policy qualifiers inherited from the certificate that created this node. */
	qualifierSet?: readonly PolicyQualifierInfo[];
	/** OIDs this node expects to see in the next certificate's policies. */
	expectedPolicySet: Set<string>;
	/** Keys of parent nodes in the previous depth level. */
	parentKeys: Set<string>;
	/** Keys of child nodes in the next depth level. */
	childKeys: Set<string>;
}

/** The full RFC 9618 valid-policy graph, indexed by depth level. */
export interface PolicyGraph {
	/** Each index `i` holds the nodes at depth `i`, keyed by `"depth:oid"`. */
	nodesByDepth: Map<string, PolicyGraphNode>[];
}
