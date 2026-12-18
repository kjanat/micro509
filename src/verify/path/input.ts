/**
 * Resolve caller policy and name constraints before the validation walk.
 *
 * @module
 */

import { canonicalizeOid } from '#micro509/internal/asn1/asn1';
import { OIDS } from '#micro509/internal/asn1/oids';
import { domainToAscii } from '#micro509/internal/shared/idna';
import { detail, failure } from '#micro509/verify/errors';
import type { VerifyChainFailure } from '#micro509/verify/model';
import type {
	InitialNameConstraintsInput,
	NameConstraintValidationState,
} from '#micro509/verify/path/constraint-model';
import { createNameConstraintValidationState } from '#micro509/verify/path/constraints';
import { createPolicyValidationState } from '#micro509/verify/path/policy';
import type {
	PolicyValidationInput,
	PolicyValidationState,
} from '#micro509/verify/path/policy-model';
import type { GeneralSubtree } from '#micro509/x509/extensions/model';
import {
	normalizeLabelSeparators,
	parseSrvNameRestriction,
	parseUriNameConstraint,
} from '#micro509/x509/names/profile';

/** Mutable validation state accumulated during path walks. */
export interface ValidationState {
	readonly policy: PolicyValidationState;
	readonly nameConstraints: NameConstraintValidationState;
}

/** Optional nested policy and name-constraint inputs extracted from public input types. */
export interface NestedValidationInputs {
	readonly policy?: PolicyValidationInput;
	readonly nameConstraints?: InitialNameConstraintsInput;
}

/** Result of initializing validation state — may fail if constraints are unsupported. */
type ValidationStateResult =
	| {
			readonly ok: true;
			readonly value: ValidationState;
	  }
	| VerifyChainFailure;

/** Merges flat and nested policy fields, with nested taking precedence. */
function resolvePolicyValidationInput(
	input: NestedValidationInputs & PolicyValidationInput,
): PolicyValidationInput {
	const flatInitialPolicySet = normalizeInitialPolicySet(input.initialPolicySet);
	const nestedInitialPolicySet = normalizeInitialPolicySet(input.policy?.initialPolicySet);
	return {
		...(flatInitialPolicySet === undefined ? {} : { initialPolicySet: flatInitialPolicySet }),
		...(input.requireExplicitPolicy === undefined
			? {}
			: { requireExplicitPolicy: input.requireExplicitPolicy }),
		...(input.inhibitPolicyMapping === undefined
			? {}
			: { inhibitPolicyMapping: input.inhibitPolicyMapping }),
		...(input.inhibitAnyPolicy === undefined ? {} : { inhibitAnyPolicy: input.inhibitAnyPolicy }),
		...(nestedInitialPolicySet === undefined ? {} : { initialPolicySet: nestedInitialPolicySet }),
		...(input.policy?.requireExplicitPolicy === undefined
			? {}
			: { requireExplicitPolicy: input.policy.requireExplicitPolicy }),
		...(input.policy?.inhibitPolicyMapping === undefined
			? {}
			: { inhibitPolicyMapping: input.policy.inhibitPolicyMapping }),
		...(input.policy?.inhibitAnyPolicy === undefined
			? {}
			: { inhibitAnyPolicy: input.policy.inhibitAnyPolicy }),
	};
}

/** Merges flat and nested name-constraint fields, with nested taking precedence. */
function resolveInitialNameConstraintsInput(
	input: NestedValidationInputs & InitialNameConstraintsInput,
): InitialNameConstraintsInput {
	const maxNameConstraintChecks =
		input.nameConstraints?.maxNameConstraintChecks ?? input.maxNameConstraintChecks;
	return {
		...(maxNameConstraintChecks === undefined ? {} : { maxNameConstraintChecks }),
		...(input.permittedSubtrees === undefined
			? {}
			: { permittedSubtrees: input.permittedSubtrees }),
		...(input.excludedSubtrees === undefined ? {} : { excludedSubtrees: input.excludedSubtrees }),
		...(input.nameConstraints?.permittedSubtrees === undefined
			? {}
			: { permittedSubtrees: input.nameConstraints.permittedSubtrees }),
		...(input.nameConstraints?.excludedSubtrees === undefined
			? {}
			: { excludedSubtrees: input.nameConstraints.excludedSubtrees }),
	};
}

/** Extracts the resolved policy and name-constraint inputs for forwarding. */
export function copyValidationInputs(
	input: NestedValidationInputs & PolicyValidationInput & InitialNameConstraintsInput,
): NestedValidationInputs {
	const policy = resolvePolicyValidationInput(input);
	const nameConstraints = resolveInitialNameConstraintsInput(input);
	return {
		...(hasPolicyValidationInput(policy) ? { policy } : {}),
		...(hasInitialNameConstraintsInput(nameConstraints) ? { nameConstraints } : {}),
	};
}

/** Returns `true` if any policy validation field is defined. */
function hasPolicyValidationInput(input: PolicyValidationInput): boolean {
	return (
		input.initialPolicySet !== undefined ||
		input.requireExplicitPolicy !== undefined ||
		input.inhibitPolicyMapping !== undefined ||
		input.inhibitAnyPolicy !== undefined
	);
}

/** Returns `true` if any initial name constraint field is defined. */
function hasInitialNameConstraintsInput(input: InitialNameConstraintsInput): boolean {
	return (
		input.maxNameConstraintChecks !== undefined ||
		input.permittedSubtrees !== undefined ||
		input.excludedSubtrees !== undefined
	);
}

/** Initializes policy and name-constraint validation state for a chain walk. */
export function buildValidationState(
	input: NestedValidationInputs & PolicyValidationInput & InitialNameConstraintsInput,
	chainLength: number,
): ValidationStateResult {
	const policy = createPolicyValidationState(resolvePolicyValidationInput(input), chainLength);
	const initialNameConstraintsValidation = validateInitialNameConstraintsInput(
		resolveInitialNameConstraintsInput(input),
	);
	if (!initialNameConstraintsValidation.ok) {
		return initialNameConstraintsValidation;
	}
	const nameConstraints = createNameConstraintValidationState(
		initialNameConstraintsValidation.value,
	);
	return {
		ok: true,
		value: {
			policy,
			nameConstraints,
		},
	};
}

function normalizeInitialPolicySet(
	initialPolicySet: PolicyValidationInput['initialPolicySet'] | undefined,
): PolicyValidationInput['initialPolicySet'] {
	if (initialPolicySet === undefined) {
		return undefined;
	}
	if (initialPolicySet === 'any') {
		return initialPolicySet;
	}
	if (!Array.isArray(initialPolicySet)) {
		return [];
	}
	const canonical: string[] = [];
	for (const policyIdentifier of initialPolicySet) {
		if (typeof policyIdentifier !== 'string') {
			return [];
		}
		try {
			canonical.push(canonicalizeOid(policyIdentifier));
		} catch {
			return [];
		}
	}
	return canonical.includes(OIDS.anyPolicy) ? 'any' : canonical;
}

function validateInitialNameConstraintsInput(input: InitialNameConstraintsInput):
	| {
			readonly ok: true;
			readonly value: InitialNameConstraintsInput;
	  }
	| VerifyChainFailure {
	const permittedValidation = validateInitialNameConstraintSubtrees(
		input.permittedSubtrees,
		'permittedSubtrees',
	);
	if (!permittedValidation.ok) {
		return permittedValidation;
	}
	const excludedValidation = validateInitialNameConstraintSubtrees(
		input.excludedSubtrees,
		'excludedSubtrees',
	);
	if (!excludedValidation.ok) {
		return excludedValidation;
	}
	return {
		ok: true,
		value: {
			...(input.maxNameConstraintChecks === undefined
				? {}
				: { maxNameConstraintChecks: input.maxNameConstraintChecks }),
			...(permittedValidation.value === undefined
				? {}
				: { permittedSubtrees: permittedValidation.value }),
			...(excludedValidation.value === undefined
				? {}
				: { excludedSubtrees: excludedValidation.value }),
		},
	};
}

function validateInitialNameConstraintSubtrees(
	subtrees:
		| InitialNameConstraintsInput['permittedSubtrees']
		| InitialNameConstraintsInput['excludedSubtrees'],
	label: 'permittedSubtrees' | 'excludedSubtrees',
): { readonly ok: true; readonly value?: readonly GeneralSubtree[] } | VerifyChainFailure {
	if (subtrees === undefined) {
		return { ok: true };
	}
	if (!Array.isArray(subtrees)) {
		return invalidInitialNameConstraintsFailure(label);
	}
	const converted: GeneralSubtree[] = [];
	for (const subtree of subtrees) {
		const invalidForm = describeInvalidInitialNameConstraintForm(subtree);
		if (invalidForm !== undefined) {
			return invalidInitialNameConstraintsFailure(invalidForm);
		}
		const ascii = toAsciiInitialNameConstraint(subtree);
		if (ascii === undefined) {
			return invalidInitialNameConstraintsFailure(subtree.base.type);
		}
		converted.push(ascii);
	}
	return { ok: true, value: converted };
}

/**
 * RFC 9549 §1, RFC 9598 §6 and RFC 4985 §3: a DNS or mail domain constraint, or
 * the Name of a SRVName constraint, in A-labels.
 */
function toAsciiInitialNameConstraint(subtree: GeneralSubtree): GeneralSubtree | undefined {
	const { base } = subtree;
	if (base.type !== 'dns' && base.type !== 'email' && base.type !== 'srv') {
		return subtree;
	}
	const source = base.type === 'srv' ? normalizeLabelSeparators(base.value) : base.value;
	const prefix = unconvertedConstraintPrefix(base.type, source);
	const domain = source.slice(prefix.length);
	if (base.type !== 'srv' && domain.endsWith('.')) {
		return undefined;
	}
	const converted =
		base.type === 'srv' && domain.length === 0 ? undefined : domainToAscii(domain, 'lookup');
	if (converted !== undefined && !converted.ok) {
		return undefined;
	}
	const value = `${prefix}${converted?.value ?? ''}`;
	if (
		!/^[\x20-\x7e]*$/.test(value) ||
		(base.type === 'srv' && parseSrvNameRestriction(value) === undefined)
	) {
		return undefined;
	}
	return { ...subtree, base: { ...base, value } };
}

/** The leading `.` of a domain constraint, or the `_Service` label of a SRVName constraint with its dot. */
function unconvertedConstraintPrefix(type: 'dns' | 'email' | 'srv', value: string): string {
	if (type !== 'srv') {
		return value.startsWith('.') ? '.' : '';
	}
	if (!value.startsWith('_')) {
		return '';
	}
	const dot = value.indexOf('.');
	return dot < 0 ? value : value.slice(0, dot + 1);
}

function describeInvalidInitialNameConstraintForm(subtree: unknown): string | undefined {
	if (!isRecord(subtree)) {
		return 'invalid subtree';
	}
	const base = subtree.base;
	if (!isRecord(base) || typeof base.type !== 'string') {
		return 'invalid subtree';
	}
	switch (base.type) {
		case 'dns':
			return typeof base.value === 'string' ? undefined : base.type;
		case 'uri':
			return typeof base.value === 'string' && parseUriNameConstraint(base.value) !== undefined
				? undefined
				: base.type;
		case 'email':
			return typeof base.value === 'string' && !base.value.includes('@') ? undefined : base.type;
		case 'srv':
			return typeof base.value === 'string' && base.value.length > 0 ? undefined : base.type;
		case 'directoryName':
			return typeof base.derHex === 'string' ? undefined : base.type;
		case 'ip':
			return base.addressBytes instanceof Uint8Array && base.maskBytes instanceof Uint8Array
				? undefined
				: base.type;
		case 'otherName':
		case 'x400Address':
		case 'ediPartyName':
		case 'registeredID':
			return base.type;
		default:
			return base.type;
	}
}

function invalidInitialNameConstraintsFailure(actual: string): VerifyChainFailure {
	return failure(
		'unsupported_initial_name_constraints',
		'initial name constraints use unsupported or malformed forms',
		undefined,
		detail({ actual }),
	);
}

export function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null;
}
