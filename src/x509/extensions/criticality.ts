/** Criticality policies for the certificate and CSR extension registry. @module */

/**
 * Criticality rules from RFC 5280 §§4.2.1–4.2.2 and RFC 9608 §2. A
 * configurable entry specifies the default for typed input. A custom-only
 * entry takes its critical flag from the raw extension.
 * A certificate profile can further constrain a configurable field.
 */
export const EXTENSION_CRITICALITY = {
	basicConstraints: { kind: 'configurable', default: true },
	keyUsage: { kind: 'configurable', default: true },
	extendedKeyUsage: { kind: 'configurable', default: false },
	subjectAltNames: { kind: 'configurable', default: false },
	issuerAltNames: { kind: 'configurable', default: false, customOnly: true },
	nameConstraints: { kind: 'required' },
	certificatePolicies: { kind: 'configurable', default: false },
	policyMappings: { kind: 'configurable', default: true },
	policyConstraints: { kind: 'required' },
	inhibitAnyPolicy: { kind: 'required' },
	authorityInfoAccess: { kind: 'forbidden' },
	crlDistributionPoints: { kind: 'configurable', default: false },
	noRevAvail: { kind: 'forbidden' },
	subjectKeyIdentifier: { kind: 'forbidden' },
	authorityKeyIdentifier: { kind: 'forbidden' },
} as const;
for (const policy of Object.values(EXTENSION_CRITICALITY)) Object.freeze(policy);
Object.freeze(EXTENSION_CRITICALITY);
