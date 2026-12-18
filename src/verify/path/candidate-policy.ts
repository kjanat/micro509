/** Application restrictions on anchored candidates, distinct from certificate policy OIDs. */
import type { TrustAnchor } from '#micro509/verify/anchors';
import { failure } from '#micro509/verify/errors';
import type { CandidatePathPolicy, VerifyChainFailure } from '#micro509/verify/model';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';

/** The supplied chain has at least one certificate, even under a bare anchor. */
export async function checkCandidatePolicy(
	policy: CandidatePathPolicy,
	chain: readonly ParsedCertificate[],
	at: Date,
	trustAnchor?: TrustAnchor,
): Promise<VerifyChainFailure | undefined> {
	const leaf = chain[0];
	const root = chain[chain.length - 1];
	if (leaf === undefined || root === undefined) throw new Error('Empty candidate path');
	const accepted = await policy(
		{
			chain,
			leaf,
			root,
			...(trustAnchor === undefined
				? { anchorCertificateInChain: true }
				: { anchorCertificateInChain: false, trustAnchor }),
		},
		new Date(at),
	);
	return accepted === true
		? undefined
		: failure('path_policy_rejected', 'Application policy rejected the candidate path');
}
