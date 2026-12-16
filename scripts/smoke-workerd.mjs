#!/usr/bin/env node

/**
 * Cloudflare Workers smoke test: runs scripts/smoke-worker.mjs in a local workerd via wrangler's test harness.
 * ```sh
 * node scripts/smoke-workerd.mjs
 * ```
 */
import { createTestHarness } from 'wrangler';
import { readMlDsaExamples } from '../test/fixtures/ml-dsa.mjs';

// Keep the default runtime as a control. The opt-in run must exercise
// native ML-DSA for all three RFC 9964 parameter sets.
for (const modern of [false, true]) {
	const mode = modern ? 'webcrypto_modern_algorithms' : 'default';
	const server = createTestHarness({
		workers: [
			{
				config: {
					name: 'micro509-smoke',
					vars: { ML_DSA_EXAMPLES: readMlDsaExamples() },
					main: `${import.meta.dirname}/smoke-worker.mjs`,
					compatibility_date: '2026-06-29',
					compatibility_flags: modern ? [mode] : [],
				},
			},
		],
	});

	try {
		await server.listen();
		const response = await server.fetch('/');
		const body = await response.text();
		if (response.status !== 200 || (modern && body.includes('=unsupported'))) {
			throw new Error(`workerd ${mode} smoke failed (${response.status}): ${body}`);
		}
		console.log(`${body} (workerd, ${mode})`);
	} finally {
		await server.close();
	}
}
