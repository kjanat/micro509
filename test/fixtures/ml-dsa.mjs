/** Published test keys and signatures from the vendored RFC 9964 Appendix A.1. @module */

import { readFileSync } from 'node:fs';

const ranges = /** @type {const} */ ([
	['ML-DSA-44', 628, 821],
	['ML-DSA-65', 825, 1089],
	['ML-DSA-87', 1093, 1448],
]);

/**
 * The host reads the examples once, including for runtimes without filesystem access.
 * Appendix A.1 wraps JSON strings onto continuation lines for publication.
 * @param {string | URL} [path]
 */
export function readMlDsaExamples(path = new URL('../../docs/rfc/rfc9964.txt', import.meta.url)) {
	const lines = readFileSync(path, 'utf8').split('\n');
	return ranges.map(([algorithm, first, last]) => ({
		algorithm,
		first,
		last,
		text: lines
			.slice(first - 1, last)
			.map((line) => line.trim())
			.join(''),
	}));
}
