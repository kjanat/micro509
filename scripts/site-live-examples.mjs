#!/usr/bin/env node
/**
 * Runs every SSR-rendered example from every built documentation version,
 * requiring non-empty output while simulating a content blocker.
 *
 * Run `site:build` first.
 *
 * @module
 */
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { findExamplePages } from './site-live-examples-helpers.mjs';
import { buildRoutes } from './site-live-server.mjs';
import { withGuardedPage, withPage, withSession } from './site-live-session.mjs';

/** @typedef {import('./site-live-session.mjs').GuardedPage} GuardedPage */
/** @typedef {{version: string, route: string}} Version */

/**
 * @typedef {{
 *   version: string,
 *   source: string,
 *   output: string,
 *   failed: boolean,
 *   why: string,
 *   ms: number,
 *   imported: string[]
 * }} Result
 */

const DIST =
	process.env.SITE_DIST === undefined
		? path.resolve(import.meta.dirname, '..', 'site/.vitepress/dist')
		: path.resolve(process.env.SITE_DIST);

/** @param {string[]} failures @param {number} errorCount @param {string} output */
function resultFailure(failures, errorCount, output) {
	if (failures.length > 0) return failures.join(', ');
	if (errorCount > 0) return 'the example errored';
	if (output === '') return 'the example printed nothing';
	return '';
}

/**
 * @param {import('playwright').Locator} blocks
 * @param {number} count
 * @param {number} expectedBlocks
 * @returns {Promise<string>}
 */
async function hydrationFailure(blocks, count, expectedBlocks) {
	if (count === 0) return 'SSR page contains LiveCode markup but no hydrated examples appeared';
	if (count !== expectedBlocks) {
		return `SSR rendered ${expectedBlocks} examples but the browser found ${count}; hydration did not preserve every block`;
	}
	for (let index = 0; index < count; index += 1) {
		if ((await blocks.nth(index).locator('.live-code-btn').count()) !== 1) {
			return `example ${index + 1} did not hydrate exactly one Run button`;
		}
	}
	return '';
}

/**
 * Run every LiveCode block on one page; a block that errors, prints nothing,
 * or never settles fails.
 *
 * @param {GuardedPage} session
 * @param {{route: string, expectedBlocks: number}} pageInfo
 * @returns {Promise<Result[]>}
 */
async function runAllBlocks({ page, failures, imported }, { route, expectedBlocks }) {
	/** @type {Result[]} */
	const results = [];

	await page.goto(route, { waitUntil: 'domcontentloaded' });
	await page.waitForFunction(() => {
		const app = document.querySelector('#app');
		return app !== null && '__vue_app__' in app;
	});

	const blocks = page.locator('.live-code');
	const count = await blocks.count();
	const hydration = await hydrationFailure(blocks, count, expectedBlocks);
	if (hydration !== '') {
		return [
			{ version: route, source: '', output: '', failed: true, why: hydration, ms: 0, imported },
		];
	}

	for (let index = 0; index < count; index += 1) {
		const label = `${route}#${index}`;
		const block = blocks.nth(index);
		const button = block.locator('.live-code-btn').first();
		const outputBlock = block.locator('.live-code-pre').first();

		let source = '';
		let output = '';
		let started;

		try {
			for (const details of await block.locator('xpath=ancestor::details').all()) {
				if ((await details.getAttribute('open')) === null) {
					await details.locator(':scope > summary').click();
				}
			}
			await block.scrollIntoViewIfNeeded();
			source = ((await block.locator('pre code').first().textContent()) ?? '').trim();

			started = performance.now();
			await button.click();
			await outputBlock.waitFor({ state: 'visible' });
			await page.waitForFunction(
				({ index: nth }) =>
					!document
						.querySelectorAll('.live-code')
						[nth]?.querySelector('.live-code-btn')
						?.textContent?.includes('Running'),
				{ index },
			);

			const ms = Math.round(performance.now() - started);
			output = ((await outputBlock.textContent()) ?? '').trim();

			const why = resultFailure(failures, await block.locator('.live-code-err').count(), output);

			results.push({ version: label, source, output, failed: why !== '', why, ms, imported });
		} catch (error) {
			results.push({
				version: label,
				source,
				output,
				failed: true,
				why: String(error).split('\n')[0] || 'threw',
				ms: started === undefined ? 0 : Math.round(performance.now() - started),
				imported,
			});
		}
	}

	await page.waitForLoadState('networkidle');
	if (failures.length > 0) {
		for (const result of results) {
			result.failed = true;
			result.why = failures.join(', ');
		}
	}

	return results;
}

/**
 * @param {string} text
 * @param {number} [head]
 * @param {number} [tail]
 */
function elide(text, head = 3, tail = 2) {
	const lines = text.split('\n');

	const visible =
		lines.length <= head + tail + 1
			? lines
			: [...lines.slice(0, head), `… ${lines.length - head - tail} more`, ...lines.slice(-tail)];

	return visible.map((line) => `    ${line}`).join('\n');
}

/**
 * @param {string[]} urls
 */
function hostsOf(urls) {
	return [...new Set(urls.map((url) => new URL(url).host))].join(', ');
}

/**
 * Switching to an immutable snapshot loads its own document and import map.
 * Exercise the real switcher and check that its example imports that release.
 *
 * @param {GuardedPage} session
 * @param {Version} target
 * @returns {Promise<Result>}
 */
async function runAfterVersionSwitch({ page, failures, imported }, { version, route }) {
	const label = `switch:${version}`;
	let source = '';
	let output = '';
	let started;

	try {
		await page.goto('/guide/getting-started', { waitUntil: 'networkidle' });
		await page.waitForFunction(() => {
			const app = document.querySelector('#app');
			return app !== null && '__vue_app__' in app;
		});

		await page.evaluate(() => {
			/** @type {Window & { __liveExamplesSpa?: boolean }} */ (window).__liveExamplesSpa = true;
		});
		await page.locator('.version-switcher').hover();
		await page.locator(`.vs-link[href="${route}"]`).click();
		await page.waitForURL(`**${route}`);
		await page.locator('.live-code').first().waitFor({ state: 'visible' });

		const survived = await page.evaluate(
			() =>
				/** @type {Window & { __liveExamplesSpa?: boolean }} */ (window).__liveExamplesSpa === true,
		);
		if (survived) {
			throw new Error('version switch did not load the snapshot document and its import map');
		}

		const block = page.locator('.live-code').first();
		const button = block.locator('.live-code-btn').first();
		const outputBlock = block.locator('.live-code-pre').first();

		await block.waitFor({ state: 'visible' });
		source = ((await block.locator('pre code').first().textContent()) ?? '').trim();

		started = performance.now();
		await button.click();
		await outputBlock.waitFor({ state: 'visible' });
		await page.waitForFunction(
			(selector) => !document.querySelector(selector)?.textContent?.includes('Running'),
			'.live-code .live-code-btn',
		);

		const ms = Math.round(performance.now() - started);
		output = ((await outputBlock.textContent()) ?? '').trim();

		const marker = `@${version.slice(1)}`;
		const misdirected = imported.filter((url) => !url.includes(marker));

		let why = '';
		if (misdirected.length > 0)
			why = `after switching to ${route}, the example imported ${misdirected.join(', ')}`;
		else if (imported.length === 0) why = 'the example imported nothing external';
		else why = resultFailure(failures, await block.locator('.live-code-err').count(), output);

		return {
			version: label,
			source,
			output,
			failed: why !== '',
			why,
			ms,
			imported,
		};
	} catch (error) {
		return {
			version: label,
			source,
			output,
			failed: true,
			why: String(error).split('\n')[0] || 'threw',
			ms: started === undefined ? 0 : Math.round(performance.now() - started),
			imported,
		};
	}
}

/** Prove the browser route actually aborts and reports a matching module request.
 * @param {GuardedPage} session
 */
async function verifyBlockerInterception({ page, baseUrl, failures }) {
	await page.goto(baseUrl, { waitUntil: 'networkidle' });
	const blockedUrl = `${baseUrl}/fingerprint.js`;
	const failed = page.waitForEvent('requestfailed', {
		predicate: (request) => request.url() === blockedUrl,
		timeout: 10_000,
	});
	await assert.rejects(page.addScriptTag({ url: blockedUrl, type: 'module' }));
	const request = await failed;
	assert.match(request.failure()?.errorText ?? '', /ERR_BLOCKED_BY_CLIENT/);
	assert.ok(
		failures.some((failure) => failure.includes(`${blockedUrl} (matches /fingerprint.js^`)),
	);
	console.log('[live-examples] content-blocker interception verified');
}

/** Exercise generated symbol links and the serialized client-side search callback.
 * @param {import('playwright').Page} page
 * @param {string} prefix
 */
async function verifyApiNavigation(page, prefix) {
	/** @type {string[]} */
	const errors = [];
	page.on('pageerror', (error) => errors.push(error.message));
	await page.goto(`${prefix}api/x509`, { waitUntil: 'networkidle' });
	await page.locator(`.vp-doc a[href="${prefix}api/type/SubjectAltName"]`).first().click();
	await page.waitForURL(`**${prefix}api/type/SubjectAltName`);
	await page.locator('.vp-doc h1').filter({ hasText: 'SubjectAltName' }).waitFor();
	await page.locator('.VPNavBarSearch button').click();
	await page.locator('.VPLocalSearchBox input').fill('createCertificate');
	const result = page.locator('.VPLocalSearchBox .result').first();
	await result.waitFor({ state: 'visible' });
	const href = await result.getAttribute('href');
	assert.ok(href?.startsWith(prefix), `search result escaped ${prefix}: ${href}`);
	assert.deepEqual(errors, []);
	console.log(`[live-examples] symbol navigation and search verified at ${prefix}`);
}

/**
 * @param {Result[]} results
 * @param {string} baseUrl
 */
function printSuccessfulOutputs(results, baseUrl) {
	/** @type {Map<string, Result[]>} */
	const bySource = new Map();

	for (const result of results) {
		if (result.failed) continue;

		const group = bySource.get(result.source) ?? [];
		group.push(result);
		bySource.set(result.source, group);
	}

	for (const [source, group] of bySource) {
		console.log(`\n${'─'.repeat(78)}`);
		console.log(`\nthe example published by ${group.map(({ version }) => version).join(', ')}:\n`);
		console.log(source.replace(/^/gm, '    '));
		console.log(`\n  what each version printed in the browser:\n`);

		for (const result of group) {
			const hosts = hostsOf(result.imported) || new URL(baseUrl).host;

			console.log(`  ${result.version} — ${hosts}, ${result.ms} ms`);
			console.log(elide(result.output));
			console.log('');
		}
	}

	console.log('─'.repeat(78));
}

async function main() {
	if (!existsSync(DIST)) {
		throw new Error(`[live-examples] no built site at ${DIST} — run \`run site:build\` first`);
	}

	const routes = buildRoutes(DIST);
	const pages = findExamplePages(routes, (file) => readFileSync(file, 'utf8'));
	if (pages.length === 0)
		throw new Error('[live-examples] the built site contains no SSR LiveCode examples');

	/** @type {Result[]} */
	const results = [];

	/** @param {Result} result */
	function report(result) {
		results.push(result);

		const requests = result.imported.length;
		const hosts = hostsOf(result.imported) || '(none)';

		console.log(
			`  ${result.failed ? 'FAIL' : ' ok '} ${result.version.padEnd(10)} ` +
				`${String(result.ms).padStart(5)}ms  ` +
				`${requests} external request${requests === 1 ? '' : 's'} to ${hosts}`,
		);
	}

	const baseUrl = await withSession(routes, async (session) => {
		await withGuardedPage(session, verifyBlockerInterception);
		const prefix = ['/next/', '/'].find((base) => routes.has(`${base}api/x509`));
		if (prefix !== undefined) await withPage(session, (page) => verifyApiNavigation(page, prefix));
		for (const pageInfo of pages) {
			const runs = await withGuardedPage(
				session,
				(page) => runAllBlocks(page, pageInfo),
				pageInfo.route,
			);
			for (const result of runs) report(result);
		}

		const navigable = pages.find(
			({ version, route }) => /^v\d/.test(version) && route.endsWith('/guide/getting-started'),
		);
		if (navigable !== undefined && routes.has('/guide/getting-started')) {
			const switched = await withGuardedPage(
				session,
				(page) => runAfterVersionSwitch(page, navigable),
				`switch:${navigable.version}`,
			);
			report(switched);
		}

		const count = results.length;
		const label = count === 1 ? 'example run' : 'example runs';
		console.log(`\n[live-examples] ${count} ${label}:\n`);
	});

	printSuccessfulOutputs(
		results.filter(
			({ version }) =>
				version.startsWith('switch:') || version.endsWith('/guide/getting-started#0'),
		),
		baseUrl,
	);

	const failures = results.filter(({ failed }) => failed);

	if (failures.length > 0) {
		console.error(`\n[live-examples] ${failures.length} of ${results.length} failed:`);

		for (const result of failures) {
			console.error(`\n  ${result.version} — ${result.why}`);
			console.error((result.output || '(no output)').replace(/^/gm, '    '));
		}

		process.exitCode = 1;
		return;
	}

	const count = results.length;
	const label = count === 1 ? 'example' : 'examples';
	console.log(`\n[live-examples] ${count} ${label} passed across all built pages`);
}

main().catch((error) => {
	console.error(error instanceof Error ? error.message : error);
	process.exitCode = 1;
});
