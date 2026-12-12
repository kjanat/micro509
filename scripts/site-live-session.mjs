import { chromium } from 'playwright';
import { matchBlockedRequest } from './site-content-blocker.mjs';
import { closeServer, startServer } from './site-live-server.mjs';

/** @typedef {{ browser: import('playwright').Browser, baseUrl: string }} BrowserSession */
/** @typedef {{ page: import('playwright').Page, baseUrl: string, failures: string[], imported: string[] }} GuardedPage */

const EXAMPLE_TIMEOUT_MS = 60_000;

/**
 * Capture requests that violate browser expectations for every page mode.
 * Matching blocker requests are aborted so the actual example exercises that
 * condition; all requested URLs are checked before execution and on completion.
 *
 * @param {import('playwright').Page} page
 * @param {string} baseUrl
 */
async function installNetworkGuard(page, baseUrl) {
	/** @type {string[]} */
	const failures = [];
	/** @type {string[]} */
	const imported = [];
	page.on('request', (request) => {
		const url = request.url();
		const parsed = new URL(url);
		if (/^https?:$/.test(parsed.protocol) && parsed.origin !== baseUrl) imported.push(url);
		const documentUrl = requestDocumentUrl(request, page, baseUrl);
		const rule = matchBlockedRequest(url, documentUrl, request.resourceType());
		if (rule !== undefined) failures.push(`${url} (matches ${rule})`);
	});
	page.on('requestfailed', (request) => {
		failures.push(
			`${request.url()} (request failed: ${request.failure()?.errorText ?? 'unknown'})`,
		);
	});
	page.on('response', (response) => {
		if (response.status() >= 400) failures.push(`${response.url()} (HTTP ${response.status()})`);
	});
	await page.route('**/*', async (intercepted) => {
		const url = intercepted.request().url();
		const request = intercepted.request();
		const documentUrl = requestDocumentUrl(request, page, baseUrl);
		if (matchBlockedRequest(url, documentUrl, request.resourceType()) !== undefined) {
			await intercepted.abort('blockedbyclient');
		} else {
			await intercepted.continue();
		}
	});

	return { failures, imported };
}

/**
 * @param {import('playwright').Request} request
 * @param {import('playwright').Page} page
 * @param {string} fallback
 */
function requestDocumentUrl(request, page, fallback) {
	if (request.isNavigationRequest()) return request.url();
	try {
		return request.frame().url() || page.url() || fallback;
	} catch {
		return page.url() || fallback;
	}
}

/** Each check gets an isolated page, even if the preceding check failed.
 * @template T
 * @param {BrowserSession} session
 * @param {(page: import('playwright').Page) => Promise<T>} check
 * @param {import('playwright').BrowserContextOptions} [options]
 * @param {string} [label]
 */
export async function withPage({ browser, baseUrl }, check, options, label) {
	const context = await browser.newContext({ baseURL: baseUrl, ...options });
	try {
		return await check(await context.newPage());
	} finally {
		await context.close().catch((error) => {
			if (label === undefined) throw error;
			console.warn(`[live-examples] ${label}: failed to close context: ${error}`);
		});
	}
}

/** The blocker probe and runnable examples must use the same interception rules.
 * @template T
 * @param {BrowserSession} session
 * @param {(page: GuardedPage) => Promise<T>} check
 * @param {string} [example]
 */
export function withGuardedPage(session, check, example) {
	return withPage(
		session,
		async (page) => {
			if (example !== undefined) {
				page.setDefaultTimeout(EXAMPLE_TIMEOUT_MS);
				page.setDefaultNavigationTimeout(EXAMPLE_TIMEOUT_MS);
			}
			const { baseUrl } = session;
			const { failures, imported } = await installNetworkGuard(page, baseUrl);
			return check({ page, baseUrl, failures, imported });
		},
		{ serviceWorkers: 'block' },
		example,
	);
}

/**
 * @param {import('playwright').Browser} browser
 * @param {import('node:http').Server} server
 */
function createTeardown(browser, server) {
	/** @type {Promise<void> | undefined} */
	let pending;

	return () =>
		(pending ??= (async () => {
			await browser.close().catch((error) => {
				console.warn(`[live-examples] failed to close browser: ${error}`);
			});

			await closeServer(server).catch((error) => {
				console.warn(`[live-examples] failed to close server: ${error}`);
			});
		})());
}

/** @param {Map<string, string>} routes @param {(session: BrowserSession) => Promise<void>} run */
export async function withSession(routes, run) {
	const { server, baseUrl } = await startServer(routes);

	let browser;

	try {
		browser = await chromium.launch();
	} catch (error) {
		await closeServer(server);
		throw error;
	}

	const teardown = createTeardown(browser, server);
	/** @type {Map<NodeJS.Signals, () => void>} */
	const signalHandlers = new Map();

	/** @type {Array<[NodeJS.Signals, number]>} */
	const signals = [
		['SIGINT', 130],
		['SIGTERM', 143],
	];

	for (const [signal, exitCode] of signals) {
		const handler = () => {
			console.log(`\n[live-examples] ${signal} — shutting down`);
			void teardown().finally(() => process.exit(exitCode));
		};

		signalHandlers.set(signal, handler);
		process.once(signal, handler);
	}

	try {
		await run({ browser, baseUrl });
		return baseUrl;
	} finally {
		for (const [signal, handler] of signalHandlers) {
			process.off(signal, handler);
		}

		await teardown();
	}
}
