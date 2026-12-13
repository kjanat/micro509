/**
 * The versions.json contract. Keep this module usable by a browser and by the
 * deployment job, which has the checkout but no installed workspace packages.
 */
import {
	isHistoricalTag,
	isPublishedChannel,
	isRecord,
	isReleaseChannel,
	isReleaseTag,
	versionPrefix,
} from './releases.mjs';

/** @typedef {import('./releases.mjs').DocsChannel} DocsChannel */
/** @typedef {import('./releases.mjs').PublishedChannel} PublishedChannel */
/** @typedef {Readonly<Record<string, readonly {readonly slug: string}[]>>} CatalogSections */
/**
 * @typedef {Readonly<{
 *   base: string,
 *   tag: string,
 *   channel: DocsChannel,
 *   label: string,
 *   releasedAt?: unknown,
 *   releaseUrl: string | null,
 *   sections?: Readonly<Record<string, unknown>>
 * }>} CatalogRecord
 */
/** @typedef {CatalogRecord & {readonly sections?: CatalogSections}} NavigationEntry */
/** @typedef {NavigationEntry & {readonly releasedAt: string | null}} VersionEntry */
/** @typedef {CatalogRecord & {readonly releasedAt: string | null, readonly channel: PublishedChannel}} PublishedEntry */
/** @typedef {{schemaVersion: typeof SCHEMA_VERSION, versions: PublishedEntry[], [key: string]: unknown}} PublishedCatalog */

export const SCHEMA_VERSION = 3;
const TREE_TAG = /^[A-Za-z0-9][A-Za-z0-9._#-]*$/;

/** @param {unknown} value @returns {value is {schemaVersion: typeof SCHEMA_VERSION, versions: unknown[]}} */
export function isCatalogEnvelope(value) {
	return isRecord(value) && value.schemaVersion === SCHEMA_VERSION && Array.isArray(value.versions);
}

/**
 * Deployment checks read the list of served paths, including older entries
 * without full navigation metadata. The renderer and publisher need more fields.
 * @param {unknown} entry
 */
export function deploymentRoute(entry) {
	if (!isRecord(entry) || typeof entry.base !== 'string')
		throw new Error('Invalid docs catalog entry');
	const { base, channel, tag } = entry;
	if (
		base !== '/' &&
		base !== '/next/' &&
		!(base.startsWith('/') && base.endsWith('/') && isHistoricalTag(base.slice(1, -1)))
	) {
		throw new Error('Invalid docs catalog base');
	}
	return {
		base,
		latestTag: channel === 'latest' && base === '/' && isHistoricalTag(tag) ? tag : undefined,
	};
}

/** @param {CatalogRecord} value */
function isCatalogRoute({ base, channel, tag }) {
	if (base !== `/${versionPrefix(channel, tag)}`) return false;
	if (isReleaseChannel(channel)) return isReleaseTag(tag);
	return TREE_TAG.test(tag) || (channel === 'preview' && /^#[1-9]\d*$/.test(tag));
}

/** @param {unknown} value @returns {value is CatalogRecord} */
function isCatalogRecord(value) {
	return (
		isRecord(value) &&
		typeof value.base === 'string' &&
		(value.channel === 'preview' || isPublishedChannel(value.channel)) &&
		typeof value.tag === 'string' &&
		typeof value.label === 'string' &&
		(value.releaseUrl === null || typeof value.releaseUrl === 'string') &&
		(value.sections === undefined || isRecord(value.sections))
	);
}

/** Navigation needs valid page inventories but does not consume release dates.
 * @param {unknown} value @returns {value is NavigationEntry}
 */
export function isNavigationEntry(value) {
	if (!isCatalogRecord(value) || !isCatalogRoute(value)) return false;
	for (const pages of Object.values(value.sections ?? {})) {
		if (!Array.isArray(pages)) return false;
		for (const page of pages) {
			if (!isRecord(page) || typeof page.slug !== 'string') return false;
		}
	}
	return true;
}

/** Preserve section metadata verbatim while requiring release dates and one entry per base.
 * @param {unknown} value @param {string} description @returns {PublishedCatalog}
 */
export function publishedCatalog(value, description) {
	if (!isCatalogEnvelope(value))
		throw new Error(`${description} versions.json must use schemaVersion ${SCHEMA_VERSION}`);
	/** @type {PublishedEntry[]} */
	const versions = [];
	const seen = new Set();
	for (const entry of value.versions) {
		if (
			!isCatalogRecord(entry) ||
			!isPublishedChannel(entry.channel) ||
			(entry.releasedAt !== null && typeof entry.releasedAt !== 'string')
		)
			throw new Error(`${description} versions.json has an invalid entry`);
		const { base } = entry;
		if (!isCatalogRoute(entry))
			throw new Error(`${description} versions.json has an unsafe version entry: ${base}`);
		if (seen.has(base)) throw new Error(`${description} versions.json repeats base ${base}`);
		seen.add(base);
		versions.push({
			label: entry.label,
			tag: entry.tag,
			channel: entry.channel,
			base,
			releasedAt: entry.releasedAt,
			releaseUrl: entry.releaseUrl,
			...(entry.sections === undefined ? {} : { sections: entry.sections }),
		});
	}
	return { ...value, versions };
}

/** A preview and production can both serve `/` on different origins.
 * @param {{readonly origin?: string, readonly channel?: DocsChannel, readonly prefix: string}} entry
 */
export function versionKey(entry) {
	return `${entry.origin ?? ''}|${entry.channel === 'preview' ? 'preview|' : ''}${entry.prefix}`;
}

/** The root and an immutable archive can serve the same release.
 * @param {{readonly origin?: string, readonly channel?: DocsChannel, readonly tag?: string}} entry
 */
export function releaseKey(entry) {
	if (entry.tag === undefined || !isReleaseChannel(entry.channel)) return undefined;
	return `${entry.origin ?? ''}|${entry.tag}`;
}
