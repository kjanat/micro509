import type { CatalogSections, DocsChannel } from '@micro509/vitepress-versioned-docs/catalog';
import {
	isCatalogEnvelope,
	isNavigationEntry,
	releaseKey,
	versionKey,
} from '@micro509/vitepress-versioned-docs/catalog';

export { versionKey } from '@micro509/vitepress-versioned-docs/catalog';

export interface VersionEntry {
	readonly label: string;
	readonly prefix: string;
	/** Set for versions hosted outside this app, such as production links in a PR preview. */
	readonly origin?: string;
	readonly labelUrl?: string;
	readonly channel?: DocsChannel;
	readonly tag?: string;
	readonly sections?: CatalogSections;
}

function navigationSections(sections: CatalogSections): CatalogSections {
	return Object.fromEntries(
		Object.entries(sections).map(([section, pages]) => [
			section,
			pages.map(({ slug }) => ({ slug })),
		]),
	);
}

/** Only trust the caller for the origin and keep the page slugs needed for navigation. */
export function parseCatalog(value: unknown, origin?: string): readonly VersionEntry[] | undefined {
	if (!isCatalogEnvelope(value)) return undefined;
	const entries: VersionEntry[] = [];
	for (const item of value.versions) {
		if (!isNavigationEntry(item)) return undefined;
		const { label, tag, channel, base, releaseUrl, sections } = item;
		entries.push({
			label,
			prefix: base.slice(1),
			channel,
			tag,
			...(origin === undefined ? {} : { origin }),
			...(releaseUrl === null ? {} : { labelUrl: releaseUrl }),
			...(sections === undefined ? {} : { sections: navigationSections(sections) }),
		});
	}
	return entries;
}

/** External destinations never determine which local documentation page is being read. */
export function versionForPath(
	versions: readonly VersionEntry[],
	path: string,
): VersionEntry | undefined {
	return [...versions]
		.filter((entry) => entry.origin === undefined)
		.sort((a, b) => b.prefix.length - a.prefix.length)
		.find((entry) => path.startsWith(`/${entry.prefix}`));
}

/** This build, the unreleased tree, the latest release, then the archives. */
const CHANNEL_ORDER = {
	preview: 0,
	next: 1,
	latest: 2,
	archive: 3,
} as const satisfies Record<NonNullable<VersionEntry['channel']>, number>;

function channelRank(entry: VersionEntry): number {
	return CHANNEL_ORDER[entry.channel ?? 'archive'];
}

/**
 * What the switcher lists, in reading order. The catalog is an inventory of
 * published bases, so it carries a release twice: once at the evergreen root
 * and once at its immutable archive. List that release once — at the copy the
 * reader is on, otherwise at the root — and keep the `latest` marker whichever
 * copy survives. Archives hold their catalog order, which is newest first.
 */
export function displayVersions(
	versions: readonly VersionEntry[],
	current?: VersionEntry,
): readonly VersionEntry[] {
	const currentKey = current === undefined ? undefined : versionKey(current);
	const slots = new Map<string, number>();
	const listed: VersionEntry[] = [];
	for (const entry of versions) {
		const release = releaseKey(entry);
		const slot = release === undefined ? undefined : slots.get(release);
		if (slot === undefined) {
			if (release !== undefined) slots.set(release, listed.length);
			listed.push(entry);
			continue;
		}
		const seen = listed[slot];
		if (seen === undefined) continue;
		const keepSeen =
			versionKey(seen) === currentKey ||
			(versionKey(entry) !== currentKey && entry.channel !== 'latest');
		const kept = keepSeen ? seen : entry;
		listed[slot] =
			seen.channel === 'latest' || entry.channel === 'latest'
				? { ...kept, channel: 'latest' }
				: kept;
	}
	return listed.sort((left, right) => channelRank(left) - channelRank(right));
}

export function mergeVersions(
	catalog: readonly VersionEntry[],
	embedded: readonly VersionEntry[],
): readonly VersionEntry[] {
	const byKey = new Map(catalog.map((entry) => [versionKey(entry), entry]));
	const localOnly: VersionEntry[] = [];
	for (const local of embedded) {
		const key = versionKey(local);
		const catalogEntry = byKey.get(key);
		if (catalogEntry === undefined) {
			byKey.set(key, local);
			localOnly.push(local);
		} else if (catalogEntry.tag !== local.tag) {
			// A local preview at this app's base may not appear in the release catalog.
			byKey.set(key, {
				...catalogEntry,
				label: local.label,
				...(local.labelUrl === undefined ? {} : { labelUrl: local.labelUrl }),
			});
		} else if (local.labelUrl !== undefined) {
			byKey.set(key, { ...catalogEntry, labelUrl: local.labelUrl });
		}
	}
	return [...localOnly, ...catalog.map((entry) => byKey.get(versionKey(entry)) ?? entry)];
}

export function hrefFor(entry: VersionEntry, page: string, suffix = ''): string {
	const base = `${entry.origin ?? ''}/${entry.prefix}`;
	if (entry.sections === undefined || page === '') return `${base}${page}${suffix}`;
	const [section, ...tail] = page.split('/');
	const slug = tail.join('/') || 'index';
	const pages = entry.sections[section];
	if (pages?.some((candidate) => candidate.slug === slug)) return `${base}${page}${suffix}`;

	const fallback =
		pages?.find((candidate) => candidate.slug === 'index') ??
		(section === 'guide'
			? pages?.find((candidate) => candidate.slug === 'getting-started')
			: undefined) ??
		pages?.[0];
	const query = suffix.split('#', 1)[0] ?? '';
	if (fallback === undefined) return `${base}${query}`;
	if (fallback.slug === 'index') return `${base}${section}/${query}`;
	return `${base}${section}/${fallback.slug}${query}`;
}
