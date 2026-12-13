/** Pure release and channel selection shared by the renderer and the build driver. */

/** @typedef {'latest' | 'archive' | 'next'} PublishedChannel */
/** @typedef {PublishedChannel | 'preview'} DocsChannel */
/** A release target can select an extracted source tree for historical rebuilds.
 * @typedef {Readonly<{channel: DocsChannel, version?: string, sourceRoot?: string}>} DocsTarget
 */

const HISTORICAL_TAG = /^v(\d+)\.(\d+)\.(\d+)$/;
const RELEASE_TAG = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?$/;

/** @param {unknown} tag @returns {tag is string} */
export function isReleaseTag(tag) {
	return typeof tag === 'string' && RELEASE_TAG.test(tag);
}

/** @param {unknown} tag @returns {tag is string} */
export function isStableTag(tag) {
	return isReleaseTag(tag) && !tag.includes('-');
}

/** Historical paths allow numeric components with leading zeroes. Newly published versions must be canonical.
 * @param {unknown} tag @returns {tag is string}
 */
export function isHistoricalTag(tag) {
	return typeof tag === 'string' && HISTORICAL_TAG.test(tag);
}

/** @param {unknown} channel @returns {channel is 'archive' | 'latest'} */
export function isReleaseChannel(channel) {
	return channel === 'archive' || channel === 'latest';
}

/** @param {unknown} channel @returns {channel is PublishedChannel} */
export function isPublishedChannel(channel) {
	return channel === 'next' || isReleaseChannel(channel);
}

/** Ordinary builds render one tree. Historical rebuilds are explicit.
 * @param {string} [channel] @returns {DocsChannel | 'all'}
 */
export function docsChannel(channel = 'preview') {
	if (channel === 'all' || channel === 'preview' || isPublishedChannel(channel)) return channel;
	throw new Error(`Unknown DOCS_CHANNEL: ${channel}`);
}

/** @param {DocsChannel} channel @param {string} tag */
export function versionPrefix(channel, tag) {
	if (channel === 'next') return 'next/';
	if (channel === 'archive') return `${tag}/`;
	return '';
}

/** @param {DocsTarget} target @param {string} packageVersion @param {string} devLabel */
export function targetTagOf(target, packageVersion, devLabel) {
	if (!isReleaseChannel(target.channel)) {
		if (target.sourceRoot !== undefined)
			throw new Error('[versions] sourceRoot is only valid for release targets');
		if (target.version !== undefined)
			throw new Error(`[versions] target ${target.channel} does not accept a version`);
		return devLabel;
	}
	const expected = `v${packageVersion}`;
	const tag = target.version ?? expected;
	if (!isReleaseTag(tag)) throw new Error(`[versions] invalid target version: ${tag}`);
	if (tag !== expected)
		throw new Error(
			`[versions] target version ${tag} does not match package version ${packageVersion}`,
		);
	return tag;
}

/** @param {unknown} value @returns {value is Record<string, unknown>} */
export function isRecord(value) {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Published stable releases, newest first.
 * @param {unknown} packument
 * @param {'bootstrap' | 'history'} [mode]
 * @returns {string[]}
 */
export function stableVersions(packument, mode = 'bootstrap') {
	if (!isRecord(packument) || !isRecord(packument.versions))
		throw new Error('npm packument has no versions map');
	const accepts = mode === 'history' ? isHistoricalTag : isStableTag;
	return Object.keys(packument.versions)
		.filter((version) => accepts(`v${version}`))
		.sort((left, right) => compareVersionTags(`v${right}`, `v${left}`));
}

/**
 * The full-history renderer puts the highest stable release first, at the root.
 * Bootstrap builds archives first and publishes npm's latest dist-tag last.
 * @param {unknown} packument
 * @param {'history' | 'bootstrap'} mode
 * @returns {readonly {readonly version: string, readonly channel: 'archive' | 'latest'}[]}
 */
export function selectReleases(packument, mode) {
	const versions = stableVersions(packument, mode);
	if (mode === 'history')
		return versions.map((version, index) => ({
			version,
			channel: index === 0 ? 'latest' : 'archive',
		}));
	const latest =
		isRecord(packument) && isRecord(packument['dist-tags'])
			? packument['dist-tags'].latest
			: undefined;
	if (typeof latest !== 'string' || !versions.includes(latest))
		throw new Error('npm latest dist-tag is not a stable published version');
	const ordered = [...versions.filter((version) => version !== latest), latest];
	return ordered.map((version) => ({
		version,
		channel: version === latest ? 'latest' : 'archive',
	}));
}

/** @typedef {{major: number, minor: number, patch: number, prerelease: readonly string[]}} ParsedVersion */

/** @param {string} tag @returns {ParsedVersion | undefined} */
function parseVersionTag(tag) {
	const match = tag.match(RELEASE_TAG) ?? tag.match(HISTORICAL_TAG);
	if (match === null) return undefined;
	return {
		major: Number(match[1]),
		minor: Number(match[2]),
		patch: Number(match[3]),
		prerelease: match[4]?.split('.') ?? [],
	};
}

/** @param {string} left @param {string} right */
export function compareVersionTags(left, right) {
	const leftVersion = parseVersionTag(left);
	const rightVersion = parseVersionTag(right);
	if (leftVersion === undefined || rightVersion === undefined) return left.localeCompare(right);
	if (leftVersion.major !== rightVersion.major) return leftVersion.major - rightVersion.major;
	if (leftVersion.minor !== rightVersion.minor) return leftVersion.minor - rightVersion.minor;
	if (leftVersion.patch !== rightVersion.patch) return leftVersion.patch - rightVersion.patch;
	return comparePrerelease(leftVersion.prerelease, rightVersion.prerelease);
}

/** @param {readonly string[]} left @param {readonly string[]} right */
function comparePrerelease(left, right) {
	if (left.length === 0 || right.length === 0)
		return Number(right.length > 0) - Number(left.length > 0);
	for (let index = 0; index < Math.max(left.length, right.length); index += 1) {
		const leftPart = left[index];
		const rightPart = right[index];
		if (leftPart === undefined || rightPart === undefined)
			return Number(leftPart !== undefined) - Number(rightPart !== undefined);
		const result = compareIdentifiers(leftPart, rightPart);
		if (result !== 0) return result;
	}
	return 0;
}

/** @param {string} left @param {string} right */
function compareIdentifiers(left, right) {
	if (left === right) return 0;
	const leftNumber = /^\d+$/.test(left) ? Number(left) : undefined;
	const rightNumber = /^\d+$/.test(right) ? Number(right) : undefined;
	if (leftNumber !== undefined && rightNumber !== undefined) return leftNumber - rightNumber;
	if (leftNumber !== undefined) return -1;
	if (rightNumber !== undefined) return 1;
	return left.localeCompare(right);
}
