import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { selectReleases } from '../packages/vitepress-versioned-docs/src/releases.mjs';
import { extractSourceTag, parseArgs, stableVersions } from './docs-build.mjs';

test('parses explicit single-target build modes', async () => {
	for (const channel of ['next', 'bootstrap']) {
		assert.deepEqual(await parseArgs(['--channel', channel, '--output', '.publish']), {
			channel,
			output: '.publish',
		});
	}
	const target = ['--version', 'v1.2.3', '--output', '.publish'];
	assert.deepEqual(await parseArgs(['--channel', 'release', ...target]), {
		channel: 'release',
		version: 'v1.2.3',
		output: '.publish',
	});
	for (const flags of [[], ['--repair']]) {
		assert.deepEqual(await parseArgs(['--channel', 'repair', ...target, ...flags]), {
			channel: 'repair',
			version: 'v1.2.3',
			output: '.publish',
			repair: true,
		});
	}
});

test('rejects invalid build flags before fetching or rendering', async () => {
	const next = ['--channel', 'next', '--output', '.publish'];
	await assert.rejects(parseArgs([...next, '--version', 'v1.2.3']), /--version/);
	await assert.rejects(parseArgs([...next, '--repair']), /--repair/);
	await assert.rejects(parseArgs([...next, '--unknown']), /--unknown/);
	await assert.rejects(parseArgs(['--channel', 'next', '--output']), /--output/);
	await assert.rejects(parseArgs(['--channel', 'latest', '--output', '.publish']), /--channel/);
	await assert.rejects(
		parseArgs(['--channel', 'repair', '--output', '.publish']),
		/stable --version/,
	);
	await assert.rejects(
		parseArgs(['--channel', 'release', '--version', 'v1.2.3-rc.1', '--output', '.publish']),
		/stable --version/,
	);
});

test('bootstrap release selection filters prereleases and sorts stable versions newest first', () => {
	assert.deepEqual(
		stableVersions({
			versions: {
				'0.10.0': {},
				'0.9.9': {},
				'1.0.0-beta.1': {},
				'1.0.0': {},
				'2.0.0-rc.1': {},
			},
		}),
		['1.0.0', '0.10.0', '0.9.9'],
	);
	assert.throws(() => stableVersions({}));
});

test('bootstrap publishes the pinned stable root last, history shows the newest release first', () => {
	const versions = { '1.2.3': {}, '1.3.0': {}, '1.4.0-rc.1': {} };
	const published = { versions, 'dist-tags': { latest: '1.2.3' } };
	assert.deepEqual(selectReleases(published, 'bootstrap'), [
		{ version: '1.3.0', channel: 'archive' },
		{ version: '1.2.3', channel: 'latest' },
	]);
	assert.deepEqual(selectReleases(published, 'history'), [
		{ version: '1.3.0', channel: 'latest' },
		{ version: '1.2.3', channel: 'archive' },
	]);
	assert.throws(() => selectReleases({ versions }, 'bootstrap'), /latest dist-tag/);
	assert.throws(
		() => selectReleases({ versions, 'dist-tags': { latest: '1.4.0-rc.1' } }, 'bootstrap'),
		/latest dist-tag/,
	);
});

/** @param {string} directory @param {string[]} args */
function fixtureGit(directory, args) {
	// Hooks export repository-local Git variables. Inheriting them here can
	// make even `git -C <fixture> init` rewrite the real worktree's metadata.
	const env = Object.fromEntries(
		Object.entries(process.env).filter(([name]) => !name.startsWith('GIT_')),
	);
	return execFileSync('git', ['-C', directory, ...args], {
		encoding: 'utf8',
		stdio: 'pipe',
		env,
	});
}

/** @param {string} directory */
async function sourceRepository(directory) {
	await mkdir(directory);
	fixtureGit(directory, ['init', '--quiet']);
	for (const [name, contents] of Object.entries({
		'package.json': JSON.stringify({ name: 'micro509', version: '1.2.3' }),
		'jsr.json': '{}',
		'src/index.ts': 'export const revision = 1;',
		'site/index.md': '# Home',
		'site/guide/getting-started.md': '# Getting started',
		'site/reference/algorithms.md': '# Algorithms',
		'not-for-docs.txt': 'excluded',
	})) {
		await mkdir(path.dirname(path.join(directory, name)), { recursive: true });
		await writeFile(path.join(directory, name), contents);
	}
	fixtureGit(directory, ['add', '.']);
	fixtureGit(directory, [
		'-c',
		'user.name=Fixture',
		'-c',
		'user.email=fixture@example.test',
		'-c',
		'commit.gpgsign=false',
		'commit',
		'--quiet',
		'-m',
		'fixture',
	]);
	fixtureGit(directory, ['-c', 'tag.gpgsign=false', 'tag', 'v1.2.3']);
}

test('extracts the selected Git tag and only its documentation source paths', async () => {
	const temporary = await mkdtemp(path.join(os.tmpdir(), 'docs-source-test-'));
	try {
		const repository = path.join(temporary, 'repository');
		await sourceRepository(repository);
		await writeFile(path.join(repository, 'src/index.ts'), 'export const revision = 2;');
		const target = path.join(temporary, 'extracted');
		await extractSourceTag(path.join(repository, '.git'), 'v1.2.3', target);
		assert.equal(
			await readFile(path.join(target, 'src/index.ts'), 'utf8'),
			'export const revision = 1;',
		);
		assert.equal(await readFile(path.join(target, '.complete'), 'utf8'), '');
		assert.equal(existsSync(path.join(target, 'not-for-docs.txt')), false);
		assert.equal(existsSync(path.join(target, '.git')), false);
		await assert.rejects(
			extractSourceTag(path.join(repository, '.git'), '../bad', target),
			/invalid source version/,
		);
		fixtureGit(repository, ['-c', 'tag.gpgsign=false', 'tag', 'v9.9.9']);
		await assert.rejects(
			extractSourceTag(path.join(repository, '.git'), 'v9.9.9', target),
			/unexpected package identity or version/,
		);
		assert.equal(
			await readFile(path.join(target, 'src/index.ts'), 'utf8'),
			'export const revision = 1;',
		);
	} finally {
		await rm(temporary, { recursive: true, force: true });
	}
});

test('rejects links in a Git source tag before publishing the extracted tree', async () => {
	const temporary = await mkdtemp(path.join(os.tmpdir(), 'docs-source-links-'));
	try {
		const repository = path.join(temporary, 'repository');
		await sourceRepository(repository);
		await symlink('../package.json', path.join(repository, 'src/link.ts'));
		fixtureGit(repository, ['add', '.']);
		fixtureGit(repository, [
			'-c',
			'user.name=Fixture',
			'-c',
			'user.email=fixture@example.test',
			'-c',
			'commit.gpgsign=false',
			'commit',
			'--quiet',
			'-m',
			'link',
		]);
		fixtureGit(repository, ['-c', 'tag.gpgsign=false', 'tag', '--force', 'v1.2.3']);
		const target = path.join(temporary, 'extracted');
		await assert.rejects(
			extractSourceTag(path.join(repository, '.git'), 'v1.2.3', target),
			/contains a link/,
		);
		assert.equal(existsSync(target), false);
	} finally {
		await rm(temporary, { recursive: true, force: true });
	}
});
