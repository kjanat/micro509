/** Paths to repository fixtures and tools. Importing this module performs no I/O. @module */

import path from 'node:path';

export async function flattenedText(file: string): Promise<string> {
	return (await Bun.file(file).text()).replace(/\s+/g, ' ');
}

export const projectRoot = path.resolve(import.meta.dir, '..');

export const srcRoot = path.join(projectRoot, 'src');

export const testRoot = import.meta.dir;

export const fixturesDir = path.join(testRoot, 'fixtures');

export const rfcDir = path.join(projectRoot, 'docs', 'rfc');

export const isCi = Bun.env.CI !== undefined;
