import { describe, expect, expectTypeOf, it } from 'bun:test';
import {
	linkSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	rmSync,
	statSync,
	writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { OIDS as internalOids } from '#micro509/internal/asn1/oids';
import type { KnownOid, OidName } from '#micro509/oids';
import * as registry from '#micro509/oids';
import { registrySource, syncOidRegistry } from '../scripts/oid-registry.ts';

const { OIDS } = registry;

describe('micro509/oids', () => {
	it('shares the frozen registry and keeps its source data private', () => {
		expect(Object.keys(registry)).toEqual(['OIDS']);
		expect(OIDS).toBe(internalOids);
		expect(Object.isFrozen(OIDS)).toBe(true);
		expect(Object.getPrototypeOf(OIDS)).toBeNull();
		expect(Reflect.set(OIDS, 'keyUsage', '1.2.3')).toBe(false);
		expect(OIDS.keyUsage).toBe('2.5.29.15');
	});

	it('preserves exact names and values across identifier families', () => {
		expectTypeOf(OIDS.commonName).toEqualTypeOf<'2.5.4.3'>();
		expectTypeOf<'serverAuth'>().toExtend<OidName>();
		expectTypeOf<'1.3.6.1.5.5.7.3.1'>().toExtend<KnownOid>();
		expectTypeOf<'unknown'>().not.toExtend<OidName>();
		expectTypeOf<'1.2.3.4'>().not.toExtend<KnownOid>();
		expect(OIDS.sha256).toBe('2.16.840.1.101.3.4.2.1');
	});

	it('matches oids.json', async () => {
		const file = new URL('../src/internal/asn1/oid-values.ts', import.meta.url);
		expect(await Bun.file(file).text()).toBe(registrySource());
	});

	it('publishes a complete replacement and leaves current output untouched', () => {
		const directory = mkdtempSync(join(tmpdir(), 'micro509-oids-'));
		try {
			const file = join(directory, 'registry');
			const previous = join(directory, 'previous');
			syncOidRegistry(file);
			expect(readFileSync(file, 'utf8')).toBe(registrySource());
			const original = statSync(file).ino;
			syncOidRegistry(file);
			expect(statSync(file).ino).toBe(original);

			writeFileSync(file, 'outdated');
			linkSync(file, previous);
			syncOidRegistry(file);
			expect(readFileSync(previous, 'utf8')).toBe('outdated');
			expect(readFileSync(file, 'utf8')).toBe(registrySource());
			expect(readdirSync(directory).sort()).toEqual(['previous', 'registry']);
		} finally {
			rmSync(directory, { recursive: true, force: true });
		}
	});
});
