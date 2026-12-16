import { describe, expect, expectTypeOf, it } from 'bun:test';
import type { OidNode } from '#micro509/internal/asn1/oid-tree';
import { OID_TREE } from '#micro509/internal/asn1/oid-tree';
import { OIDS as internalOids } from '#micro509/internal/asn1/oids';
import type { KnownOid, OidName } from '#micro509/oids';
import * as registry from '#micro509/oids';
import pkg from '#pkg' with { type: 'json' };

const { OIDS } = registry;

describe('micro509/oids', () => {
	it('exports the registration tree at a separate npm subpath', () => {
		expect(pkg.exports['./oids.json']).toBe('./dist/oids.json');
	});

	it('shares the frozen registry and only exports OIDS at runtime', () => {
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

	it('publishes every leaf with its full registration path', () => {
		const entries = new Map<string, string>(Object.entries(OIDS));
		function check(node: OidNode, path: string[]): void {
			const arcs = [...path, node.arc];
			for (const [name, arc] of Object.entries(node.oids ?? {})) {
				expect(name).toMatch(/^[a-zA-Z_$][a-zA-Z0-9_$]*$/);
				expect(name).not.toBe('__proto__');
				const oid = [...arcs, arc].join('.');
				expect(oid).toMatch(/^[012](?:\.(?:0|[1-9]\d*))+$/);
				expect(entries.get(name)).toBe(oid);
				expect(entries.delete(name)).toBe(true);
			}
			for (const child of Object.values(node.children ?? {})) check(child, arcs);
		}
		for (const root of Object.values(OID_TREE)) check(root, []);
		expect(entries.size).toBe(0);
	});
});
