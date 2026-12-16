/** Generate the flat registry so TypeScript retains exact OID values across npm and JSR. */
import document from '../src/internal/asn1/oids.json' with { type: 'json' };

interface OidNode {
	readonly arc: string;
	readonly oids?: Readonly<Record<string, string>>;
	readonly children?: Readonly<Record<string, OidNode>>;
}

function collect(node: OidNode, prefix: string, entries: Map<string, string>): void {
	const path = prefix + node.arc;
	for (const [name, arc] of Object.entries(node.oids ?? {})) {
		if (entries.has(name)) throw new TypeError(`Duplicate OID name: ${name}`);
		const oid = `${path}.${arc}`;
		if (!/^[a-zA-Z_$][a-zA-Z0-9_$]*$/.test(name) || name === '__proto__') {
			throw new TypeError(`Invalid OID name: ${name}`);
		}
		if (!/^\d+(?:\.\d+)+$/.test(oid)) throw new TypeError(`Invalid OID: ${oid}`);
		entries.set(name, oid);
	}
	for (const child of Object.values(node.children ?? {})) {
		collect(child, `${path}.`, entries);
	}
}

export function registrySource(): string {
	const entries = new Map<string, string>();
	for (const root of Object.values(document)) {
		if (typeof root !== 'string') collect(root, '', entries);
	}
	const fields = [...entries].map(([name, oid]) => `\t${name}: '${oid}',`);
	return [
		'// Generated from oids.json by bun scripts/generate-oids.bun.ts. Do not edit.',
		'/** Frozen registry of dotted-decimal object identifiers, indexed by name. */',
		'export const OIDS = {',
		...fields,
		'} as const;',
		'',
		'Object.setPrototypeOf(OIDS, null);',
		'Object.freeze(OIDS);',
		'',
	].join('\n');
}

if (import.meta.main) {
	await Bun.write(new URL('../src/internal/asn1/oid-values.ts', import.meta.url), registrySource());
}
