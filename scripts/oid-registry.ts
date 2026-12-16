/** Generate the flat registry so TypeScript retains exact OID values across npm and JSR. */
import { mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const source = new URL('../src/internal/asn1/oids.json', import.meta.url);
const output = fileURLToPath(new URL('../src/internal/asn1/oid-values.ts', import.meta.url));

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
	const document: Readonly<Record<string, OidNode | string>> = JSON.parse(
		readFileSync(source, 'utf8'),
	);
	const entries = new Map<string, string>();
	for (const root of Object.values(document)) {
		if (typeof root !== 'string') collect(root, '', entries);
	}
	const fields = [...entries].map(([name, oid]) => `\t${name}: '${oid}',`);
	return [
		'// Generated from oids.json. Do not edit.',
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

export function syncOidRegistry(destination = output): void {
	const next = registrySource();
	try {
		if (readFileSync(destination, 'utf8') === next) return;
	} catch (error) {
		if (!(error instanceof Error && 'code' in error && error.code === 'ENOENT')) throw error;
	}

	// Stage on the same filesystem so concurrent readers only see complete registries.
	const directory = mkdtempSync(`${destination}.`);
	try {
		const staged = join(directory, 'registry');
		writeFileSync(staged, next, { flag: 'wx' });
		renameSync(staged, destination);
	} finally {
		rmSync(directory, { recursive: true, force: true });
	}
}
