/** Shared ASN.1 object identifiers. @module */
import type { OidNode } from './oid-tree.ts';
import { OID_TREE } from './oid-tree.ts';

type Values<T> = T[keyof T];

type Leaves<Names, Path extends string> = Values<{
	[Name in keyof Names]: { name: Name; oid: `${Path}${Names[Name] & string}` };
}>;

// Distribute over sibling nodes before joining arcs so each name keeps its own path.
type Entries<Node, Prefix extends string = ''> = Node extends OidNode
	?
			| Leaves<Node['oids'], `${Prefix}${Node['arc']}.`>
			| Entries<Values<Node['children']>, `${Prefix}${Node['arc']}.`>
	: never;

/** @ignore Private calculation of the public registry's literal types. */
type OidRegistry = {
	readonly [Entry in Entries<Values<typeof OID_TREE>> as Entry['name']]: Entry['oid'];
};

function collect(node: OidNode, prefix: string, entries: Record<string, string>): void {
	const path = `${prefix}${node.arc}.`;
	if (node.oids) {
		for (const [name, arc] of Object.entries(node.oids)) {
			if (Object.hasOwn(entries, name)) throw new TypeError(`Duplicate OID name: ${name}`);
			entries[name] = path + arc;
		}
	}
	if (node.children) {
		for (const child of Object.values(node.children)) collect(child, path, entries);
	}
}

/** Frozen registry of dotted-decimal object identifiers, indexed by name. */
export const OIDS: OidRegistry = Object.create(null);
for (const root of Object.values(OID_TREE)) collect(root, '', OIDS);
Object.freeze(OIDS);

/** Property names in the OID registry. */
export type OidName = keyof typeof OIDS;

/** Dotted-decimal values in the OID registry. */
export type KnownOid = (typeof OIDS)[OidName];
