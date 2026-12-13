import { discover, enclosingHeading, loadDocument, resolveReference } from './corpus.ts';
import type { SourceLine } from './types.ts';

export type SearchHit = {
	readonly doc: string;
	readonly path: string;
	readonly section: { readonly number: string; readonly title: string } | null;
	readonly line: number;
	readonly text: string;
	readonly before: readonly SourceLine[];
	readonly after: readonly SourceLine[];
};

function contextAround(
	lines: readonly SourceLine[],
	index: number,
	span: number,
	direction: -1 | 1,
): readonly SourceLine[] {
	const collected: SourceLine[] = [];
	for (let step = 1; step <= span; step += 1) {
		const entry = lines[index + step * direction];
		if (entry === undefined) break;
		collected.push({ line: entry.line, text: entry.text });
	}
	return direction === -1 ? collected.reverse() : collected;
}

export interface SearchResult {
	readonly matches: readonly SearchHit[];
	readonly truncated: boolean;
}

/** Stop at the first extra match so reaching a limit exactly does not imply truncation. */
export function searchCorpus(
	pattern: RegExp,
	options: { readonly doc?: string; readonly context: number; readonly limit: number },
): SearchResult {
	const refs = discover();
	const scope = options.doc === undefined ? refs : [resolveReference(refs, options.doc)];
	const matches: SearchHit[] = [];
	for (const ref of scope) {
		const document = loadDocument(ref);
		for (const [index, entry] of document.lines.entries()) {
			if (!pattern.test(entry.text)) continue;
			if (matches.length === options.limit) return { matches, truncated: true };
			const section = enclosingHeading(document, index);
			matches.push({
				doc: document.id,
				path: document.relativePath,
				section: section === undefined ? null : { number: section.number, title: section.title },
				line: entry.line,
				text: entry.text,
				before: contextAround(document.lines, index, options.context, -1),
				after: contextAround(document.lines, index, options.context, 1),
			});
		}
	}
	return { matches, truncated: false };
}
