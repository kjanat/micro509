import type { Out } from '@kjanat/dreamcli';
import { rfcRelations } from './corpus.ts';
import type { readWindow } from './read-window.ts';
import type { SearchHit, SearchResult } from './search.ts';
import type { RenderLine } from './search-runs.ts';
import { runsOf } from './search-runs.ts';
import { sourceDiagnostics } from './source-quality.ts';
import { blocksOf, minimumIndent, renderBlocks, renderedLines } from './text.ts';
import type { DocumentMeta, Heading, RfcMeta, SourceLine, SpecDocument } from './types.ts';

type ListedDocument = { readonly id: string; readonly path: string } & (
	| Exclude<DocumentMeta, RfcMeta>
	| (RfcMeta & {
			readonly updatedBy: readonly number[];
			readonly obsoletedBy: readonly number[];
	  })
);

function sectionLabel(number: string, title: string): string {
	return number === title ? title : title === '' ? `§${number}` : `§${number}  ${title}`;
}

function describe(
	document: SpecDocument,
	relations: ReturnType<typeof rfcRelations>,
): ListedDocument {
	const meta = document.meta;
	const common = { id: document.id, title: meta.title, path: document.relativePath };
	switch (meta.kind) {
		case 'rfc': {
			const related = relations.get(meta.number);
			return {
				...common,
				kind: 'rfc',
				number: meta.number,
				stream: meta.stream,
				date: meta.date,
				category: meta.category,
				issn: meta.issn,
				updates: meta.updates,
				obsoletes: meta.obsoletes,
				updatedBy: related?.updatedBy ?? [],
				obsoletedBy: related?.obsoletedBy ?? [],
			};
		}
		case 'pkits':
			return { ...common, kind: 'pkits', version: meta.version, date: meta.date };
		case 'itu':
			return {
				...common,
				kind: 'itu',
				recommendation: meta.recommendation,
				edition: meta.edition,
				variant: meta.variant,
				variantNumber: meta.variantNumber,
			};
		case 'w3c':
			return { ...common, kind: 'w3c', status: meta.status, date: meta.date };
		case 'ms':
			return {
				...common,
				kind: 'ms',
				document: meta.document,
				version: meta.version,
				date: meta.date,
			};
		default: {
			const _exhaustive: never = meta;
			throw new Error(`Unhandled document kind: ${String(_exhaustive)}`);
		}
	}
}

function noteOf(entry: ListedDocument): string {
	const notes: string[] = [];
	switch (entry.kind) {
		case 'rfc': {
			if (entry.category !== undefined) notes.push(entry.category);
			if (entry.obsoletes.length > 0) notes.push(`obsoletes ${entry.obsoletes.join(', ')}`);
			if (entry.updates.length > 0) notes.push(`updates ${entry.updates.join(', ')}`);
			if (entry.obsoletedBy.length > 0) notes.push(`obsoleted by ${entry.obsoletedBy.join(', ')}`);
			if (entry.updatedBy.length > 0) notes.push(`updated by ${entry.updatedBy.join(', ')}`);
			break;
		}
		case 'pkits':
			if (entry.version !== undefined) notes.push(`version ${entry.version}`);
			break;
		case 'itu':
			if (entry.edition !== undefined) notes.push(`edition ${entry.edition}`);
			notes.push(entry.variant);
			break;
		case 'w3c':
			if (entry.status !== undefined) notes.push(entry.status);
			break;
		case 'ms':
			if (entry.version !== undefined) notes.push(entry.version);
			break;
		default: {
			const _exhaustive: never = entry;
			throw new Error(`Unhandled document kind: ${String(_exhaustive)}`);
		}
	}
	return notes.join('; ');
}

function dateOf(entry: ListedDocument): string {
	switch (entry.kind) {
		case 'rfc':
		case 'pkits':
		case 'w3c':
		case 'ms':
			return entry.date ?? '';
		case 'itu':
			return entry.edition ?? '';
		default: {
			const _exhaustive: never = entry;
			throw new Error(`Unhandled document kind: ${String(_exhaustive)}`);
		}
	}
}

export function renderList(out: Out, documents: readonly SpecDocument[]): void {
	const relations = rfcRelations(documents);
	const entries = documents.map((document) => describe(document, relations));
	if (out.jsonMode) {
		out.json({ documents: entries });
		return;
	}
	const rows = entries.map((entry) => ({
		id: entry.id,
		kind: entry.kind,
		date: dateOf(entry),
		title: entry.title,
		notes: noteOf(entry),
	}));
	out.table(rows, [
		{ key: 'id', header: 'Id' },
		{ key: 'kind', header: 'Kind' },
		{ key: 'date', header: 'Date' },
		{ key: 'title', header: 'Title' },
		{ key: 'notes', header: 'Notes' },
	]);
}

export function renderHeadings(out: Out, document: SpecDocument, depth: number): void {
	const headings = document.headings.filter(
		(heading) => heading.depth <= depth && !heading.inlineBody,
	);
	if (out.jsonMode) {
		out.json({
			doc: document.id,
			path: document.relativePath,
			depth,
			headings: headings.map((heading) => ({
				number: heading.number,
				title: heading.title,
				depth: heading.depth,
				line: heading.line,
			})),
		});
		return;
	}
	out.log(`${document.id}  ${document.meta.title}`);
	out.log('');
	for (const heading of headings) {
		const indent = '  '.repeat(heading.depth - 1);
		const label =
			heading.number === heading.title ? heading.title : `${heading.number}  ${heading.title}`;
		out.log(`${String(heading.line).padStart(6)}  ${indent}${label}`);
	}
}

export function renderSection(
	out: Out,
	document: SpecDocument,
	heading: Heading,
	{ lines: body, selection }: ReturnType<typeof readWindow>,
	flags: { readonly raw: boolean; readonly lines: boolean },
): void {
	const diagnostics = sourceDiagnostics(body.map((line) => line.text).join('\n')).map(
		(diagnostic) => ({
			...diagnostic,
			line: diagnostic.line === undefined ? undefined : body[diagnostic.line - 1]?.line,
		}),
	);
	if (!out.jsonMode) {
		if (selection.truncated)
			out.warn(
				`Partial section: ${selection.returnedLines}/${selection.totalLines} source lines; next offset ${selection.nextOffset ?? 'end'}`,
			);
		for (const diagnostic of diagnostics)
			out.warn(`${diagnostic.code} L${diagnostic.line}: ${diagnostic.message}`);
	}
	const blocks = renderBlocks(blocksOf(body, document.seams), minimumIndent(body));
	const rendered = flags.raw ? body.map((entry) => entry.text) : renderedLines(blocks);
	if (out.jsonMode) {
		out.json({
			doc: document.id,
			path: document.relativePath,
			section: {
				number: heading.number,
				title: heading.title,
				depth: heading.depth,
				line: heading.line,
			},
			raw: flags.raw,
			body: rendered.join('\n'),
			blocks,
			sourceLines: body,
			selection,
			diagnostics,
		});
		return;
	}
	out.log(`${document.id} ${sectionLabel(heading.number, heading.title)}`);
	out.log(`${document.relativePath}:${heading.line}`);
	out.log('');
	if (flags.lines) {
		if (flags.raw) {
			for (const line of body) out.log(`[L${line.line}] ${line.text}`);
		} else {
			for (const block of blocks) {
				out.log(`[L${block.startLine}-L${block.endLine}] ${block.text}\n`);
			}
		}
		return;
	}
	for (const line of rendered) out.log(line);
}

function record(
	lines: Map<number, RenderLine>,
	entry: SourceLine,
	match: boolean,
	label: string,
): void {
	const existing = lines.get(entry.line);
	if (existing !== undefined && (existing.match || !match)) return;
	lines.set(entry.line, { line: entry.line, text: entry.text, match, label });
}

type DocumentHits = {
	readonly doc: string;
	readonly lines: readonly RenderLine[];
};

function hitLabel(hit: SearchHit): string {
	return hit.section === null
		? hit.doc
		: `${hit.doc} ${sectionLabel(hit.section.number, hit.section.title)}`;
}

function mergeHits(hits: readonly SearchHit[]): readonly DocumentHits[] {
	const byDocument = new Map<string, Map<number, RenderLine>>();
	for (const hit of hits) {
		const lines = byDocument.get(hit.doc) ?? new Map<number, RenderLine>();
		byDocument.set(hit.doc, lines);
		const label = hitLabel(hit);
		for (const line of hit.before) record(lines, line, false, label);
		record(lines, hit, true, label);
		for (const line of hit.after) record(lines, line, false, label);
	}
	return Array.from(byDocument, ([doc, lines]) => ({
		doc,
		lines: [...lines.values()].sort((left, right) => left.line - right.line),
	}));
}

function renderRunLines(out: Out, run: readonly RenderLine[]): void {
	let previousLine: number | undefined;
	for (const entry of run) {
		if (previousLine !== undefined && entry.line > previousLine + 1) out.log('  --');
		previousLine = entry.line;
		out.log(`${String(entry.line).padStart(6)}${entry.match ? ':' : '-'} ${entry.text}`);
	}
}

function renderRunHeader(out: Out, label: string, previous: string): string {
	if (label === previous) {
		out.log('  --');
		return previous;
	}
	if (previous !== '') out.log('');
	out.log(label);
	return label;
}

export function renderSearch(
	out: Out,
	pattern: string,
	{ matches, truncated }: SearchResult,
	limit: number,
): void {
	if (out.jsonMode) {
		out.json({ pattern, matches, truncated });
		return;
	}
	let group = '';
	for (const document of mergeHits(matches)) {
		for (const run of runsOf(document.lines)) {
			const label = run.find((entry) => entry.match)?.label ?? document.doc;
			group = renderRunHeader(out, label, group);
			renderRunLines(out, run);
		}
	}
	if (truncated)
		out.status(`stopped at --limit ${limit}; use census for complete document coverage`);
}
