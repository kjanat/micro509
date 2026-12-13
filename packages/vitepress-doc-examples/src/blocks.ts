/** The body and its UTF-16 offset in the Markdown source. */
interface Fence {
	readonly code: string;
	readonly start: number;
}

interface LiveCodeBlock extends Fence {
	readonly deterministic: boolean;
}

const TS_FENCE = /```ts\r?\n([\s\S]*?)```/dg;

export function tsFences(markdown: string): readonly Fence[] {
	const fences: Fence[] = [];
	for (const match of markdown.matchAll(TS_FENCE)) {
		const code = match[1];
		const start = match.indices?.[1]?.[0];
		if (code !== undefined && start !== undefined) fences.push({ code, start });
	}
	return fences;
}

/** Runnable blocks belong to their enclosing component, including its output contract. */
export function liveCodeBlocks(markdown: string): readonly LiveCodeBlock[] {
	const blocks: LiveCodeBlock[] = [];
	for (const live of markdown.matchAll(/(<LiveCode\b[^>]*>)([\s\S]*?)<\/LiveCode>/g)) {
		const open = live[1] ?? '';
		const deterministic = /\bdata-output="deterministic"/.test(open);
		const offset = live.index + open.length;
		for (const { code, start } of tsFences(live[2] ?? '')) {
			blocks.push({ code, start: offset + start, deterministic });
		}
	}
	return blocks;
}

/** Copyable recipes opt into compilation without becoming runnable examples. */
export function checkedSources(markdown: string): readonly string[] {
	const blocks: Fence[] = [...liveCodeBlocks(markdown)];
	const recipes = new RegExp(`<!-- typecheck -->\\s*${TS_FENCE.source}`, 'g');
	for (const match of markdown.matchAll(recipes)) {
		if (match[1] !== undefined) blocks.push({ code: match[1], start: match.index });
	}
	return blocks.sort((left, right) => left.start - right.start).map(({ code }) => code);
}
