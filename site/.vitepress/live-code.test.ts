import { expect, test } from 'bun:test';
import { checkedSources, liveCodeBlocks } from '@micro509/vitepress-doc-examples/blocks';
import { repairExamples, stripTypes } from './live-code.ts';

function liveCode(source: string): string {
	return `<LiveCode>\n\n\`\`\`ts\n${source}\n\`\`\`\n\n</LiveCode>\n`;
}

test('only runnable fences execute and marked recipes retain their source order', () => {
	const fixed = liveCode('const x = 1;').replace(
		'<LiveCode>',
		'<LiveCode data-output="deterministic">',
	);
	const recipe = '<!-- typecheck -->\n\n```ts\nconst y = 2;\n```\n';
	const ordinary = '```ts\nconst z = 3;\n```\n';
	const markdown = `☃😀\n${fixed}${recipe}${ordinary}${liveCode('const t = Date.now();')}`;
	const blocks = liveCodeBlocks(markdown);
	expect(blocks.map((block) => block.deterministic)).toEqual([true, false]);
	for (const { start, code } of blocks) {
		expect(markdown.slice(start, start + code.length)).toBe(code);
	}
	expect(checkedSources(markdown)).toEqual([
		'const x = 1;\n',
		'const y = 2;\n',
		'const t = Date.now();\n',
	]);
});

test('site transpilation produces executable ES modules and keeps Unicode', async () => {
	const javascript = stripTypes("export const greeting: string = '☃😀';");
	const emitted = await import(`data:text/javascript,${encodeURIComponent(javascript)}`);
	expect(emitted.greeting).toBe('☃😀');
});

test('archived LiveCode repairs preserve Unicode before a missing brace', async () => {
	const broken = [
		'export function greeting(): string {',
		'  try {',
		"    return '☃😀';",
		'  catch {',
		"    return 'fallback';",
		'  }',
		'}',
	].join('\n');
	const repaired = repairExamples(liveCode(broken));
	expect(repaired).not.toBe(liveCode(broken));
	const source = repaired.match(/```ts\n([\s\S]*?)```/)?.[1];
	expect(source).toBeDefined();
	if (source === undefined) throw new Error('Expected a repaired TypeScript fence');
	const emitted = await import(`data:text/javascript,${encodeURIComponent(stripTypes(source))}`);
	expect(emitted.greeting()).toBe('☃😀');
});

test('valid examples and irreparable syntax remain unchanged', () => {
	for (const source of ['export const answer: number = 42;', 'const = ;']) {
		const markdown = liveCode(source);
		expect(repairExamples(markdown)).toBe(markdown);
	}
	const ordinaryFence = '```ts\nexport function broken() {\n```\n';
	expect(repairExamples(ordinaryFence)).toBe(ordinaryFence);
});
