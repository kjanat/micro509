#!/usr/bin/env bun
import { existsSync, realpathSync } from 'node:fs';
import path from 'node:path';

import type { Script, Segment, SplitCommand } from './command.ts';
import {
	commandIndex,
	commandName,
	launcherOperand,
	optionWidth,
	PREFIXES,
	splitCommand,
	tokenize,
} from './command.ts';

export type { Script, Segment, SplitCommand };
export { tokenize };

export type Decision =
	| { readonly kind: 'pass' }
	| { readonly kind: 'deny' }
	| { readonly kind: 'rewrite'; readonly input: Readonly<Record<string, unknown>> };

export interface Payload {
	readonly tool: string;
	readonly agent: string | undefined;
	readonly cwd: string;
	readonly input: Readonly<Record<string, unknown>>;
}

type Relation = 'inside' | 'ancestor' | 'none';

const CORPUS = ['rfc', 'itu', 'w3c', 'ms'] as const;
const SPEC_RE = /docs\/(rfc|itu|w3c|ms)(\/|$|[^A-Za-z0-9_.-])/;
const GLOB_META = /[*?[]/;
const PROSE_CONSUMERS: ReadonlySet<string> = new Set(['git', 'gh', 'glab']);
const METADATA: ReadonlySet<string> = new Set(
	/* dprint-ignore */ [
		'ls',
		'find',
		'stat',
		'wc',
		'file',
		'basename',
		'dirname',
		'realpath',
		'test',
		'[',
	],
);
const FIND_ACTIONS: ReadonlySet<string> = new Set(['-exec', '-execdir', '-ok', '-okdir']);
const FANOUT: ReadonlySet<string> = new Set(['xargs', 'parallel']);
const GLOB_FLAGS: ReadonlySet<string> = new Set(['-g', '--glob', '--iglob']);
const SEARCHERS: ReadonlySet<string> = new Set(['rg', 'ag', 'ack', 'ugrep']);
const GREPS: ReadonlySet<string> = new Set(['grep', 'egrep', 'fgrep']);
const PATTERN_FLAGS = /^(?:--regexp|--file)(?:=|$)|^-[A-Za-z]*[ef]/;
const PATTERN_VALUE_FOLLOWS = /^(?:--regexp|--file|-[A-Za-z]*[ef])$/;
const READER_COMMANDS: ReadonlySet<string> = new Set(['read', 'search', 'headings', 'census']);
const SPEC_RUNNERS: ReadonlySet<string> = new Set([
	'bun',
	'node',
	'deno',
	'tsx',
	'ts-node',
	'run',
	'runner',
	'runner-run',
]);

export const EXCLUDE_GLOB = '!**/docs/{rfc,itu,w3c,ms}/**';

export const DENY_MESSAGE = `STOP. Delegate authoritative spec reads (docs/rfc, docs/itu, docs/w3c, docs/ms) to the spec-lookup agent.

  Ask the spec-lookup subagent a specific question and include the artifact and operation.

The canonical procedure is .claude/skills/spec-lookup/SKILL.md. Metadata-only maintenance (such as bun spec list or bun spec status) is allowed; shell comments do not grant an exemption. Scope source searches outside the corpus, or explicitly exclude every corpus directory. See docs/SPEC-TOOLING.md for the gate's boundaries.`;

function isRecord(value: unknown): value is Readonly<Record<string, unknown>> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function stringField(record: Readonly<Record<string, unknown>>, key: string): string | undefined {
	const value = record[key];
	return typeof value === 'string' && value !== '' ? value : undefined;
}

export function parsePayload(raw: string): Payload | undefined {
	let parsed: unknown;
	try {
		parsed = JSON.parse(raw);
	} catch {
		return undefined;
	}
	if (!isRecord(parsed)) return undefined;
	const tool = stringField(parsed, 'tool_name');
	const input = parsed['tool_input'];
	if (tool === undefined || !isRecord(input)) return undefined;
	return {
		tool,
		agent: stringField(parsed, 'agent_type'),
		cwd: stringField(parsed, 'cwd') ?? process.cwd(),
		input,
	};
}

function canonical(target: string): string {
	const resolved = path.resolve(target);
	try {
		return realpathSync(resolved);
	} catch {
		return resolved;
	}
}

function components(absolute: string): readonly string[] {
	return absolute.split(path.sep).filter((part) => part !== '');
}

function escapeRegExp(text: string): string {
	return text.replace(/[.+^${}()|\\]/g, '\\$&');
}

function componentPattern(component: string): RegExp | undefined {
	let source = '';
	for (let index = 0; index < component.length; index += 1) {
		const char = component.charAt(index);
		if (char === '*') source += '[^/]*';
		else if (char === '?') source += '[^/]';
		else if (char === '[' && component.charAt(index + 1) === '!') {
			source += '[^';
			index += 1;
		} else if (char === '[' || char === ']') source += char;
		else source += escapeRegExp(char);
	}
	try {
		return new RegExp(`^${source}$`);
	} catch {
		return undefined;
	}
}

function componentMatches(pattern: string, actual: string): boolean {
	if (!GLOB_META.test(pattern)) return pattern === actual;
	return componentPattern(pattern)?.test(actual) ?? pattern === actual;
}

function relationTo(target: readonly string[], corpus: readonly string[]): Relation {
	for (let index = 0; index < corpus.length; index += 1) {
		const part = target[index];
		if (part === undefined) return 'ancestor';
		if (part === '**') return index >= corpus.length - 1 ? 'inside' : 'ancestor';
		if (!componentMatches(part, corpus[index] ?? '')) return 'none';
	}
	return 'inside';
}

export function corpusDirs(project: string): readonly string[] {
	return CORPUS.map((dir) => canonical(path.join(project, 'docs', dir)));
}

export function relation(word: string, cwd: string, dirs: readonly string[]): Relation {
	if (word.includes('\n')) return 'none';
	const absolute = path.resolve(cwd, word);
	const target = components(GLOB_META.test(word) ? absolute : canonical(absolute));
	let strongest: Relation = 'none';
	for (const dir of dirs) {
		const found = relationTo(target, components(dir));
		if (found === 'inside') return 'inside';
		if (found === 'ancestor') strongest = 'ancestor';
	}
	return strongest;
}

function isProseConsumer(head: string, rest: string): boolean {
	if (/[|;&>]/.test(rest)) return false;
	const segment = head.split(/[;&|]/).at(-1) ?? '';
	const command = /^\s*(\S+)/.exec(segment)?.[1];
	return command !== undefined && PROSE_CONSUMERS.has(path.basename(command));
}

export function splitHeredocs(command: string): SplitCommand {
	return splitCommand(command, isProseConsumer);
}

function isRecursiveGrep(args: readonly string[]): boolean {
	return args.some(
		(word, index) =>
			/^-[A-Za-z]*[rR]/.test(word) ||
			word === '--recursive' ||
			word === '--dereference-recursive' ||
			word === '--directories=recurse' ||
			(word === '-d' && args[index + 1] === 'recurse'),
	);
}

function isSearch(segment: Segment, next: Segment | undefined): boolean {
	const start = commandIndex(segment.words);
	const name = path.basename(segment.words[start] ?? '');
	const args = segment.words.slice(start + 1);
	if (SEARCHERS.has(name)) return true;
	if (name === 'git') return args.includes('grep');
	if (GREPS.has(name)) return isRecursiveGrep(args);
	if (name !== 'find') return false;
	if (args.some((word) => FIND_ACTIONS.has(word))) return true;
	return segment.piped && next !== undefined && PREFIXES.has(path.basename(next.words[0] ?? ''));
}

function findOperands(args: readonly string[]): readonly string[] {
	const end = args.findIndex((word) => /^[-(!]/.test(word));
	return end === -1 ? args : args.slice(0, end);
}

function isRoot(word: string, cwd: string): boolean {
	if (!GLOB_META.test(word)) return word.includes('/') || existsSync(path.resolve(cwd, word));
	const prefix = word.slice(0, word.search(GLOB_META));
	return prefix.includes('/');
}

function patternIndices(segment: Segment): readonly number[] {
	const words = segment.words;
	const start = commandIndex(words);
	const name = path.basename(words[start] ?? '');
	const gitGrep = name === 'git' ? words.indexOf('grep', start + 1) : -1;
	if (!SEARCHERS.has(name) && !GREPS.has(name) && gitGrep === -1) return [];
	const first = gitGrep === -1 ? start + 1 : gitGrep + 1;
	if (words.slice(first).some((word) => PATTERN_FLAGS.test(word))) {
		return words.flatMap((word, index) =>
			index >= first && PATTERN_VALUE_FOLLOWS.test(word) && index + 1 < words.length
				? [index + 1]
				: [],
		);
	}
	const index = words.findIndex((word, position) => position >= first && !word.startsWith('-'));
	return index === -1 ? [] : [index];
}

interface Exclusion {
	readonly index: number;
	readonly pattern: string;
}

function isSearcher(segment: Segment): boolean {
	const start = commandIndex(segment.words);
	const name = path.basename(segment.words[start] ?? '');
	return SEARCHERS.has(name) || GREPS.has(name) || name === 'git';
}

function exclusionsOf(segment: Segment): readonly Exclusion[] {
	if (!isSearcher(segment)) return [];
	const words = segment.words;
	const found: Exclusion[] = [];
	words.forEach((word, index) => {
		const previous = words[index - 1] ?? '';
		const joined =
			/^(?:--i?glob=|-g)!(.+)$/.exec(word) ??
			/^--exclude-dir=(.+)$/.exec(word) ??
			/^:(?:!|\^|\(exclude\))(.+)$/.exec(word);
		if (joined?.[1] !== undefined) found.push({ index, pattern: joined[1] });
		else if (GLOB_FLAGS.has(previous) && word.startsWith('!')) {
			found.push({ index, pattern: word.slice(1) });
		} else if (previous === '--exclude-dir') found.push({ index, pattern: word });
	});
	return found;
}

function expandBraces(pattern: string): readonly string[] {
	const match = /\{([^{}]*)\}/.exec(pattern);
	if (match?.[1] === undefined) return [pattern];
	const head = pattern.slice(0, match.index);
	const tail = pattern.slice(match.index + match[0].length);
	return match[1].split(',').flatMap((option) => expandBraces(`${head}${option}${tail}`));
}

function covers(pattern: string, relative: string): boolean {
	return expandBraces(pattern).some((option) => {
		const core = option
			.replace(/^\.\//, '')
			.replace(/^\*\*\//, '')
			.replace(/\/\*{1,2}$/, '')
			.replace(/\/$/, '');
		if (core.includes('/')) return relative === core || relative.endsWith(`/${core}`);
		return path.basename(relative) === core;
	});
}

function exposes(
	root: string,
	cwd: string,
	dirs: readonly string[],
	exclusions: readonly Exclusion[],
): boolean {
	const found = relation(root, cwd, dirs);
	if (found !== 'ancestor') return found === 'inside';
	const base = canonical(path.resolve(cwd, root));
	const here = canonical(cwd);
	return dirs.some(
		(dir) =>
			!exclusions.some(
				({ pattern }) =>
					covers(pattern, path.relative(base, dir)) || covers(pattern, path.relative(here, dir)),
			),
	);
}

function readsStdin(segment: Segment, previous: Segment | undefined): boolean {
	if (previous?.piped !== true) return false;
	const start = commandIndex(segment.words);
	if (segment.words.slice(0, start).some((word) => FANOUT.has(path.basename(word)))) return false;
	const name = path.basename(segment.words[start] ?? '');
	return SEARCHERS.has(name) || GREPS.has(name);
}

function searchRoots(
	segment: Segment,
	previous: Segment | undefined,
	cwd: string,
	skipped: ReadonlySet<number>,
): readonly string[] {
	const start = commandIndex(segment.words);
	const args = segment.words.filter((_, index) => index > start && !skipped.has(index));
	const candidates =
		commandName(segment) === 'find'
			? findOperands(args)
			: args.filter((word) => !word.startsWith('-'));
	const roots = candidates.filter((word) => isRoot(word, cwd));
	if (roots.length > 0) return roots;
	return readsStdin(segment, previous) ? [] : [cwd];
}

const PACKAGE_EXECUTORS: ReadonlySet<string> = new Set(['npx', 'bunx', 'npm']);
const RUN_SUBCOMMAND_RUNNERS: ReadonlySet<string> = new Set([
	'bun',
	'deno',
	'run',
	'runner',
	'runner-run',
]);
const SPEC_ALIAS_RUNNERS: ReadonlySet<string> = new Set(['bun', 'run', 'runner', 'runner-run']);
const SPEC_ENTRYPOINT = /(?:^|\/)scripts\/spec\/main\.ts$/;

function runnerName(executable: string): string {
	return path.basename(executable).replace(/^(bun|node|tsx|ts-node)@.+$/, '$1');
}

function packageExecutable(
	words: readonly string[],
	start: number,
	runner: string,
): number | undefined {
	const operand = launcherOperand(words, start + 1, runner);
	if (runner === 'npx' || runner === 'bunx') return operand;
	const name = words[operand];
	if (runner === 'npm') {
		return name === 'exec' || name === 'x' ? launcherOperand(words, operand + 1, 'npm') : undefined;
	}
	if (runner === 'bun' && name === 'x') return launcherOperand(words, operand + 1, 'bunx');
	return undefined;
}

function directSpecEntrypoint(
	words: readonly string[],
	start: number,
	runner: string,
): number | undefined {
	let operand = launcherOperand(words, start + 1, runner);
	if (words[operand] === 'run' && RUN_SUBCOMMAND_RUNNERS.has(runner)) {
		operand = launcherOperand(words, operand + 1, runner);
	}
	const entrypoint = words[operand] ?? '';
	if (SPEC_ENTRYPOINT.test(entrypoint)) return operand;
	return entrypoint === 'spec' && SPEC_ALIAS_RUNNERS.has(runner) ? operand : undefined;
}

function specEntrypoint(words: readonly string[]): number | undefined {
	let start = commandIndex(words);
	while (start < words.length) {
		const executable = words[start] ?? '';
		if (SPEC_ENTRYPOINT.test(executable)) return start;
		const runner = runnerName(executable);
		if (!SPEC_RUNNERS.has(runner) && !PACKAGE_EXECUTORS.has(runner)) return undefined;
		const nested = packageExecutable(words, start, runner);
		if (nested === undefined) return directSpecEntrypoint(words, start, runner);
		start = nested;
	}
	return undefined;
}

function isReader(segment: Segment): boolean {
	const entrypoint = specEntrypoint(segment.words);
	if (entrypoint === undefined) return false;
	// spec has no root value flags: dreamcli dispatches its first non-flag
	// operand (or the operand after --). Never inspect a leaf command's values.
	for (let index = entrypoint + 1; index < segment.words.length; index += 1) {
		const word = segment.words[index] ?? '';
		if (word === '--') return READER_COMMANDS.has(segment.words[index + 1] ?? '');
		if (!word.startsWith('-')) return READER_COMMANDS.has(word);
	}
	return false;
}

function isMetadataOnly(command: string, script: Script): boolean {
	const only = script.segments[0];
	return (
		!command.includes('\n') &&
		script.segments.length === 1 &&
		only !== undefined &&
		!script.substitutions &&
		!script.redirectsIn &&
		METADATA.has(only.words[0] ?? '') &&
		!only.words.some((word) => FIND_ACTIONS.has(word))
	);
}

function nextDirectory(segment: Segment, cwd: string): string {
	const [name, target] = segment.words;
	if ((name !== 'cd' && name !== 'pushd') || target === undefined || target.startsWith('-')) {
		return cwd;
	}
	return path.resolve(cwd, target);
}

// Index/path bookkeeping does not expose source text to the calling agent.
// Interactive staging does print patches and must still go through delegation.
function isGitMaintenance(segment: Segment): boolean {
	const words = segment.words;
	const start = commandIndex(words);
	if (path.basename(words[start] ?? '') !== 'git') return false;
	let index = start + 1;
	const values = ['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--config-env'];
	while (index < words.length && (words[index] ?? '').startsWith('-')) {
		const word = words[index] ?? '';
		if (word === '--') {
			index += 1;
			break;
		}
		index += optionWidth(word, values);
	}
	const name = words[index];
	if (name === 'status' || name === 'ls-files' || name === 'check-ignore') return true;
	if (name !== 'add') return false;
	for (const word of words.slice(index + 1)) {
		if (word === '--') break;
		if (/^--(?:patch|interactive|edit)(?:=|$)|^-[^-]*[pie]/.test(word)) return false;
	}
	return true;
}

function segmentReads(
	segment: Segment,
	previous: Segment | undefined,
	next: Segment | undefined,
	cwd: string,
	dirs: readonly string[],
): boolean {
	if (isGitMaintenance(segment)) return false;
	if (isReader(segment)) return true;
	const exclusions = exclusionsOf(segment);
	const skipped = new Set([...exclusions.map(({ index }) => index), ...patternIndices(segment)]);
	const operands = segment.words.filter((_, index) => !skipped.has(index));
	if (operands.some((word) => SPEC_RE.test(word) || relation(word, cwd, dirs) === 'inside')) {
		return true;
	}
	if (!isSearch(segment, next)) return false;
	return searchRoots(segment, previous, cwd, skipped).some((root) =>
		exposes(root, cwd, dirs, exclusions),
	);
}

function decideBash(command: string, cwd: string, dirs: readonly string[]): Decision {
	const split = splitHeredocs(command);
	const script = tokenize(split.text);
	if (isMetadataOnly(command, script)) return { kind: 'pass' };
	if (split.bodies.some((text) => SPEC_RE.test(text))) return { kind: 'deny' };
	const segments = [...script.segments, ...split.bodies.flatMap((body) => tokenize(body).segments)];
	let directory = cwd;
	for (const [index, segment] of segments.entries()) {
		if (segmentReads(segment, segments[index - 1], segments[index + 1], directory, dirs)) {
			return { kind: 'deny' };
		}
		directory = nextDirectory(segment, directory);
	}
	return { kind: 'pass' };
}

function decideGrep(payload: Payload, dirs: readonly string[]): Decision {
	const searchPath = stringField(payload.input, 'path');
	if (searchPath !== undefined && SPEC_RE.test(searchPath)) return { kind: 'deny' };
	const found = relation(searchPath ?? payload.cwd, payload.cwd, dirs);
	if (found === 'none') return { kind: 'pass' };
	if (found === 'inside' || stringField(payload.input, 'glob') !== undefined) {
		return { kind: 'deny' };
	}
	return { kind: 'rewrite', input: { ...payload.input, glob: EXCLUDE_GLOB } };
}

function decideRead(payload: Payload, dirs: readonly string[]): Decision {
	const filePath = stringField(payload.input, 'file_path');
	if (filePath === undefined) return { kind: 'pass' };
	if (SPEC_RE.test(filePath) || relation(filePath, payload.cwd, dirs) === 'inside') {
		return { kind: 'deny' };
	}
	return { kind: 'pass' };
}

export function decide(payload: Payload, project: string): Decision {
	if (payload.agent === 'spec-lookup') return { kind: 'pass' };
	const dirs = corpusDirs(project);
	switch (payload.tool) {
		case 'Read':
			return decideRead(payload, dirs);
		case 'Grep':
			return decideGrep(payload, dirs);
		case 'Bash': {
			const command = stringField(payload.input, 'command');
			return command === undefined ? { kind: 'pass' } : decideBash(command, payload.cwd, dirs);
		}
		default:
			return { kind: 'pass' };
	}
}

export function render(decision: Decision): string | undefined {
	switch (decision.kind) {
		case 'pass':
			return undefined;
		case 'deny':
			return JSON.stringify({
				hookSpecificOutput: {
					hookEventName: 'PreToolUse',
					permissionDecision: 'deny',
					permissionDecisionReason: DENY_MESSAGE,
				},
			});
		case 'rewrite':
			return JSON.stringify({
				hookSpecificOutput: {
					hookEventName: 'PreToolUse',
					permissionDecision: 'allow',
					permissionDecisionReason: 'spec corpus excluded from the search root',
					updatedInput: decision.input,
				},
			});
		default: {
			const _exhaustive: never = decision;
			return _exhaustive;
		}
	}
}

async function readStdin(): Promise<string> {
	const chunks: Buffer[] = [];
	for await (const chunk of process.stdin) chunks.push(Buffer.from(chunk));
	return Buffer.concat(chunks).toString('utf8');
}

if (import.meta.main) {
	const payload = parsePayload(await readStdin());
	if (payload !== undefined) {
		// The hook may run below the checkout root. The payload's cwd is where the
		// tool resolves its operands, while the corpus belongs to this checkout.
		const root = path.resolve(import.meta.dir, '../..');
		const output = render(decide(payload, root));
		if (output !== undefined) process.stdout.write(`${output}\n`);
	}
}
