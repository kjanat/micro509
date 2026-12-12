/** Shell word, heredoc and argv parsing shared by both spec lookup adapters. @module */
import path from 'node:path';

export interface Segment {
	readonly words: readonly string[];
	readonly piped: boolean;
}

export interface Script {
	readonly segments: readonly Segment[];
	readonly substitutions: boolean;
	readonly redirectsIn: boolean;
}

interface Frame {
	readonly closer: ')' | '`' | undefined;
	words: string[];
	word: string | undefined;
	double: boolean;
}

interface Tokenizer {
	readonly source: string;
	readonly stack: Frame[];
	readonly segments: Segment[];
	index: number;
	substitutions: boolean;
	redirectsIn: boolean;
}

function frameOf(state: Tokenizer): Frame {
	const frame = state.stack[state.stack.length - 1];
	if (frame === undefined) throw new Error('tokenizer stack is empty');
	return frame;
}

function append(frame: Frame, text: string): void {
	frame.word = (frame.word ?? '') + text;
}

function flushWord(frame: Frame): void {
	if (frame.word !== undefined) frame.words.push(frame.word);
	frame.word = undefined;
}

function endSegment(state: Tokenizer, frame: Frame, piped: boolean): void {
	flushWord(frame);
	if (frame.words.length > 0) state.segments.push({ words: frame.words, piped });
	frame.words = [];
}

function openFrame(state: Tokenizer, closer: ')' | '`'): void {
	state.substitutions = true;
	state.stack.push({ closer, words: [], word: undefined, double: false });
}

function closeFrame(state: Tokenizer): void {
	const frame = frameOf(state);
	endSegment(state, frame, false);
	state.stack.pop();
}

function skipHeredocOperator(state: Tokenizer): void {
	const rest = state.source.slice(state.index);
	const operator = /^<<-?\s*(['"]?)[A-Za-z_][A-Za-z0-9_]*\1/.exec(rest);
	state.index += operator === null ? 2 : operator[0].length;
}

function stepDouble(state: Tokenizer, frame: Frame, char: string, next: string): void {
	if (char === '\\') {
		append(frame, next);
		state.index += 2;
		return;
	}
	state.index += 1;
	if (char === '"') frame.double = false;
	else if (char === '$' && next === '(') {
		state.index += 1;
		openFrame(state, ')');
	} else if (char === '`') openFrame(state, '`');
	else append(frame, char);
}

function stepQuote(state: Tokenizer, frame: Frame, char: string): boolean {
	if (char === "'") {
		const close = state.source.indexOf("'", state.index + 1);
		const end = close === -1 ? state.source.length : close;
		append(frame, state.source.slice(state.index + 1, end));
		state.index = end + 1;
		return true;
	}
	if (char === '"') {
		append(frame, '');
		frame.double = true;
		state.index += 1;
		return true;
	}
	return false;
}

function stepSubstitution(state: Tokenizer, frame: Frame, char: string, next: string): boolean {
	if ((char === '$' || char === '<' || char === '>') && next === '(') {
		flushWord(frame);
		state.index += 2;
		openFrame(state, ')');
		return true;
	}
	if (char === '`') {
		state.index += 1;
		if (frame.closer === '`') closeFrame(state);
		else openFrame(state, '`');
		return true;
	}
	if (char === ')') {
		state.index += 1;
		if (frame.closer === ')') closeFrame(state);
		else endSegment(state, frame, false);
		return true;
	}
	return false;
}

function stepSeparator(state: Tokenizer, frame: Frame, char: string, next: string): boolean {
	if (char === '|' && next !== '|') {
		state.index += next === '&' ? 2 : 1;
		endSegment(state, frame, true);
		return true;
	}
	if (char === '|' || char === '&' || char === ';' || char === '\n' || char === '(') {
		state.index += next === char ? 2 : 1;
		endSegment(state, frame, false);
		return true;
	}
	return false;
}

function stepRedirect(state: Tokenizer, frame: Frame, char: string, next: string): boolean {
	if (char === '<') {
		flushWord(frame);
		if (next === '<' && state.source.charAt(state.index + 2) !== '<') {
			skipHeredocOperator(state);
			return true;
		}
		if (next !== '<') state.redirectsIn = true;
		state.index += next === '<' ? 3 : 1;
		return true;
	}
	if (char === '>') {
		flushWord(frame);
		state.index += next === '>' || next === '&' ? 2 : 1;
		return true;
	}
	return false;
}

function stepPlain(state: Tokenizer, frame: Frame, char: string, next: string): void {
	if (char === '\\') {
		if (next !== '\n') append(frame, next);
		state.index += 2;
		return;
	}
	if (char === ' ' || char === '\t') {
		flushWord(frame);
		state.index += 1;
		return;
	}
	if (char === '#' && frame.word === undefined) {
		const newline = state.source.indexOf('\n', state.index);
		state.index = newline === -1 ? state.source.length : newline;
		return;
	}
	append(frame, char);
	state.index += 1;
}

export function tokenize(source: string): Script {
	const state: Tokenizer = {
		source,
		stack: [{ closer: undefined, words: [], word: undefined, double: false }],
		segments: [],
		index: 0,
		substitutions: false,
		redirectsIn: false,
	};
	while (state.index < source.length) {
		const frame = frameOf(state);
		const char = source.charAt(state.index);
		const next = source.charAt(state.index + 1);
		if (frame.double) stepDouble(state, frame, char, next);
		else if (
			!stepQuote(state, frame, char) &&
			!stepSubstitution(state, frame, char, next) &&
			!stepSeparator(state, frame, char, next) &&
			!stepRedirect(state, frame, char, next)
		) {
			stepPlain(state, frame, char, next);
		}
	}
	while (state.stack.length > 1) closeFrame(state);
	endSegment(state, frameOf(state), false);
	return {
		segments: state.segments,
		substitutions: state.substitutions,
		redirectsIn: state.redirectsIn,
	};
}

export interface SplitCommand {
	readonly text: string;
	readonly bodies: readonly string[];
}

interface PendingHeredoc {
	readonly delimiter: string;
	readonly strip: boolean;
	readonly prose: boolean;
}

type ProseConsumer = (head: string, rest: string) => boolean;

function heredocsOn(line: string, isProseConsumer: ProseConsumer): readonly PendingHeredoc[] {
	const found: PendingHeredoc[] = [];
	for (const match of line.matchAll(/(?<!<)<<(-?)\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\2/g)) {
		const [operator, dash, , delimiter] = match;
		if (delimiter === undefined) continue;
		const head = line.slice(0, match.index);
		const rest = line.slice(match.index + operator.length);
		found.push({ delimiter, strip: dash === '-', prose: isProseConsumer(head, rest) });
	}
	return found;
}

export function splitCommand(command: string, isProseConsumer: ProseConsumer): SplitCommand {
	const text: string[] = [];
	const bodies: string[] = [];
	const pending: PendingHeredoc[] = [];
	let body: string[] = [];
	for (const line of command.split('\n')) {
		const current = pending[0];
		if (current !== undefined) {
			const candidate = current.strip ? line.replace(/^\t+/, '') : line;
			if (candidate !== current.delimiter) {
				body.push(line);
				continue;
			}
			if (!current.prose) bodies.push(body.join('\n'));
			body = [];
			pending.shift();
			continue;
		}
		text.push(line);
		pending.push(...heredocsOn(line, isProseConsumer));
	}
	const unterminated = pending[0];
	if (unterminated !== undefined && !unterminated.prose) bodies.push(body.join('\n'));
	return { text: text.join('\n'), bodies };
}

export const PREFIXES: ReadonlySet<string> = new Set(
	/* dprint-ignore */ [
		'xargs',
		'parallel',
		'command',
		'exec',
		'time',
		'nice',
		'nohup',
		'env',
		'sudo',
	],
);
/** Required option operands for the command wrappers this gate recognizes. */
const PREFIX_VALUE_OPTIONS: ReadonlyMap<string, readonly string[]> = new Map([
	['nice', ['-n', '--adjustment']],
	['env', ['-u', '--unset', '-C', '--chdir', '-a', '--argv0']],
	['exec', ['-a']],
	['time', ['-f', '--format', '-o', '--output']],
	[
		'sudo',
		[
			'-u',
			'--user',
			'-g',
			'--group',
			'-h',
			'--host',
			'-p',
			'--prompt',
			'-C',
			'--close-from',
			'-D',
			'--chdir',
			'-R',
			'--chroot',
			'-T',
			'--command-timeout',
			'-r',
			'--role',
			'-t',
			'--type',
		],
	],
	[
		'xargs',
		[
			'-a',
			'--arg-file',
			'-d',
			'--delimiter',
			'-E',
			'-I',
			'-L',
			'-n',
			'--max-args',
			'-P',
			'--max-procs',
			'-s',
			'--max-chars',
		],
	],
	[
		'parallel',
		[
			'-j',
			'--jobs',
			'-S',
			'--sshlogin',
			'--sshloginfile',
			'-a',
			'--arg-file',
			'--colsep',
			'--delay',
			'--timeout',
			'--joblog',
			'--results',
			'--workdir',
		],
	],
]);

/** Attached operands occupy one word; a required separate operand occupies two. */
export function optionWidth(option: string, values: readonly string[]): number {
	if (option.startsWith('--')) return values.includes(option) ? 2 : 1;
	for (let index = 1; index < option.length; index += 1) {
		if (values.includes(`-${option.charAt(index)}`)) {
			return index === option.length - 1 ? 2 : 1;
		}
	}
	return 1;
}

function afterPrefix(words: readonly string[], start: number, prefix: string): number {
	let index = start;
	while (index < words.length) {
		const word = words[index] ?? '';
		if (word === '--' || (prefix === 'env' && word === '-')) {
			index += 1;
			break;
		}
		if (!word.startsWith('-') || word === '-') break;
		index += optionWidth(word, PREFIX_VALUE_OPTIONS.get(prefix) ?? []);
	}
	// Assignments end env's option processing. A subsequent "--" is then a
	// command name, not another option delimiter. Do not scan past that command.
	if (prefix === 'env' || prefix === 'sudo') {
		while (/^[A-Za-z_][A-Za-z0-9_]*=/.test(words[index] ?? '')) index += 1;
	}
	return Math.min(index, words.length);
}

export function commandIndex(words: readonly string[]): number {
	let index = 0;
	while (/^[A-Za-z_][A-Za-z0-9_]*=/.test(words[index] ?? '')) index += 1;
	while (index < words.length) {
		const prefix = path.basename(words[index] ?? '');
		if (!PREFIXES.has(prefix)) break;
		index = afterPrefix(words, index + 1, prefix);
	}
	return index;
}

export function commandName(segment: Segment): string {
	return path.basename(segment.words[commandIndex(segment.words)] ?? '');
}

// Only unwrap argv launchers. Command strings (eval, --call, env -S) are not
// interpreted here, and an operand containing a reader path is not execution.
const LAUNCHER_VALUES: ReadonlyMap<string, readonly string[]> = new Map([
	[
		'bun',
		['--cwd', '--config', '--env-file', '--preload', '--require', '-r', '--tsconfig-override'],
	],
	[
		'node',
		[
			'--require',
			'-r',
			'--import',
			'--loader',
			'--experimental-loader',
			'--conditions',
			'-C',
			'--env-file',
			'--env-file-if-exists',
			'--input-type',
			'--title',
			'--inspect-port',
			'--debug-port',
			'--inspect-publish-uid',
			'--diagnostic-dir',
			'--redirect-warnings',
			'--report-directory',
			'--report-dir',
			'--report-filename',
			'--report-signal',
			'--cpu-prof-dir',
			'--cpu-prof-name',
			'--cpu-prof-interval',
			'--heap-prof-dir',
			'--heap-prof-name',
			'--heap-prof-interval',
			'--heapsnapshot-signal',
			'--heapsnapshot-near-heap-limit',
			'--max-old-space-size',
			'--max-semi-space-size',
			'--stack-trace-limit',
			'--dns-result-order',
			'--unhandled-rejections',
			'--icu-data-dir',
			'--openssl-config',
			'--tls-cipher-list',
			'--trace-event-categories',
			'--trace-event-file-pattern',
			'--test-name-pattern',
			'--test-skip-pattern',
			'--test-reporter',
			'--test-reporter-destination',
			'--test-concurrency',
			'--test-timeout',
			'--test-shard',
			'--watch-path',
		],
	],
	['tsx', ['--tsconfig', '--require', '-r', '--import']],
	['ts-node', ['--project', '-P', '--require', '-r', '--compiler', '-C']],
	['deno', ['--config', '-c', '--import-map', '--env-file']],
	['run', ['--cwd', '-C']],
	['runner', ['--cwd', '-C']],
	['runner-run', ['--cwd', '-C']],
	['npx', ['--package', '-p', '--workspace', '-w', '--prefix', '--cache', '--registry']],
	['npm', ['--package', '--workspace', '-w', '--prefix', '--cache', '--registry']],
	['bunx', ['--package', '-p', '--cwd']],
]);

export function launcherOperand(words: readonly string[], start: number, launcher: string): number {
	const values = LAUNCHER_VALUES.get(launcher) ?? [];
	let index = start;
	while (index < words.length) {
		const word = words[index] ?? '';
		if (word === '--') return index + 1;
		if (!word.startsWith('-') || word === '-') return index;
		// These launch code strings rather than the following script operand.
		if (
			/^--(?:eval|print|call)(?:=|$)|^-[epc]/.test(word) &&
			!values.some((value) => word === value || (value.length === 2 && word.startsWith(value)))
		) {
			return words.length;
		}
		index += optionWidth(word, values);
	}
	return index;
}
