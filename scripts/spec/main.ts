import { arg, CLIError, cli, command, flag, isMainModule } from '@kjanat/dreamcli';
import { fetchCommand } from '../fetch-spec.bun.ts';
import { discover, findHeading, loadDocument, resolveReference, sectionLines } from './corpus.ts';
import { readWindow } from './read-window.ts';
import { renderHeadings, renderList, renderSearch, renderSection } from './render.ts';
import { censusCommand, statusCommand } from './research-commands.ts';
import { searchCorpus } from './search.ts';

export { censusCommand, statusCommand } from './research-commands.ts';

export const listCommand = command('list')
	.description('List every vendored standards document with a stable id and its metadata')
	.example('spec list', 'Show the whole corpus')
	.example('spec list --json', 'Emit the corpus as machine-readable JSON')
	.action(({ out }) => renderList(out, discover().map(loadDocument)));

export const headingsCommand = command('headings')
	.description('Print the section outline of one document')
	.example('spec headings rfc5280 --depth 3', 'Outline RFC 5280 three levels deep')
	.arg('doc', arg.string().describe('Document id from `spec list`, or a bare RFC number'))
	.flag(
		'depth',
		flag.number({ int: true, min: 1 }).default(2).describe('Deepest heading level to print'),
	)
	.action(({ args, flags, out }) => {
		const document = loadDocument(resolveReference(discover(), args.doc));
		renderHeadings(out, document, flags.depth);
	});

export const readCommand = command('read')
	.description('Print one whole section body, free of page headers and footers')
	.example('spec read rfc5280 5.1.2.5', 'Read the nextUpdate section of RFC 5280')
	.example('spec read 9608 4', 'Read section 4 of RFC 9608 by bare number')
	.arg('doc', arg.string().describe('Document id from `spec list`, or a bare RFC number'))
	.arg('section', arg.string().describe('Section number such as 5.1.2.5, or heading text'))
	.flag(
		'offset',
		flag.number({ int: true, min: 0 }).default(0).describe('Skip this many section source lines'),
	)
	.flag(
		'limit',
		flag
			.number({ int: true, min: 1 })
			.describe('Maximum section source lines; omitted reads the whole section'),
	)
	.flag('raw', flag.boolean().describe('Keep the original line breaks and indentation'))
	.flag(
		'lines',
		flag.boolean().describe('Label paragraphs or raw lines with original source ranges'),
	)
	.action(({ args, flags, out }) => {
		const document = loadDocument(resolveReference(discover(), args.doc));
		const heading = findHeading(document, args.section);
		const window = readWindow(sectionLines(document, heading), flags.offset, flags.limit);
		renderSection(out, document, heading, window, flags);
	});

function compile(pattern: string, ignoreCase: boolean): RegExp {
	if (pattern.trim() === '') {
		throw new CLIError('search needs a pattern', {
			code: 'SPEC_PATTERN_INVALID',
			suggest: 'pass one or more terms, for example `bun spec search nextUpdate`',
		});
	}
	try {
		return new RegExp(pattern, ignoreCase ? 'i' : '');
	} catch (cause) {
		throw new CLIError(`invalid search pattern: ${pattern}`, {
			code: 'SPEC_PATTERN_INVALID',
			suggest: 'escape regular-expression metacharacters, or quote the pattern',
			cause,
		});
	}
}

export const searchCommand = command('search')
	.description('Search the corpus and report the enclosing section of every match')
	.example('spec search nextUpdate --context 2', 'Find excerpts; use census for complete discovery')
	.example('spec search "MUST NOT" --doc rfc6960', 'Search one document')
	.arg('terms', arg.string().variadic().describe('Pattern, matched as a regular expression'))
	.flag('doc', flag.string().describe('Restrict the search to one document id'))
	.flag(
		'context',
		flag
			.number({ int: true, min: 0 })
			.default(0)
			.alias('C')
			.describe('Lines of context to show around each match'),
	)
	.flag('ignore-case', flag.boolean().alias('i').describe('Match without regard to case'))
	.flag(
		'limit',
		flag.number({ int: true, min: 1 }).default(200).describe('Maximum matches to report'),
	)
	.action(({ args, flags, out }) => {
		const source = args.terms.join(' ');
		const pattern = compile(source, flags['ignore-case']);
		renderSearch(out, source, searchCorpus(pattern, flags), flags.limit);
	});

export const specCli = cli('spec')
	.description('Read and research the vendored standards corpus under docs/')
	.command(listCommand)
	.command(statusCommand)
	.command(censusCommand)
	.command(headingsCommand)
	.command(readCommand)
	.command(searchCommand)
	.command(fetchCommand);

if (isMainModule(import.meta)) await specCli.run();
