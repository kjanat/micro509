import { describe, expect, test } from 'bun:test';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { projectRoot } from '#test/helpers';
import claude from '../.claude/settings.json' with { type: 'json' };
import codex from '../.codex/hooks.json' with { type: 'json' };

// Run the configured command itself. Importing the gate would miss a broken
// checkout path, the wrong entry point, or a mismatch between the two tools.
describe.each([
	['Codex', codex.hooks, {}],
	['Claude', claude.hooks, { CLAUDE_PROJECT_DIR: projectRoot }],
] as const)('%s spec hook', (_, hooks, environment) => {
	function run(command: string, agent?: string) {
		const hook = hooks.PreToolUse[0]?.hooks[0];
		if (!hook) throw new Error('Missing PreToolUse hook');
		const cwd = path.join(projectRoot, 'docs');
		const input = JSON.stringify({
			cwd,
			tool_name: 'Bash',
			tool_input: { command },
			agent_type: agent,
		});
		const result = spawnSync(hook.command, {
			shell: true,
			cwd,
			input,
			encoding: 'utf8',
			env: { PATH: process.env['PATH'], ...environment },
		});
		expect(result.status, result.stderr).toBe(0);
		return result.stdout.trim();
	}

	test('blocks a relative corpus read from a subdirectory', () => {
		const decision = JSON.parse(run('cat rfc/rfc5280.txt'));
		expect(decision.hookSpecificOutput).toMatchObject({
			hookEventName: 'PreToolUse',
			permissionDecision: 'deny',
		});
	});

	test('permits a delegated read and ordinary metadata', () => {
		expect(run('cat rfc/rfc5280.txt', 'spec-lookup')).toBe('');
		expect(run('bun spec list')).toBe('');
	});
});

test('Codex registers the role the gate recognizes', async () => {
	const file = path.join(projectRoot, '.codex/agents/spec-lookup.toml');
	const role = Bun.TOML.parse(await Bun.file(file).text());
	expect(role).toMatchObject({
		name: 'spec-lookup',
		developer_instructions: expect.stringContaining('spec-lookup/SKILL.md'),
	});
});
