import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rmdir, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { delimiter, isAbsolute, join } from 'node:path';

export const CODEX_REVIEW_MODEL = 'gpt-6-luna';
export const CODEX_REVIEW_EFFORT = 'medium';

const DISABLED_FEATURES = [
  'shell_tool',
  'unified_exec',
  'browser_use',
  'in_app_browser',
  'apps',
  'multi_agent',
  'computer_use',
  'hooks',
];
const QUESTIONS = {
  type: 'object',
  additionalProperties: false,
  required: ['questions'],
  properties: {
    questions: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['text', 'evidenceIds'],
        properties: { text: { type: 'string' }, evidenceIds: { type: 'array', items: { type: 'string' } } },
      },
    },
  },
};

function command(env) {
  if (process.platform !== 'win32') return ['codex'];
  for (const directory of (env.Path ?? env.PATH ?? '').split(delimiter).filter(isAbsolute)) {
    const exe = join(directory, 'codex.exe');
    if (existsSync(exe)) return [exe];
    const entry = join(directory, 'node_modules', '@openai', 'codex', 'bin', 'codex.js');
    if (existsSync(entry)) return [process.execPath, entry];
  }
  throw new Error('Install the Codex CLI on the Reviews backend host.');
}

function run(cwd, env, args, prompt, signal) {
  const [binary, ...prefix] = command(env);
  const cleanEnv = Object.fromEntries(
    Object.entries(env).filter(
      ([key]) => !/^(?:OPENAI_API_KEY|CODEX_API_KEY|OPEN_KRITT_REVIEW_.*(?:KEY|TOKEN))$/i.test(key)
    )
  );
  return new Promise((resolve, reject) => {
    const child = spawn(binary, [...prefix, ...args], {
      cwd,
      env: cleanEnv,
      signal,
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'ignore'],
    });
    let stdout = '';
    child.stdout.setEncoding('utf8').on('data', (part) => {
      stdout += part;
      if (stdout.length > 512 * 1024) child.kill();
    });
    child.stdin.on('error', () => {});
    child.on('error', (error) => {
      if (error.name !== 'AbortError') reject(error);
    });
    child.on('close', (code) => {
      const events = stdout.split('\n').flatMap((line) => {
        try {
          return [JSON.parse(line)];
        } catch {
          return [];
        }
      });
      if (code !== 0) {
        const detail = events
          .filter(({ type }) => ['error', 'turn.failed'].includes(type))
          .map((event) => event.message ?? event.error?.message)
          .join(' ');
        if (/not supported|not available|does not exist/i.test(detail))
          return reject(new Error('The signed-in account cannot use GPT-6 Luna in Codex.'));
        if (/unauthorized|log in|login|authentication|401/i.test(detail))
          return reject(new Error('Run codex login on the Reviews backend host.'));
        return reject(
          Object.assign(new Error('The Codex Reviews request failed or reached its time limit.'), {
            transient: Boolean(signal?.aborted || /429|rate limit|timeout|connection|unavailable/i.test(detail)),
          })
        );
      }
      const usage = events.findLast(({ type }) => type === 'turn.completed')?.usage;
      if (!usage) return reject(new Error('Codex did not record a completed review response.'));
      return resolve(usage.input_tokens + usage.output_tokens);
    });
    child.stdin.end(prompt);
  });
}

export async function codexReview(prompt, signal, env) {
  const directory = await mkdtemp(join(tmpdir(), 'open-kritt-codex-review-'));
  const schema = join(directory, 'schema.json');
  const output = join(directory, 'result.json');
  try {
    await writeFile(schema, JSON.stringify(QUESTIONS));
    const args = [
      'exec',
      '--json',
      '--ignore-user-config',
      '--ignore-rules',
      '--skip-git-repo-check',
      '--ephemeral',
      '--sandbox',
      'read-only',
      '-m',
      CODEX_REVIEW_MODEL,
      '-c',
      'model_provider="openai"',
      '-c',
      `model_reasoning_effort="${CODEX_REVIEW_EFFORT}"`,
      '-c',
      'web_search="disabled"',
      ...DISABLED_FEATURES.flatMap((feature) => ['--disable', feature]),
      '--output-schema',
      schema,
      '-o',
      output,
      '-',
    ];
    const tokens = await run(directory, env, args, prompt, signal);
    return { text: await readFile(output, 'utf8'), tokens };
  } finally {
    await Promise.allSettled([unlink(schema), unlink(output)]);
    await rmdir(directory).catch(() => {});
  }
}
