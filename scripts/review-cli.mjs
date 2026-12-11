import { readFile } from 'node:fs/promises';

async function readJson(path) {
  return JSON.parse((await readFile(path, 'utf8')).replace(/^\uFEFF/, ''));
}

export async function runReviewCommand(args, env = process.env, fetchImpl = fetch) {
  const [command, id, file, extra] = args;
  const base = (env.OPEN_KRITT_API_URL || `http://127.0.0.1:${env.BACKEND_PORT || 3002}`).replace(/\/$/, '');
  let path = '';
  let body;
  if (command === 'create' && id && !file) body = await readJson(id);
  else if (['list', 'options'].includes(command) && !id) path = command === 'options' ? '/options' : '';
  else if (['show', 'export'].includes(command) && id && !file)
    path = `/${encodeURIComponent(id)}${command === 'export' ? '/export' : ''}`;
  else if (command === 'add' && id && file && !extra) {
    path = `/${encodeURIComponent(id)}/artifacts`;
    body = await readJson(file);
  } else if (
    ['pause', 'resume', 'cancel', 'accept', 'request_changes'].includes(command) &&
    id &&
    !extra &&
    (!file || command === 'resume')
  ) {
    path = `/${encodeURIComponent(id)}/actions`;
    body = { ...(file ? await readJson(file) : {}), action: command };
  } else throw new Error('Invalid review command. Run ./kritt help review.');

  const response = await fetchImpl(`${base}/api/reviews${path}`, {
    method: body === undefined ? 'GET' : 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(15000),
  });
  const result = await response.json();
  if (!response.ok)
    throw new Error(
      result.errors?.map(({ message }) => message).join(' ') || result.error || `HTTP ${response.status}`
    );
  return result;
}
