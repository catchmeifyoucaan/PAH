import { normalizeWebTargetUrl } from './constants.js';
import { scopeHostState } from './webScope.js';

const MAX_FILE_BYTES = 512 * 1024;
// Keep the JSON-encoded create-scan request below Express's 2 MiB body limit,
// including worst-case escaping of quotes, backslashes, and newlines.
const MAX_TOTAL_BYTES = 800 * 1024;
const METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD']);

function addEndpoint(rows, rawUrl, rawMethod, names, source, filename) {
  const normalized = normalizeWebTargetUrl(rawUrl);
  const method = String(rawMethod || 'GET').toUpperCase();
  if (!normalized || !METHODS.has(method)) return;
  const url = new URL(normalized);
  const params = new Set(
    [...url.searchParams.keys(), ...(Array.isArray(names) ? names : [])].map(String)
  );
  url.search = '';
  const endpoint = {
    url: url.toString(),
    method,
    params: [...params].filter(Boolean),
    source,
    context_file: filename.slice(0, 120),
  };
  const key = `${method} ${endpoint.url}`;
  const existing = rows.get(key);
  if (existing) {
    existing.params = [...new Set([...existing.params, ...endpoint.params])];
    existing.sources = [...new Set([...existing.sources, source])];
  } else {
    rows.set(key, { ...endpoint, sources: [source] });
  }
}

function schemaNames(value, output = []) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return output;
  if (value.properties && typeof value.properties === 'object') output.push(...Object.keys(value.properties));
  if (value.items) schemaNames(value.items, output);
  for (const child of Object.values(value.properties || {})) schemaNames(child, output);
  return output;
}

function bodyNames(value, output = []) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return output;
  for (const [key, child] of Object.entries(value)) {
    output.push(key);
    bodyNames(child, output);
  }
  return output;
}

function graphqlVariableNames(value, output = []) {
  if (typeof value !== 'string') return output;
  for (const match of value.matchAll(/\$([_A-Za-z][_0-9A-Za-z]*)\s*:/g)) output.push(match[1]);
  return output;
}

function graphqlSchemaOperations(source) {
  const operations = [];
  const typePattern = /\btype\s+(Query|Mutation|Subscription)\s*\{([\s\S]*?)\}/g;
  for (const match of source.matchAll(typePattern)) {
    for (const field of match[2].matchAll(/^\s*([_A-Za-z][_0-9A-Za-z]*)\s*(?:\(([^)]*)\))?/gm)) {
      if (field[1].startsWith('__')) continue;
      operations.push(field[1]);
      for (const argument of String(field[2] || '').matchAll(/([_A-Za-z][_0-9A-Za-z]*)\s*:/g)) {
        operations.push(argument[1]);
      }
    }
  }
  return [...new Set(operations)];
}

function openApiBase(server, defaultOrigin) {
  const raw = typeof server?.url === 'string' ? server.url : '';
  if (!raw) return defaultOrigin;
  const templated = raw.replace(/\{([^}]+)\}/g, (_match, name) => {
    const fallback = server?.variables?.[name]?.default;
    return fallback === undefined || fallback === null ? '' : encodeURIComponent(String(fallback));
  });
  try {
    if (templated.startsWith('/') && defaultOrigin) return new URL(templated, defaultOrigin).toString();
    return normalizeWebTargetUrl(templated);
  } catch {
    return null;
  }
}

function openApiEndpoint(path, base) {
  const server = new URL(base);
  const prefix = server.pathname.replace(/\/+$/, '');
  const route = path.startsWith('/') ? path : `/${path}`;
  return new URL(`${prefix}${route}`, `${server.origin}/`).toString();
}

function parseOpenApi(doc, rows, filename, defaultOrigin) {
  if (!doc || typeof doc !== 'object' || !doc.paths || typeof doc.paths !== 'object') return false;
  if (!doc.openapi && !doc.swagger) return false;
  for (const [path, pathItem] of Object.entries(doc.paths)) {
    if (!path.startsWith('/') || !pathItem || typeof pathItem !== 'object') continue;
    for (const [method, operation] of Object.entries(pathItem)) {
      if (!METHODS.has(method.toUpperCase()) || !operation || typeof operation !== 'object') continue;
      const params = [
        ...(Array.isArray(pathItem.parameters) ? pathItem.parameters : []),
        ...(Array.isArray(operation.parameters) ? operation.parameters : []),
      ]
        .map((param) => param?.name)
        .filter(Boolean);
      const content = operation.requestBody?.content || {};
      for (const media of Object.values(content)) params.push(...schemaNames(media?.schema));
      const servers = Array.isArray(operation.servers)
        ? operation.servers
        : Array.isArray(doc.servers)
          ? doc.servers
          : [];
      const base = openApiBase(servers[0], defaultOrigin);
      if (!base) continue;
      addEndpoint(rows, openApiEndpoint(path, base), method, params, 'openapi', filename);
    }
  }
  return true;
}

function postmanUrl(raw) {
  if (typeof raw === 'string') return raw;
  if (!raw || typeof raw !== 'object') return '';
  if (typeof raw.raw === 'string') return raw.raw;
  const protocol = raw.protocol || 'https';
  const host = Array.isArray(raw.host) ? raw.host.join('.') : raw.host;
  const path = Array.isArray(raw.path)
    ? raw.path.map((part) => encodeURIComponent(String(part))).join('/')
    : raw.path || '';
  return host ? `${protocol}://${host}/${path}` : '';
}

function parsePostman(items, rows, filename) {
  if (!Array.isArray(items)) return;
  for (const item of items) {
    if (Array.isArray(item?.item)) parsePostman(item.item, rows, filename);
    const request = item?.request;
    if (!request || typeof request !== 'object') continue;
    const rawUrl = postmanUrl(request.url);
    const params = [];
    if (Array.isArray(request.url?.query)) params.push(...request.url.query.map((entry) => entry?.key).filter(Boolean));
    const body = request.body;
    if (Array.isArray(body?.urlencoded)) params.push(...body.urlencoded.map((entry) => entry?.key).filter(Boolean));
    if (Array.isArray(body?.formdata)) params.push(...body.formdata.map((entry) => entry?.key).filter(Boolean));
    if (body?.mode === 'raw' && typeof body.raw === 'string') {
      try {
        const parsed = JSON.parse(body.raw);
        if (typeof parsed.query === 'string') {
          if (parsed.variables && typeof parsed.variables === 'object' && !Array.isArray(parsed.variables)) {
            params.push(...Object.keys(parsed.variables));
          }
          params.push(...graphqlVariableNames(parsed.query));
        } else {
          params.push(...bodyNames(parsed));
        }
        if (
          typeof parsed.query === 'string' &&
          parsed.variables &&
          typeof parsed.variables === 'object' &&
          !Array.isArray(parsed.variables)
        ) {
          params.push(...Object.keys(parsed.variables));
        }
        if (parsed.operationName) params.push('operationName');
      } catch {
        // Keep only names exposed by the collection structure; discard raw values.
      }
    }
    addEndpoint(rows, rawUrl, request.method, params, 'postman', filename);
  }
}

function xmlText(value) {
  return String(value || '')
    .replaceAll('&amp;', '&')
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&quot;', '"')
    .replaceAll('&apos;', "'");
}

function parseBurp(xml, rows, filename) {
  let count = 0;
  for (const match of xml.matchAll(/<item\b[^>]*>([\s\S]*?)<\/item>/gi)) {
    const item = match[1];
    const urlMatch = item.match(/<url>([\s\S]*?)<\/url>/i);
    if (!urlMatch) continue;
    const rawUrl = xmlText(urlMatch[1].trim());
    const requestMatch = item.match(/<request\b([^>]*)>([\s\S]*?)<\/request>/i);
    let method = 'GET';
    let params = [];
    if (requestMatch) {
      let request = requestMatch[2].trim();
      if (/base64\s*=\s*["']true["']/i.test(requestMatch[1])) {
        try {
          request = Buffer.from(request, 'base64').toString('utf8');
        } catch {
          request = '';
        }
      }
      const requestLine = request.split(/\r?\n/, 1)[0].trim().split(/\s+/);
      if (METHODS.has(String(requestLine[0] || '').toUpperCase())) method = requestLine[0];
      const path = requestLine[1] || '';
      try {
        const parsed = new URL(path, rawUrl);
        params.push(...parsed.searchParams.keys());
      } catch {
        // The URL field remains authoritative when Burp's request line is malformed.
      }
      const body = request
        .split(/\r?\n\r?\n/)
        .slice(1)
        .join('\n\n');
      try {
        params.push(...schemaNames(JSON.parse(body)));
      } catch {
        params.push(...[...new URLSearchParams(body).keys()]);
      }
    }
    addEndpoint(rows, rawUrl, method, params, 'burp', filename);
    count += 1;
  }
  return count > 0;
}

export function parseWebContextFiles(files, scopePolicy) {
  if (files === undefined || files === null) return { endpoints: [], errors: [], excluded: 0, files: [] };
  const errors = [];
  if (!Array.isArray(files)) {
    return { endpoints: [], errors: ['Provide web context files as an array.'], excluded: 0, files: [] };
  }
  const rows = new Map();
  const acceptedFiles = [];
  let totalBytes = 0;
  const defaultHost = (scopePolicy?.hosts || []).find(
    (host) => host.state === 'attackable' && !host.value.startsWith('*.')
  )?.value;
  const defaultOrigin = defaultHost ? `https://${defaultHost}/` : null;
  for (const [index, file] of files.entries()) {
    const filename = typeof file?.filename === 'string' ? file.filename.split(/[\\/]/).pop() : `context-${index + 1}`;
    const content = typeof file?.content === 'string' ? file.content : '';
    const byteLength = Buffer.byteLength(content, 'utf8');
    totalBytes += byteLength;
    if (!content || byteLength > MAX_FILE_BYTES || totalBytes > MAX_TOTAL_BYTES) {
      errors.push(`${filename}: file is empty or exceeds the context upload size limit.`);
      continue;
    }
    let parsed = false;
    const rowCountBefore = rows.size;
    const errorCountBefore = errors.length;
    try {
      const json = JSON.parse(content);
      parsed = parseOpenApi(json, rows, filename, defaultOrigin);
      if (!parsed && Array.isArray(json?.log?.entries)) {
        for (const entry of json.log.entries) {
          const request = entry?.request;
          if (!request) continue;
          const params = [
            ...(request.queryString || []).map((item) => item?.name),
            ...(request.postData?.params || []).map((item) => item?.name),
          ].filter(Boolean);
          if (typeof request.postData?.text === 'string') {
            try {
              const parsedBody = JSON.parse(request.postData.text);
              if (typeof parsedBody.query === 'string') {
                if (
                  parsedBody.variables &&
                  typeof parsedBody.variables === 'object' &&
                  !Array.isArray(parsedBody.variables)
                ) {
                  params.push(...Object.keys(parsedBody.variables));
                }
                params.push(...graphqlVariableNames(parsedBody.query));
              } else {
                params.push(...bodyNames(parsedBody));
              }
              if (
                typeof parsedBody.query === 'string' &&
                parsedBody.variables &&
                typeof parsedBody.variables === 'object' &&
                !Array.isArray(parsedBody.variables)
              ) {
                params.push(...Object.keys(parsedBody.variables));
              }
              if (parsedBody.operationName) params.push('operationName');
            } catch {
              // Raw values are deliberately discarded.
            }
          }
          addEndpoint(rows, request.url, request.method, params, 'har', filename);
        }
        parsed = true;
      }
      if (!parsed && Array.isArray(json?.item)) {
        parsePostman(json.item, rows, filename);
        parsed = true;
      }
      if (!parsed && (json?.__schema || json?.data?.__schema)) {
        const introspection = json.__schema || json.data.__schema;
        const operationNames = (introspection.types || [])
          .filter((type) => ['Query', 'Mutation', 'Subscription'].includes(type?.name))
          .flatMap((type) => (type.fields || []).map((field) => field?.name).filter(Boolean));
        if (defaultOrigin) {
          addEndpoint(
            rows,
            new URL('/graphql', defaultOrigin).toString(),
            'POST',
            operationNames,
            'graphql_schema',
            filename
          );
          parsed = true;
        } else {
          errors.push(
            `${filename}: GraphQL schema has no endpoint URL; include an exact in-scope target or an observed GraphQL request from HAR or Postman.`
          );
        }
      }
    } catch {
      if (/<items\b/i.test(content)) parsed = parseBurp(content, rows, filename);
      else {
        const operations = graphqlSchemaOperations(content);
        if (operations.length) {
          if (defaultOrigin) {
            addEndpoint(
              rows,
              new URL('/graphql', defaultOrigin).toString(),
              'POST',
              operations,
              'graphql_schema',
              filename
            );
            parsed = true;
          } else {
            errors.push(
              `${filename}: GraphQL schema has no endpoint URL; include an exact in-scope target or an observed GraphQL request from HAR or Postman.`
            );
          }
        }
      }
    }
    if (!parsed && errors.length === errorCountBefore)
      errors.push(`${filename}: unsupported or unrecognized HAR, OpenAPI, Postman, or Burp export.`);
    else acceptedFiles.push({ filename: filename.slice(0, 120), endpoints: Math.max(0, rows.size - rowCountBefore) });
  }
  const allEndpoints = [...rows.values()];
  const endpoints = allEndpoints.filter((endpoint) => {
    try {
      const host = new URL(endpoint.url).hostname.toLowerCase();
      return scopeHostState(scopePolicy, host) === 'attackable';
    } catch {
      return false;
    }
  });
  return { endpoints, errors, excluded: allEndpoints.length - endpoints.length, files: acceptedFiles };
}
