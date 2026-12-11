// Applies the database schema (database/init/*.sql) idempotently against
// DATABASE_URL.
//
// The Postgres container runs database/init/*.sql automatically ONLY on a fresh
// data volume. If you already have a persisted ./.data/postgres that predates the
// init scripts, the tables won't exist — this recreates them. Every statement in
// the init SQL is guarded (CREATE ... IF NOT EXISTS / ADD COLUMN IF NOT EXISTS),
// so running this repeatedly is safe.
//
//   npm run migrate
//
// The backend container also runs this on startup so `docker compose up` just works.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { prisma } from '../src/db.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// Where to find the init SQL: mounted into the container at /app/database-init,
// or in the repo at ../../database/init for local runs.
const CANDIDATE_DIRS = ['/app/database-init', path.resolve(__dirname, '../../database/init')];

function findSqlDir() {
  for (const d of CANDIDATE_DIRS) {
    if (fs.existsSync(d) && fs.statSync(d).isDirectory()) {
      const hasSql = fs.readdirSync(d).some((f) => f.endsWith('.sql'));
      if (hasSql) return d;
    }
  }
  return null;
}

// Split a SQL file into individual statements respecting dollar-quoting and
// string literals so that semicolons inside $tag$...$tag$ or '...' are not
// treated as statement separators.
function splitStatements(sql) {
  const normalized = sql.replace(/\r\n?/g, '\n');
  const statements = [];
  let current = '';
  let i = 0;

  while (i < normalized.length) {
    // Line comment
    if (normalized[i] === '-' && normalized[i + 1] === '-') {
      const end = normalized.indexOf('\n', i);
      i = end === -1 ? normalized.length : end + 1;
      continue;
    }

    // Single-quoted string
    if (normalized[i] === "'") {
      current += "'";
      i++;
      while (i < normalized.length) {
        current += normalized[i];
        if (normalized[i] === "'" && normalized[i - 1] !== '\\') {
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    // Dollar-quoting: $tag$...$tag$
    if (normalized[i] === '$') {
      i++;
      let tag = '';
      while (i < normalized.length && normalized[i] !== '$') {
        tag += normalized[i];
        i++;
      }
      if (i < normalized.length && normalized[i] === '$') {
        // Found opening $tag$
        const openTag = '$' + tag + '$';
        const closeTag = '$' + tag + '$';
        current += openTag;
        i++;
        // Find closing $tag$
        const closePos = normalized.indexOf(closeTag, i);
        if (closePos !== -1) {
          current += normalized.slice(i, closePos + closeTag.length);
          i = closePos + closeTag.length;
        } else {
          // No closing tag found, keep rest as-is
          current += normalized.slice(i);
          i = normalized.length;
        }
      } else {
        // Not dollar-quoting, just a lone $
        current += '$' + tag;
      }
      continue;
    }

    // Semicolon — end of statement
    if (normalized[i] === ';') {
      const trimmed = current.trim();
      if (trimmed) {
        statements.push(trimmed);
      }
      current = '';
      i++;
      continue;
    }

    current += normalized[i];
    i++;
  }

  // Final statement
  const trimmed = current.trim();
  if (trimmed) {
    statements.push(trimmed);
  }

  return statements;
}

async function main() {
  const dir = findSqlDir();
  if (!dir) {
    console.error('Could not locate database/init SQL files. Looked in:', CANDIDATE_DIRS);
    process.exit(1);
  }
  const files = fs
    .readdirSync(dir)
    .filter((f) => f.endsWith('.sql'))
    .sort();
  console.log(`Applying schema from ${dir}: ${files.join(', ')}`);

  // The migrations are deliberately idempotent. PostgreSQL emits a NOTICE for
  // every existing table, column, and index on each backend restart; suppress
  // those expected notices while preserving warnings and errors.
  await prisma.$executeRawUnsafe("SET client_min_messages = 'warning'");

  for (const file of files) {
    const sql = fs.readFileSync(path.join(dir, file), 'utf8');
    const statements = splitStatements(sql);
    for (const stmt of statements) {
      await prisma.$executeRawUnsafe(stmt);
    }
    console.log(`  ✓ ${file} (${statements.length} statements)`);
  }
  console.log('Schema is up to date.');
}

main()
  .catch((e) => {
    console.error(e);
    process.exit(1);
  })
  .finally(() => prisma.$disconnect());
