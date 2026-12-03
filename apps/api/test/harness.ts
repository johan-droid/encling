import { createRequire } from "node:module";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite");

export const MIGRATIONS_DIR = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "migrations"
);

/**
 * Every migration in lexical order. Reading the directory (instead of a hardcoded
 * list) means a newly added migration is exercised by every test that uses this
 * harness — the previous per-file lists silently skipped 0004 and would have
 * missed the audit-column migration entirely.
 */
export function migrationFiles(): string[] {
  return readdirSync(MIGRATIONS_DIR)
    .filter((f) => f.endsWith(".sql"))
    .sort();
}

/**
 * Disposable in-memory D1 stand-in backed by node:sqlite. `batch()` runs inside
 * BEGIN IMMEDIATE/COMMIT so tests verify real transactional behaviour (a failed
 * statement rolls back every earlier statement in the batch).
 */
export function createSqliteD1(): D1Database {
  const sqlite = new DatabaseSync(":memory:");
  sqlite.exec("PRAGMA foreign_keys = ON;");

  for (const file of migrationFiles()) {
    sqlite.exec(readFileSync(join(MIGRATIONS_DIR, file), "utf8"));
  }

  return {
    prepare(sql: string) {
      let args: unknown[] = [];
      const stmt = sqlite.prepare(sql);
      return {
        bind(...params: unknown[]) {
          args = params;
          return this;
        },
        async first<T>() {
          const row = stmt.get(...(args as never[])) as T | undefined;
          return row ?? null;
        },
        async all<T>() {
          const results = stmt.all(...(args as never[])) as T[];
          return { results, success: true, meta: {} };
        },
        async run() {
          const info = stmt.run(...(args as never[]));
          return { success: true, meta: info };
        },
      };
    },
    async batch(statements: Array<{ run(): Promise<unknown> }>) {
      const results: unknown[] = [];
      sqlite.exec("BEGIN IMMEDIATE");
      try {
        for (const s of statements) {
          results.push(await s.run());
        }
        sqlite.exec("COMMIT");
      } catch (err) {
        sqlite.exec("ROLLBACK");
        throw err;
      }
      return results;
    },
  } as unknown as D1Database;
}
