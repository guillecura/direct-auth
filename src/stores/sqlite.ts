import type { Sql } from "../db/sql.ts";

/**
 * The shape the three synchronous SQLite drivers share: Node's own `node:sqlite`
 * (`DatabaseSync`), `better-sqlite3` and Bun's `bun:sqlite`. Whichever the backend
 * has, it is passed in as it is.
 */
export interface SqliteLike {
  prepare(sql: string): {
    all(...params: never[]): unknown[];
    run(...params: never[]): { changes: number | bigint };
  };
  exec(sql: string): unknown;
}

/** What SQLite binds: numbers for booleans, null for nothing (node:sqlite refuses both `true` and `undefined`). */
const values = (params: readonly unknown[]) =>
  params.map((v) => (typeof v === "boolean" ? Number(v) : v === undefined ? null : v)) as never[];

/**
 * A store on a SQLite database the caller opened. The drivers are synchronous, so a
 * batch runs from `begin` to `commit` with nothing else in between.
 */
export function sqliteSql(db: SqliteLike): Sql {
  return {
    dialect: "sqlite",
    async all<T>(sql: string, params: readonly unknown[] = []) {
      return db.prepare(sql).all(...values(params)) as T[];
    },
    async run(sql, params = []) {
      return { changes: Number(db.prepare(sql).run(...values(params)).changes) };
    },
    async batch(statements) {
      if (!statements.length) return;
      db.exec("begin");
      try {
        for (const [sql, params] of statements) db.prepare(sql).run(...values(params));
        db.exec("commit");
      } catch (e) {
        db.exec("rollback");
        throw e;
      }
    },
  };
}

/**
 * A SQLite file opened with the runtime's own driver, nothing to install: `node:sqlite` on Node and Deno,
 * `bun:sqlite` on Bun. `":memory:"` keeps it in memory, which is what the tests use.
 */
export async function openSqlite(path: string): Promise<Sql & { close(): void }> {
  if ("Bun" in globalThis) {
    const { Database } = await import(/* bun */ "bun:sqlite" as string);
    const db = new Database(path);
    db.exec("pragma journal_mode = wal; pragma busy_timeout = 5000;");
    return { ...sqliteSql(db as SqliteLike), close: () => db.close() };
  }
  const { DatabaseSync } = await import("node:sqlite");
  const db = new DatabaseSync(path);
  db.exec("pragma journal_mode = wal; pragma busy_timeout = 5000;");
  return { ...sqliteSql(db as unknown as SqliteLike), close: () => db.close() };
}
