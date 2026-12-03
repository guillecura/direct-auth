/**
 * What a database has to give the server: run a statement, read rows, and run
 * several at once. That is all, so any database a backend has will do:
 *
 *   SQLite      `sqliteSql(db)` over node:sqlite, better-sqlite3 or bun:sqlite
 *               (`direct-auth/sqlite`), a file on a server or a laptop.
 *   D1          `d1Sql(env.DB)`, Cloudflare's (`direct-auth/d1`).
 *   Postgres    `pgSql(client)` over node-postgres, Neon, Vercel Postgres, RDS,
 *               PGlite (`direct-auth/postgres`), or `postgresJsSql(sql)` over
 *               postgres.js, which is what Supabase's Edge Functions use.
 *
 * Queries are written once, with `?` for each value and `{name}` for each table:
 * the store turns `?` into `$1, $2…` on Postgres, and the server turns `{name}`
 * into the table's name with its prefix (`auth_` unless told otherwise), so the
 * tables sit beside an app's own without a clash.
 *
 * Every value is bound, never written into the text. Both rewrites skip what is
 * quoted (strings, quoted names, comments, Postgres' dollar quotes), so a `?` or a
 * `{word}` inside a literal stays what it is.
 */
export interface Sql {
  readonly dialect: "sqlite" | "postgres";
  all<T>(sql: string, params?: readonly unknown[]): Promise<T[]>;
  run(sql: string, params?: readonly unknown[]): Promise<{ changes: number }>;
  /** Several statements, all or none. */
  batch(statements: readonly (readonly [string, readonly unknown[]])[]): Promise<void>;
}

/**
 * Runs `edit` on the parts of a statement that are SQL, and leaves alone what is quoted: `'strings'` (with `''`
 * inside), `"names"`, `-- comments`, `/* comments *\/` and Postgres' `$$dollar quotes$$` / `$tag$…$tag$`.
 */
export function outsideQuotes(sql: string, edit: (code: string) => string): string {
  let out = "";
  let from = 0;
  let i = 0;
  const code = (to: number) => {
    out += edit(sql.slice(from, to));
  };
  const keep = (to: number) => {
    out += sql.slice(i, to);
    i = from = to;
  };
  while (i < sql.length) {
    const c = sql[i]!;
    if (c === "'" || c === '"') {
      code(i);
      let j = i + 1;
      for (;;) {
        const k = sql.indexOf(c, j);
        if (k === -1) {
          j = sql.length;
          break;
        }
        // A doubled quote is the quote itself, inside.
        if (sql[k + 1] === c) {
          j = k + 2;
          continue;
        }
        j = k + 1;
        break;
      }
      keep(j);
    } else if (c === "-" && sql[i + 1] === "-") {
      code(i);
      const k = sql.indexOf("\n", i);
      keep(k === -1 ? sql.length : k);
    } else if (c === "/" && sql[i + 1] === "*") {
      code(i);
      const k = sql.indexOf("*/", i + 2);
      keep(k === -1 ? sql.length : k + 2);
    } else if (c === "$") {
      // `$1` is a placeholder; `$$` and `$tag$` open a dollar quote, closed by the same tag.
      const tag = /^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$/.exec(sql.slice(i))?.[0];
      if (tag) {
        code(i);
        const k = sql.indexOf(tag, i + tag.length);
        keep(k === -1 ? sql.length : k + tag.length);
      } else {
        i += 1;
      }
    } else {
      i += 1;
    }
  }
  code(sql.length);
  return out;
}

/** A table prefix: letters, digits and underscores, short enough for Postgres' 63-byte names with an index's suffix. */
const PREFIX = /^[a-z_][a-z0-9_]{0,39}$/i;

/** The same database with `{name}` written as the prefixed table's name in every statement. */
export function withTables(sql: Sql, prefix: string): Sql {
  if (!PREFIX.test(prefix)) throw new Error(`a table prefix is up to 40 letters, digits and underscores: ${prefix}`);
  const name = (s: string) => outsideQuotes(s, (code) => code.replace(/\{([a-z_]+)\}/g, (_, t: string) => `${prefix}${t}`));
  return {
    dialect: sql.dialect,
    all: (s, p) => sql.all(name(s), p),
    run: (s, p) => sql.run(name(s), p),
    batch: (list) => sql.batch(list.map(([s, p]) => [name(s), p] as const)),
  };
}

// MARK: Reading rows

/**
 * A number as any driver answers it: Postgres drivers give a `bigint` as text (node-postgres, postgres.js) or as a
 * BigInt, SQLite as a number. Times here are milliseconds, well inside what a double holds exactly.
 */
export function num(v: unknown): number {
  if (typeof v === "number") return v;
  if (typeof v === "bigint") return Number(v);
  if (typeof v === "string" && v !== "") return Number(v);
  return 0;
}

export function numOrNull(v: unknown): number | null {
  return v === null || v === undefined ? null : num(v);
}

/** JSON kept as text, read back; anything that isn't an object reads as null. */
export function object<T extends object>(v: unknown): T | null {
  if (typeof v !== "string" || v === "") return null;
  try {
    const parsed = JSON.parse(v) as unknown;
    return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed) ? (parsed as T) : null;
  } catch {
    return null;
  }
}

/**
 * Lists in pieces small enough to bind: D1 takes at most 100 values in one statement, so a statement with a list
 * binds 80 of them and keeps room for the rest.
 */
export const CHUNK = 80;

export function chunks<T>(list: readonly T[], size = CHUNK): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < list.length; i += size) out.push(list.slice(i, i + size));
  return out;
}

/** `?, ?, ?` for a list of `n` values. */
export const marks = (n: number) => Array.from({ length: n }, () => "?").join(", ");
