/**
 * The package's version is package.json's, and this writes it everywhere else it is kept, so a release bumps one
 * number. `npm version` runs it (the `version` script) right after it bumps package.json:
 *
 *   npm version patch          # x.y.z → x.y.(z+1) here too, committed and tagged v<version>
 *   node scripts/version.ts    # writes package.json's version again, if one was edited by hand
 *
 * The copies: the docs' imports, in full (`npm:direct-auth@0.1.1`, never a floating `@0`, so what a reader copies is
 * what was released), the README's JitPack line, the Docker and Cloudflare examples' dependency, the Swift package's line and the
 * Android client's version (which the CLI reads, src/apps.ts). `test/version.test.ts` fails when any of them disagrees
 * with package.json.
 */
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const ROOT = new URL("../", import.meta.url);

/** Each file that keeps a copy of the version, and where in it: the pattern's group, at every place it matches. */
export const COPIES: readonly { file: string; pattern: RegExp }[] = [
  { file: "README.md", pattern: /direct-auth(?:@|:v)([0-9][0-9A-Za-z.-]*)/g },
  { file: "skills/direct-auth/SKILL.md", pattern: /direct-auth@([0-9][0-9A-Za-z.-]*)/g },
  { file: "examples/supabase/functions/auth/index.ts", pattern: /direct-auth@([0-9][0-9A-Za-z.-]*)/g },
  { file: "examples/docker/Dockerfile", pattern: /direct-auth@([0-9][0-9A-Za-z.-]*)/g },
  { file: "examples/cloudflare/package.json", pattern: /"direct-auth": "\^([0-9][0-9A-Za-z.-]*)"/g },
  { file: "Package.swift", pattern: /direct-auth", from: "([0-9][0-9A-Za-z.-]*)"/g },
  { file: "clients/android/gradle.properties", pattern: /^version=([0-9][0-9A-Za-z.-]*)$/gm },
];

/** package.json's version. */
export const packageVersion = (): string => (JSON.parse(readFileSync(new URL("package.json", ROOT), "utf8")) as { version: string }).version;

/** The versions each copy says, by file: one where it agrees with itself, none where the pattern is not found. */
export function copies(): Record<string, string[]> {
  return Object.fromEntries(
    COPIES.map(({ file, pattern }) => [file, [...new Set([...readFileSync(new URL(file, ROOT), "utf8").matchAll(pattern)].map((m) => m[1] ?? ""))]]),
  );
}

/** Writes `version` into every copy; answers the files it changed. Throws when a copy's pattern is not found. */
export function write(version: string): string[] {
  if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version)) throw new Error(`not a version: ${version}`);
  const changed: string[] = [];
  for (const { file, pattern } of COPIES) {
    const url = new URL(file, ROOT);
    const text = readFileSync(url, "utf8");
    if (!text.match(pattern)) throw new Error(`${file}: no version where scripts/version.ts looks for it (${pattern})`);
    const next = text.replace(pattern, (whole, old: string) => whole.replace(old, version));
    if (next === text) continue;
    writeFileSync(url, next);
    changed.push(file);
  }
  return changed;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const version = packageVersion();
  const changed = write(version);
  // Under `npm version`, what this wrote goes into the same commit as package.json.
  if (process.env.npm_lifecycle_event === "version") execFileSync("git", ["add", "--", ...COPIES.map((c) => c.file)], { cwd: fileURLToPath(ROOT) });
  console.log(JSON.stringify({ version, changed }));
}
