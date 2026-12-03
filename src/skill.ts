/**
 * `direct-auth skill`: the coding agents' skill this package ships (skills/direct-auth) copied into the project, where
 * Claude Code looks for skills (.claude/skills/direct-auth), or another agent's folder (`--dir .agents/skills`). A
 * copy there that differs (edited, or an older version's) is replaced only after a yes. `app` and `init` offer it as
 * their last step.
 */

import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { yes, type InitIO } from "./init.ts";

/** The skill as the package has it: one folder up from src/ and dist/ alike. */
export const SKILL_SOURCE = fileURLToPath(new URL("../skills/direct-auth/", import.meta.url));

/** Where Claude Code reads a project's skills. */
export const SKILL_HOME = ".claude/skills";

export interface SkillOptions {
  /** The project's folder. */
  cwd: string;
  /** The skills folder, relative to `cwd` or absolute: `.claude/skills` unless told. */
  dir?: string;
  /** The skill to copy: the package's unless told (a test). */
  source?: string;
}

/** Every file under `dir`, as paths relative to it. */
function files(dir: string, under = ""): string[] {
  return readdirSync(join(dir, under), { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? files(dir, join(under, e.name)) : e.isFile() ? [join(under, e.name)] : [],
  );
}

/** Whether the skill is in `target`: not at all, the same as the package's, or different. */
export function skillState(source: string, target: string): "missing" | "same" | "different" {
  if (!existsSync(join(target, "SKILL.md"))) return "missing";
  const same = files(source).every((f) => existsSync(join(target, f)) && readFileSync(join(target, f)).equals(readFileSync(join(source, f))));
  return same ? "same" : "different";
}

/** The skill copied in: asks before replacing a copy that differs; says where it went. */
export async function installSkill(io: Pick<InitIO, "ask" | "say">, o: SkillOptions): Promise<number> {
  const source = o.source ?? SKILL_SOURCE;
  const target = join(o.cwd, o.dir ?? SKILL_HOME, "direct-auth");
  const shown = relative(o.cwd, target) || ".";
  const state = skillState(source, target);
  if (state === "same") {
    io.say(`  ✓ ${shown}/SKILL.md is there already, this version's.`, "ok");
    return 0;
  }
  if (state === "different") {
    io.say(`  ${shown}/SKILL.md isn't this version's (edited, or older).`, "note");
    if (!(await yes(io, "  Replace it?", false))) {
      io.say("  Left as it is.", "dim");
      return 0;
    }
  }
  for (const f of files(source)) {
    mkdirSync(dirname(join(target, f)), { recursive: true });
    writeFileSync(join(target, f), readFileSync(join(source, f)));
  }
  io.say(`  ✓ The skill is in ${shown}/SKILL.md.`, "ok");
  if (o.dir === undefined) {
    io.say("    Claude Code reads it when a task calls for it.", "dim");
    io.say("    Another agent's folder: npx direct-auth skill --dir .agents/skills", "dim");
  } else io.say(`    An agent that reads skills from ${o.dir} finds it there.`, "dim");
  return 0;
}

/** The last step of `app` and `init`: the skill offered (yes unless told), or nothing said when it is there already. */
export async function offerSkill(io: Pick<InitIO, "ask" | "say">, o: SkillOptions): Promise<void> {
  const target = join(o.cwd, o.dir ?? SKILL_HOME, "direct-auth");
  const state = skillState(o.source ?? SKILL_SOURCE, target);
  if (state === "same") return;
  io.say("");
  if (state === "missing" && !(await yes(io, `The direct-auth skill for coding agents, in ${relative(o.cwd, target)}/?`, true))) return;
  await installSkill(io, o);
}
