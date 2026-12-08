import { test } from "node:test";
import assert from "node:assert/strict";
import { COPIES, copies, packageVersion } from "../scripts/version.ts";

test("one version, package.json's, in full wherever it is kept: never a floating one like @0 (scripts/version.ts writes them)", () => {
  const version = packageVersion();
  assert.equal(COPIES.length, 7);
  for (const [file, says] of Object.entries(copies())) {
    assert.deepEqual(says, [version], `${file} says ${says.join(", ") || "no version"}, package.json ${version}`);
  }
});
