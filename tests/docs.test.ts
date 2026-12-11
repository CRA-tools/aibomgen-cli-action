import assert from "node:assert";
import fs from "node:fs";
import { it } from "node:test";

it("documents every action.yml input and output in docs/api.md", () => {
  // Top-level keys under inputs: and outputs: are indented by exactly two spaces.
  const names = [...fs.readFileSync("action.yml", "utf8").matchAll(/^ {2}([a-z0-9-]+):\s*$/gm)].map(
    (m) => m[1],
  );
  const api = fs.readFileSync("docs/api.md", "utf8");

  assert.ok(names.length > 30, `parsed only ${names.length} entries from action.yml`);
  assert.deepEqual(
    names.filter((name) => !api.includes(`| \`${name}\` |`)),
    [],
  );
});
