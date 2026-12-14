// Property-based tests (fuzzing) with fast-check: arbitrary action inputs against the helpers that turn them into CLI arguments and paths.
import fc from "fast-check";
import assert from "node:assert";
import path from "node:path";
import { describe, it } from "node:test";
import type { AIBoMGenCommand } from "../src/AIBoMGen";
import { __test } from "../src/github/AIBoMGenGithubAction";

const COMMANDS: AIBoMGenCommand[] = [
  "scan",
  "generate",
  "validate",
  "completeness",
  "vuln-scan",
  "merge",
];
const INPUTS = [
  "log-level",
  "config",
  "spec-version",
  "hf-timeout",
  "hf-mode",
  "format",
  "no-security-scan",
  "scan-input",
  "generate-model-ids",
  "validate-input",
  "validate-strict",
  "validate-fail-severity",
  "validate-min-score",
  "completeness-input",
  "vuln-scan-input",
  "vuln-scan-enrich",
  "merge-aibom-files",
  "merge-sbom-file",
  "merge-output-file",
  "merge-deduplicate",
];
// A list item: anything except the separators parseListInput splits on.
const item = fc
  .string({ minLength: 1 })
  .filter((s) => !/[\n,]/.test(s) && s.trim() === s && s !== "");

describe("fuzz: parseListInput", () => {
  it("returns trimmed, non-empty, unique items without separators", () => {
    fc.assert(
      fc.property(fc.string(), (raw) => {
        const items = __test.parseListInput("x", () => raw);
        assert.equal(new Set(items).size, items.length);
        for (const v of items) {
          assert.ok(v.length > 0 && v === v.trim() && !/[\n,]/.test(v));
        }
      }),
    );
  });

  it("keeps every item it was given", () => {
    fc.assert(
      fc.property(fc.array(item), (list) => {
        assert.deepEqual(
          __test.parseListInput("x", () => list.join("\n")),
          [...new Set(list)],
        );
      }),
    );
  });
});

describe("fuzz: buildCommandArgs", () => {
  it("rejects bad input with an Error, and never puts the HF token in argv", () => {
    const token = fc.stringMatching(/^hf_[A-Za-z0-9]{8,24}$/);
    // Mix valid values in, so most runs get past input validation to the argv checks.
    const valid = fc.constantFrom(
      "json",
      "xml",
      "true",
      "false",
      "debug",
      "dummy",
      "high",
      "0.5",
      "30",
    );
    const inputs = fc.dictionary(fc.constantFrom(...INPUTS), fc.oneof(valid, fc.string()), {
      maxKeys: INPUTS.length,
    });
    fc.assert(
      fc.property(fc.constantFrom(...COMMANDS), token, inputs, (command, hfToken, values) => {
        fc.pre(!Object.values(values).some((v) => v.includes(hfToken)));
        const map: Record<string, string> = { ...values, "hf-token": hfToken };
        let result;
        try {
          result = __test.buildCommandArgs(
            command,
            (n) => map[n] ?? "",
            () => {},
          );
        } catch (err) {
          assert.ok(err instanceof Error, `threw a non-Error: ${String(err)}`);
          return;
        }
        assert.equal(result.env.HF_TOKEN, hfToken);
        for (const args of result.argsList) {
          assert.equal(args[0], "--no-input");
          assert.ok(!args.some((a) => a.includes(hfToken)), "HF token leaked into argv");
        }
      }),
      { numRuns: 2000 },
    );
  });

  it("passes each validate input as one argument, unchanged", () => {
    fc.assert(
      fc.property(fc.uniqueArray(item, { minLength: 1, maxLength: 5 }), (files) => {
        const map: Record<string, string> = { "validate-input": files.join(",") };
        const { argsList } = __test.buildCommandArgs(
          "validate",
          (n) => map[n] ?? "",
          () => {},
        );
        assert.equal(argsList.length, files.length);
        argsList.forEach((args, i) => {
          assert.equal(args[args.indexOf("--input") + 1], files[i]);
        });
      }),
    );
  });
});

describe("fuzz: getArtifactRootDir", () => {
  it("returns a directory that contains every file", () => {
    const segment = fc
      .stringMatching(/^[A-Za-z0-9._-]{1,8}$/)
      .filter((s) => s !== "." && s !== "..");
    const file = fc.array(segment, { minLength: 1, maxLength: 5 }).map((p) => path.join(...p));
    fc.assert(
      fc.property(fc.array(file, { minLength: 1, maxLength: 6 }), (files) => {
        const root = __test.getArtifactRootDir(files);
        for (const f of files) {
          const rel = path.relative(root, path.resolve(f));
          assert.ok(
            !rel.split(path.sep).includes("..") && !path.isAbsolute(rel),
            `${f} outside ${root}`,
          );
        }
      }),
    );
  });
});

describe("fuzz: getReleaseAssetName", () => {
  it("names a GoReleaser archive for any release version", () => {
    const version = fc.tuple(fc.nat(99), fc.nat(99), fc.nat(99)).map((v) => `v${v.join(".")}`);
    const platform = fc.constantFrom("linux", "darwin", "win32");
    const arch = fc.constantFrom("x64", "arm64");
    fc.assert(
      fc.property(version, platform, arch, (v, p, a) => {
        assert.match(
          __test.getReleaseAssetName(v, p, a),
          /^aibomgen-cli_\d+\.\d+\.\d+_(linux|darwin|windows)_(amd64|arm64)\.(tar\.gz|zip)$/,
        );
      }),
    );
  });
});
