import assert from "node:assert";
import { createHash } from "node:crypto";
import path from "node:path";
import { beforeEach, describe, it } from "node:test";
import { __test } from "../src/github/AIBoMGenGithubAction";

let inputMap: Record<string, string>;
const getInput = (name: string) => inputMap[name] ?? "";
const build = (command: Parameters<typeof __test.buildCommandArgs>[0]) =>
  __test.buildCommandArgs(command, getInput, () => {});

describe("AIBoMGen Action command argument builder", () => {
  beforeEach(() => {
    inputMap = {};
  });

  it("builds scan args with defaults", () => {
    inputMap["scan-input"] = "./repo";

    const result = build("scan");

    assert.deepEqual(result.argsList, [
      ["--no-input", "scan", "--input", "./repo", "--format", "json", "--hf-mode", "online"],
    ]);
    assert.equal(result.outputSuffix, ".aibom.cdx.json");
    assert.deepEqual(result.env, {});
  });

  it("omits --input for an offline dummy scan, which the CLI refuses with a directory", () => {
    inputMap["scan-input"] = "./repo";
    inputMap["hf-mode"] = "dummy";

    assert.deepEqual(build("scan").argsList, [
      ["--no-input", "scan", "--format", "json", "--hf-mode", "dummy"],
    ]);
  });

  it("rejects the removed auto format", () => {
    inputMap.format = "auto";
    assert.throws(() => build("scan"), /format.*json, xml/i);
  });

  it("passes the HF token as env, never as an argument, and masks it", () => {
    inputMap["hf-token"] = "hf_secret";
    const secrets: string[] = [];

    const result = __test.buildCommandArgs("scan", getInput, (s) => secrets.push(s));

    assert.deepEqual(result.env, { HF_TOKEN: "hf_secret" });
    assert.equal(result.argsList.flat().includes("hf_secret"), false);
    assert.deepEqual(secrets, ["hf_secret"]);
  });

  it("maps log-level to the v0.3.0 verbosity flags", () => {
    inputMap["log-level"] = "quiet";
    assert.deepEqual(build("scan").argsList[0].slice(0, 2), ["--no-input", "--quiet"]);
    inputMap["log-level"] = "debug";
    assert.deepEqual(build("scan").argsList[0].slice(0, 2), ["--no-input", "-vv"]);
  });

  it("requires model IDs for generate", () => {
    assert.throws(() => build("generate"), /generate-model-ids.*required.*command=generate/i);
  });

  it("builds generate args with multiple model IDs and options", () => {
    inputMap["generate-model-ids"] = "gpt2,google-bert/bert-base-uncased";
    inputMap["no-security-scan"] = "true";
    inputMap["spec-version"] = "1.6";
    inputMap["hf-timeout"] = "30";
    inputMap.format = "xml";

    const result = build("generate");

    assert.deepEqual(result.argsList[0], [
      "--no-input",
      "generate",
      "--model-id",
      "gpt2",
      "--model-id",
      "google-bert/bert-base-uncased",
      "--format",
      "xml",
      "--spec",
      "1.6",
      "--hf-mode",
      "online",
      "--hf-timeout",
      "30",
      "--no-security-scan",
    ]);
    assert.equal(result.outputSuffix, ".aibom.cdx.xml");
  });

  it("requires validate input and a min score between 0 and 1", () => {
    assert.throws(() => build("validate"), /validate-input.*required.*command=validate/i);
    inputMap["validate-input"] = "dist/a.json";
    inputMap["validate-min-score"] = "1.5";
    assert.throws(() => build("validate"), /validate-min-score.*between 0 and 1/i);
  });

  it("builds one validate invocation per file with strict options", () => {
    inputMap["validate-input"] = "dist/a1.json\ndist/a2.json";
    inputMap["validate-strict"] = "true";
    inputMap["validate-fail-severity"] = "high";
    inputMap["validate-min-score"] = "0.5";

    const flags = ["--strict", "--fail-severity", "high", "--min-score", "0.5"];
    assert.deepEqual(build("validate").argsList, [
      ["--no-input", "validate", "--input", "dist/a1.json", ...flags],
      ["--no-input", "validate", "--input", "dist/a2.json", ...flags],
    ]);
  });

  it("builds completeness args", () => {
    assert.throws(() => build("completeness"), /completeness-input.*required/i);
    inputMap["completeness-input"] = "dist/a.json";
    assert.deepEqual(build("completeness").argsList, [
      ["--no-input", "completeness", "--input", "dist/a.json"],
    ]);
  });

  it("builds vuln-scan report-only args without outputs", () => {
    assert.throws(() => build("vuln-scan"), /vuln-scan-input.*required/i);
    inputMap["vuln-scan-input"] = "dist/a.json";

    const result = build("vuln-scan");

    assert.deepEqual(result.argsList, [["--no-input", "vuln-scan", "--input", "dist/a.json"]]);
    assert.deepEqual(result.outputFiles, []);
  });

  it("enriches each vuln-scan input in place without prompting", () => {
    inputMap["vuln-scan-input"] = "dist/a1.json,dist/a2.json";
    inputMap["vuln-scan-enrich"] = "true";

    const result = build("vuln-scan");

    assert.deepEqual(result.argsList, [
      ["--no-input", "vuln-scan", "--input", "dist/a1.json", "--enrich", "--yes"],
      ["--no-input", "vuln-scan", "--input", "dist/a2.json", "--enrich", "--yes"],
    ]);
    assert.deepEqual(result.outputFiles, ["dist/a1.json", "dist/a2.json"]);
  });

  it("builds merge args with multiple AIBOM inputs", () => {
    inputMap["merge-aibom-files"] = "dist/a1.json,dist/a2.json";
    inputMap["merge-sbom-file"] = "sbom.json";
    assert.throws(() => build("merge"), /merge-output-file.*required/i);
    inputMap["merge-output-file"] = "dist/merged.json";
    inputMap["merge-deduplicate"] = "false";

    const result = build("merge");

    assert.deepEqual(result.argsList[0], [
      "--no-input",
      "merge",
      "--aibom",
      "dist/a1.json",
      "--aibom",
      "dist/a2.json",
      "--sbom",
      "sbom.json",
      "--output",
      "dist/merged.json",
      "--no-deduplicate",
    ]);
    assert.deepEqual(result.outputFiles, ["dist/merged.json"]);
  });
});

describe("AIBoMGen Action helpers", () => {
  it("uses default artifact names per command", () => {
    assert.equal(__test.getArtifactName("scan", getInput), "output-aiboms");
    assert.equal(__test.getArtifactName("generate", getInput), "output-aiboms");
    assert.equal(__test.getArtifactName("vuln-scan", getInput), "output-aiboms-vuln");
    assert.equal(__test.getArtifactName("merge", getInput), "merged");
  });

  it("finds a shared artifact root for files across directories", () => {
    assert.equal(
      __test.getArtifactRootDir(["dist/aibom/model-a.json", "dist/sbom/merged.xml"]),
      path.resolve("dist"),
    );
    assert.equal(__test.getArtifactRootDir(["dist/a.json"]), path.resolve("dist"));
  });

  it("names release assets like the aibomgen-cli releases", () => {
    assert.match(
      __test.getReleaseAssetName("v0.3.0"),
      /^aibomgen-cli_0\.3\.0_\w+_\w+\.(tar\.gz|zip)$/,
    );
  });
});

describe("AIBoMGen Action input parsing", () => {
  beforeEach(() => {
    inputMap = {};
  });

  it("splits list inputs on commas and newlines, trims and deduplicates", () => {
    inputMap.list = " a.json, b.json\n\na.json ,\nc.json ";
    assert.deepEqual(__test.parseListInput("list", getInput), ["a.json", "b.json", "c.json"]);
    assert.deepEqual(__test.parseListInput("missing", getInput), []);
  });

  it("requires a non-empty list and names the input and command", () => {
    inputMap.list = " , \n";
    assert.throws(
      () => __test.requireListInput("list", "merge", getInput),
      /'list' is required when command=merge/,
    );
    inputMap.list = "x";
    assert.deepEqual(__test.requireListInput("list", "merge", getInput), ["x"]);
  });

  it("names release assets per platform and architecture", () => {
    const cases: [string, string, string][] = [
      ["linux", "x64", "aibomgen-cli_0.3.0_linux_amd64.tar.gz"],
      ["linux", "arm64", "aibomgen-cli_0.3.0_linux_arm64.tar.gz"],
      ["darwin", "x64", "aibomgen-cli_0.3.0_darwin_amd64.tar.gz"],
      ["darwin", "arm64", "aibomgen-cli_0.3.0_darwin_arm64.tar.gz"],
      ["win32", "x64", "aibomgen-cli_0.3.0_windows_amd64.zip"],
      ["win32", "arm64", "aibomgen-cli_0.3.0_windows_arm64.zip"],
    ];
    for (const [platform, arch, expected] of cases) {
      assert.equal(__test.getReleaseAssetName("v0.3.0", platform, arch), expected);
    }
  });

  it("passes shell metacharacters through as single literal arguments", () => {
    const evil = "$(touch pwned); rm -rf / `id` | cat > x";
    inputMap["scan-input"] = evil;
    inputMap["validate-input"] = evil;

    assert.deepEqual(build("scan").argsList[0].slice(1, 4), ["scan", "--input", evil]);
    assert.deepEqual(build("validate").argsList, [["--no-input", "validate", "--input", evil]]);
  });
});

describe("aibomgen-cli download verification", () => {
  const ASSET = "aibomgen-cli_0.3.0_linux_amd64.tar.gz";
  const archive = Buffer.from("archive bytes");
  const sha = createHash("sha256").update(archive).digest("hex");
  const checksums = Buffer.from(`${"a".repeat(64)}  other.zip\n${sha}  ${ASSET}\n`);
  const bundle = Buffer.from(
    JSON.stringify({ mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json" }),
  );
  const files = (f: Record<string, Buffer | undefined>) => async (name: string) => f[name];
  const release = files({ "checksums.txt": checksums, "checksums.txt.sigstore.json": bundle });
  const verified: { data: Buffer; options: unknown }[] = [];
  const okSig = async (_b: unknown, data: Buffer, options: unknown) =>
    verified.push({ data, options });
  const verify = (
    opts: { archive?: Buffer; pin?: string; fetch?: typeof release; sig?: typeof okSig } = {},
  ) =>
    __test.verifyArchive(
      "v0.3.0",
      ASSET,
      opts.archive ?? archive,
      opts.pin ?? "",
      opts.fetch ?? release,
      opts.sig ?? okSig,
    );

  beforeEach(() => {
    verified.length = 0;
  });

  it("verifies the signature over checksums.txt for this tag's release workflow", async () => {
    await verify();
    assert.equal(verified.length, 1);
    assert.equal(verified[0].data, checksums);
    assert.deepEqual(verified[0].options, {
      certificateIdentityURI:
        "https://github.com/idlab-discover/aibomgen-cli/.github/workflows/release.yml@refs/tags/v0.3.0",
      certificateIssuer: "https://token.actions.githubusercontent.com",
    });
  });

  it("fails when the archive does not match the signed checksum", async () => {
    await assert.rejects(
      verify({ archive: Buffer.from("tampered") }),
      /v0\.3\.0: SHA256 of .* does not match the signed checksums\.txt/,
    );
  });

  it("fails when checksums.txt has no entry for the archive", async () => {
    const fetch = files({
      "checksums.txt": Buffer.from(`${sha}  other.tar.gz\n`),
      "checksums.txt.sigstore.json": bundle,
    });
    await assert.rejects(
      verify({ fetch }),
      /checksums\.txt has no entry for aibomgen-cli_0\.3\.0_linux_amd64/,
    );
  });

  it("fails when the signature does not verify", async () => {
    const sig = async () => {
      throw new Error("certificate identity mismatch");
    };
    await assert.rejects(
      verify({ sig }),
      /v0\.3\.0: signature verification of checksums\.txt failed: certificate identity mismatch/,
    );
  });

  it("fails with a clear message when the release has no bundle", async () => {
    await assert.rejects(
      verify({ fetch: files({ "checksums.txt": checksums }) }),
      /no checksums\.txt\.sigstore\.json.*set aibomgen-sha256/,
    );
  });

  it("checks an aibomgen-sha256 pin in addition to the signature", async () => {
    await verify({ pin: sha.toUpperCase() });
    assert.equal(verified.length, 1);
    await assert.rejects(verify({ pin: "0".repeat(64) }), /does not match aibomgen-sha256/);
  });

  it("accepts an unsigned release only with a matching aibomgen-sha256 pin", async () => {
    await verify({ pin: sha, fetch: files({}) });
    assert.equal(verified.length, 0);
    await assert.rejects(
      verify({ pin: "0".repeat(64), fetch: files({}) }),
      /does not match aibomgen-sha256/,
    );
  });
});
