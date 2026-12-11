import assert from "node:assert";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, it, mock } from "node:test";

// Mocks must be registered before the action module is imported.
const execCalls: { cmd: string; args: string[] }[] = [];
mock.module("@actions/exec", {
  namedExports: {
    exec: async (cmd: string, args: string[]) => {
      execCalls.push({ cmd, args });
      return 0;
    },
  },
});
mock.module("@actions/tool-cache", {
  namedExports: { find: () => "/tools/aibomgen-cli", HTTPError: class extends Error {} },
});

const context = {
  eventName: "push",
  ref: "refs/heads/main",
  payload: {},
  repo: { owner: "o", repo: "r" },
};
mock.module("@actions/github", { namedExports: { context } });

type Release = { id: number; tag_name: string };
let releaseByTag: Release | undefined;
let existingAssets: { id: number; name: string }[];
const calls: string[] = [];
const client = {
  findRelease: async ({ tag }: { tag: string }) => {
    calls.push(`find ${tag}`);
    return releaseByTag;
  },
  listReleaseAssets: async () => existingAssets,
  deleteReleaseAsset: async ({ asset }: { asset: { name: string } }) =>
    calls.push(`delete ${asset.name}`),
  uploadReleaseAsset: async ({
    release,
    assetName,
    contentType,
  }: {
    release: Release;
    assetName: string;
    contentType: string;
  }) => calls.push(`upload ${release.tag_name} ${assetName} ${contentType}`),
  uploadWorkflowArtifact: async ({ name }: { name: string }) => calls.push(`artifact ${name}`),
};
mock.module("../src/github/GithubClient.ts", {
  namedExports: { getClient: () => client, dashWrap: (s: string) => s, debugLog: () => {} },
});

const { attachReleaseAssets, runAIBoMGenAction } =
  await import("../src/github/AIBoMGenGithubAction");

const setInputs = (inputs: Record<string, string>) => {
  for (const [k, v] of Object.entries(inputs)) {
    process.env[`INPUT_${k.toUpperCase()}`] = v;
  }
};

describe("action run and release upload", () => {
  let dir: string;
  let files: string[];

  beforeEach(() => {
    for (const k of Object.keys(process.env).filter((k) => k.startsWith("INPUT_"))) {
      delete process.env[k];
    }
    process.env.GITHUB_OUTPUT = "";
    setInputs({ "aibomgen-version": "v0.3.0", "github-token": "t" });
    Object.assign(context, { eventName: "push", ref: "refs/heads/main", payload: {} });
    releaseByTag = { id: 1, tag_name: "v1.2.3" };
    existingAssets = [];
    calls.length = 0;
    execCalls.length = 0;
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "aibomgen-action-test-"));
    files = [path.join(dir, "a.aibom.cdx.json"), path.join(dir, "b.aibom.cdx.xml")];
    files.forEach((f) => fs.writeFileSync(f, "{}"));
  });

  afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

  it("runs the CLI through exec with an argument array, never a shell string", async () => {
    const evil = "x.json; rm -rf / $(id)";
    setInputs({ command: "validate", "validate-input": evil });

    await runAIBoMGenAction();

    assert.deepEqual(execCalls, [
      {
        cmd: path.join("/tools/aibomgen-cli", "aibomgen-cli"),
        args: ["--no-input", "validate", "--input", evil],
      },
    ]);
  });

  it("uploads an enriched vuln-scan's files as a workflow artifact", async () => {
    setInputs({ command: "vuln-scan", "vuln-scan-input": files[0], "vuln-scan-enrich": "true" });
    assert.deepEqual(await runAIBoMGenAction(), [files[0]]);
    assert.deepEqual(calls, ["artifact output-aiboms-vuln"]);
  });

  it("skips the artifact when upload-artifact is false", async () => {
    setInputs({
      command: "vuln-scan",
      "vuln-scan-input": files[0],
      "vuln-scan-enrich": "true",
      "upload-artifact": "false",
    });
    await runAIBoMGenAction();
    assert.deepEqual(calls, []);
  });

  it("does not attach release assets on a branch push", async () => {
    await attachReleaseAssets(files);
    assert.deepEqual(calls, []);
  });

  it("attaches to the tag's release on a tag push, replacing same-named assets", async () => {
    Object.assign(context, { ref: "refs/tags/v1.2.3" });
    existingAssets = [{ id: 9, name: "a.aibom.cdx.json" }];

    await attachReleaseAssets(files);

    assert.deepEqual(calls, [
      "find v1.2.3",
      "delete a.aibom.cdx.json",
      "upload v1.2.3 a.aibom.cdx.json application/json",
      "upload v1.2.3 b.aibom.cdx.xml application/xml",
    ]);
  });

  it("does nothing on a tag push without a release", async () => {
    Object.assign(context, { ref: "refs/tags/v1.2.3" });
    releaseByTag = undefined;
    await attachReleaseAssets(files);
    assert.deepEqual(calls, ["find v1.2.3"]);
  });

  it("uses the event's release on a release event", async () => {
    Object.assign(context, {
      eventName: "release",
      payload: { release: { id: 2, tag_name: "v2.0.0" } },
    });
    await attachReleaseAssets(files.slice(0, 1));
    assert.deepEqual(calls, ["upload v2.0.0 a.aibom.cdx.json application/json"]);
  });

  it("skips release assets when upload-release-assets is false or nothing was written", async () => {
    Object.assign(context, { ref: "refs/tags/v1.2.3" });
    await attachReleaseAssets([]);
    setInputs({ "upload-release-assets": "false" });
    await attachReleaseAssets(files);
    assert.deepEqual(calls, []);
  });
});
