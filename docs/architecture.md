# Architecture

The action is a Node.js JavaScript action. GitHub runs [`dist/index.cjs`](../dist/index.cjs), an esbuild bundle of [`src/`](../src) and its dependencies, on the runner's `node24` runtime inside the user's job.

## Components

```mermaid
flowchart LR
  Index["src/index.ts<br/>entry point"]
  subgraph Action["src/github/AIBoMGenGithubAction.ts"]
    Inputs["Input parsing<br/>parse*Input, require*Input"]
    Build["Argument building<br/>buildCommandArgs"]
    DL["CLI download and verification<br/>getAIBoMGenCommand, verifyArchive"]
    Run["Run and collect outputs<br/>runCliCommand"]
    Up["Artifact and release decisions<br/>uploadAIBomArtifact, attachReleaseAssets"]
  end
  Client["src/github/GithubClient.ts<br/>artifacts, release assets"]
  Actions["@actions/core, exec,<br/>tool-cache, artifact, github"]
  Sig["sigstore"]
  CLI[["aibomgen-cli binary"]]

  Index --> Inputs --> Build --> Run
  Run --> DL
  DL --> Sig
  Run -- "exec(cmd, args[])" --> CLI
  Index --> Up --> Client --> Actions
  DL --> Actions
```

| Part | Responsibility |
| --- | --- |
| [`src/index.ts`](../src/index.ts) | Runs the command, then attaches the written files to a release. Any error fails the step with its message. |
| [`src/github/AIBoMGenGithubAction.ts`](../src/github/AIBoMGenGithubAction.ts) | Validates inputs, builds one argument array per CLI run, downloads and verifies the CLI, runs it, finds the files it wrote, and decides what to upload. |
| [`src/github/GithubClient.ts`](../src/github/GithubClient.ts) | Thin wrapper over the workflow artifact API and the Octokit release asset calls. |
| [`src/AIBoMGen.ts`](../src/AIBoMGen.ts) | The command, format, mode, log level and severity types. |

## CLI download and verification

```mermaid
sequenceDiagram
  participant A as Action
  participant C as Tool cache
  participant G as GitHub release (idlab-discover/aibomgen-cli)
  participant T as Sigstore TUF
  A->>C: find aibomgen-cli <version>
  alt not cached
    A->>G: archive for this OS and architecture
    A->>A: compare SHA-256 with aibomgen-sha256, if set
    A->>G: checksums.txt, checksums.txt.sigstore.json
    A->>T: trusted root (Fulcio, Rekor keys)
    A->>A: verify bundle over checksums.txt: identity release.yml@refs/tags/<version>, issuer GitHub Actions
    A->>A: archive's SHA-256 equals its line in checksums.txt
    A->>C: extract and cache
  end
  A->>A: add to PATH
```

Any failed step stops the action, and the error names the version and the step. A release without the signature bundle (v0.2.1 and older) is only used when `aibomgen-sha256` is set and matches. The signer identity is bound to the tag, so a valid signature from another release cannot be swapped in.

## Trust boundaries

```mermaid
flowchart LR
  WF["User's workflow<br/>(inputs, GITHUB_TOKEN, HF token)"] --> Act["Action process<br/>(trust boundary)"]
  Act -- "download, verify" --> Rel[("aibomgen-cli GitHub release")]
  Act -- "trusted root" --> TUF[("tuf-repo-cdn.sigstore.dev")]
  Act -- "argument array, HF_TOKEN env" --> Bin[["aibomgen-cli"]]
  Bin -- "model metadata, security scans" --> HF[("Hugging Face Hub")]
  Act -- "github-token" --> GH[("GitHub artifact and release APIs")]
```

| Boundary | Protection |
| --- | --- |
| Workflow inputs | Enums, booleans and numbers are validated; paths and IDs are passed as single arguments through `@actions/exec`, never a shell. |
| `github-token` | Masked; used only for the artifact upload and, on release events and tag pushes, the release asset calls. The user's `permissions:` block bounds it. |
| `hf-token` | Masked; given to the CLI as `HF_TOKEN`, so it never appears in the logged command line. |
| Downloaded binary | Signature and checksum verified before it is extracted or run (above). |
| Hugging Face | Contacted by the CLI, not the action. Nothing is sent in `hf-mode: dummy`. |

## Why `dist/` is committed

A JavaScript action runs straight from the repository at the ref in `uses:`; GitHub does not install dependencies or build anything. So the bundled `dist/index.cjs` is committed. CI rebuilds it on every pull request and fails if it differs from the committed file, and the release workflow does the same check on the tag, so the code that runs is always the code that was reviewed.

## Repository workflows

```mermaid
flowchart LR
  PR["Pull request"] --> CI["ci.yml: type check, lint, tests and coverage,<br/>package, dist check; smoke test; zizmor"]
  PR --> DR["dependency-review.yml"]
  PR --> CQ["codeql.yml: TypeScript, Actions"]
  PR --> RP["reference-pipeline.yml<br/>reference-security-gate.yml"]
  CI --> Main["main"]
  Main --> SC["scorecard.yml (also weekly)"]
  Main --> RR["reference-refresh.yml (also weekly)"]
  Main -- "tag vX.Y.Z" --> Rel["release.yml: test, dist check,<br/>package, SBOM, checksums,<br/>cosign, provenance"]
  Rel --> GHR["GitHub release"]
```

The reference workflows are the DevSecOps pipeline from the AIBoMGen CLI paper, run against the fake products in [`examples/`](../examples). They double as integration tests that use the live Hugging Face Hub:

- [`reference-pipeline.yml`](../.github/workflows/reference-pipeline.yml): Syft SBOM, `scan`, strict `validate`, `merge`, Sigstore signing, artifacts and product release assets.
- [`reference-security-gate.yml`](../.github/workflows/reference-security-gate.yml): must fail strict validation on a model with a critical finding.
- [`reference-refresh.yml`](../.github/workflows/reference-refresh.yml): weekly `vuln-scan --enrich` of the latest AIBOMs, then validation.
