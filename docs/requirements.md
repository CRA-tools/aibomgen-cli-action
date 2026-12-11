# Requirements

The action runs [aibomgen-cli](https://github.com/idlab-discover/aibomgen-cli) in GitHub Actions workflows, so AI Bills of Materials (AIBOMs) are generated, checked and published on every build without anyone installing the CLI. Users are developers and DevSecOps engineers preparing AIBOMs, for example for the Cyber Resilience Act.

## Functional requirements

Each command runs one aibomgen-cli v0.3.0 command non-interactively. The action never offers an option the CLI lacks. Test names refer to [`tests/AIBoMGenAction.test.ts`](../tests/AIBoMGenAction.test.ts) (unit), [`tests/run.test.ts`](../tests/run.test.ts) (run and upload, with mocks) and the `Smoke test the bundled action` job in [`ci.yml`](../.github/workflows/ci.yml) (smoke).

| ID | Requirement | CLI equivalent | Verified by |
| --- | --- | --- | --- |
| F1 | `download`: install the requested aibomgen-cli release for the runner's OS and architecture, verify it, cache it, add it to `PATH` and output its path. | (release download) | unit: release asset names, download verification; smoke: download, wrong pin rejected |
| F2 | `scan`: find the Hugging Face models a directory uses and write one AIBOM per model; offline with `hf-mode: dummy`. | `scan --input [--format] [--spec] [--hf-mode] [--hf-timeout] [--no-security-scan]` | unit: scan args, dummy scan; smoke: dummy scan; reference pipeline |
| F3 | `generate`: write one AIBOM per given model ID. | `generate --model-id ...` | unit: generate args |
| F4 | `validate`: check each AIBOM, optionally strictly with a severity threshold and minimum completeness score, and fail the step on an invalid AIBOM. | `validate --input [--strict --fail-severity] [--min-score]` | unit: validate args; smoke: validate; reference security gate |
| F5 | `completeness`: report the completeness of one AIBOM. | `completeness --input` | unit: completeness args; smoke: completeness |
| F6 | `vuln-scan`: refresh Hub security findings, report-only or written into each AIBOM. | `vuln-scan --input [--enrich --yes]` | unit: vuln-scan args; run: enriched upload; reference refresh |
| F7 | `merge`: merge AIBOMs into an SBOM from any generator. | `merge --aibom ... --sbom --output [--no-deduplicate]` | unit: merge args; reference pipeline |
| F8 | Upload the files a command writes as one workflow artifact, keeping their names. | | unit: artifact names and root; run: artifact upload and opt-out |
| F9 | Attach the written files to the release on a release event or a tag push with a release, replacing same-named assets; never on other events. | | run: branch push, tag push, tag without release, release event, opt-out |
| F10 | Report the command, the written files and the CLI path as outputs. | | run tests; smoke |

## Non-functional requirements

| ID | Requirement | How it is met |
| --- | --- | --- |
| N1 | **Least privilege.** The action needs only the token permissions of what it is asked to do: none beyond `contents: read` without release uploads, `contents: write` with them. Tokens never reach the command line or the logs. | `github-token` is only used for uploads; `hf-token` goes to the CLI as `HF_TOKEN`; both are masked. Unit test: HF token as env. |
| N2 | **Verified CLI download.** The action only runs a CLI archive whose checksum is in a `checksums.txt` signed by aibomgen-cli's release workflow for that tag, and fails closed otherwise. | [architecture.md](architecture.md#cli-download-and-verification); unit: download verification; smoke: wrong pin rejected |
| N3 | **No command injection.** Inputs reach the CLI as separate arguments, never through a shell. | `@actions/exec` with an argument array; unit and run tests pass shell metacharacters through literally |
| N4 | **Runtime.** Runs on the `node24` Actions runtime as a single bundled file. | `runs.using: node24`; `dist/index.cjs` built by esbuild for `node24` |
| N5 | **Platforms.** Works on Linux, macOS and Windows runners, on x64 and arm64. | `getReleaseAssetName` maps the runner to the CLI's release assets; unit test per platform and architecture |
| N6 | **Network.** No network calls beyond GitHub (CLI download, uploads), Hugging Face (CLI metadata and security scans, not in dummy mode) and Sigstore's TUF repository (`tuf-repo-cdn.sigstore.dev`, the trust root for verification). | [architecture.md](architecture.md#trust-boundaries) |
| N7 | **Reproducible releases.** The `dist/` a tag points at is exactly what its source builds, and every release is signed and attested. | `dist` check in CI and release; [releasing.md](releasing.md) |
| N8 | **Quality gates.** Every change passes type checks, lint, tests with a coverage floor, the smoke test, and workflow and supply-chain checks before merge. | [testing.md](testing.md) |

## Out of scope

- Building aibomgen-cli from source, and the interactive `enrich` command.
- Signing AIBOMs. The [reference pipeline](../.github/workflows/reference-pipeline.yml) shows how to sign them with a separate Sigstore step.
