# Action interface

The action's interface is its inputs and outputs. [`action.yml`](../action.yml) is the source of truth; this page explains each entry and the aibomgen-cli flag it maps to. A test (`tests/docs.test.ts`) fails when an input or output in `action.yml` is missing here.

All inputs are strings, as in any GitHub Action. "Boolean" inputs accept `true` or `false`; any other value fails the step. List inputs accept commas or newlines as separators, trim each entry and drop duplicates, so a previous step's `written-files` output can be passed straight in.

Every CLI invocation starts with `--no-input`, so the CLI never waits for a prompt.

## Inputs

### Command

| Input | Type | Default | Used by | Maps to |
| --- | --- | --- | --- | --- |
| `command` | enum | `scan` | all | The subcommand: `download`, `scan`, `generate`, `validate`, `completeness`, `vuln-scan`, `merge`. `download` only installs the CLI. |

### `scan` and `generate`

| Input | Type | Default | Used by | Maps to |
| --- | --- | --- | --- | --- |
| `scan-input` | path | `.` | scan | `--input`. Ignored with `hf-mode: dummy`, because the CLI refuses a directory in dummy mode. |
| `generate-model-ids` | list, required for `generate` | | generate | one `--model-id` per entry (`org/name` or `org/name@revision`) |
| `format` | enum `json`, `xml` | `json` | scan, generate | `--format` |
| `spec-version` | string | CLI default | scan, generate, enriching vuln-scan | `--spec` |
| `hf-mode` | enum `online`, `dummy` | `online` | scan, generate | `--hf-mode`. `dummy` is offline and only works with `scan`; the CLI refuses it with model IDs. |
| `no-security-scan` | boolean | `false` | scan, generate | `--no-security-scan` |

### `validate`, `completeness` and `vuln-scan`

| Input | Type | Default | Used by | Maps to |
| --- | --- | --- | --- | --- |
| `validate-input` | list, required for `validate` | | validate | one `validate --input <file>` run per file |
| `validate-strict` | boolean | `false` | validate | `--strict` |
| `validate-fail-severity` | enum `critical`, `high`, `medium`, `low`, `info` | `medium` | validate | `--fail-severity`, only passed with `validate-strict: "true"` |
| `validate-min-score` | number 0 to 1 | | validate | `--min-score` |
| `completeness-input` | path, required for `completeness` | | completeness | `--input`. With a list, the first entry is used. |
| `vuln-scan-input` | list, required for `vuln-scan` | | vuln-scan | one `vuln-scan --input <file>` run per file |
| `vuln-scan-enrich` | boolean | `false` | vuln-scan | `--enrich --yes`: writes the findings into each input file in place |

### `merge`

| Input | Type | Default | Used by | Maps to |
| --- | --- | --- | --- | --- |
| `merge-aibom-files` | list, required | | merge | one `--aibom` per entry |
| `merge-sbom-file` | path, required | | merge | `--sbom` |
| `merge-output-file` | path, required | | merge | `--output`. Written as XML when it ends in `.xml`, otherwise JSON. |
| `merge-deduplicate` | boolean | `true` | merge | `--no-deduplicate` when `false` |

### Shared CLI options

| Input | Type | Default | Used by | Maps to |
| --- | --- | --- | --- | --- |
| `hf-token` | secret | | scan, generate, vuln-scan | the `HF_TOKEN` environment variable, never a flag; masked in the logs |
| `hf-timeout` | integer seconds, 0 or more | `0` | scan, generate, vuln-scan | `--hf-timeout`, omitted when `0` (CLI default) |
| `config` | path | | all CLI commands | `--config` |
| `log-level` | enum `quiet`, `standard`, `debug` | `standard` | all CLI commands | `--quiet`, nothing, or `-vv` |

### CLI download

| Input | Type | Default | Used by | Maps to |
| --- | --- | --- | --- | --- |
| `aibomgen-version` | release tag | `v0.3.0` | all | The [aibomgen-cli release](https://github.com/idlab-discover/aibomgen-cli/releases) to download. The archive is verified against the release's Sigstore-signed `checksums.txt`; see [architecture.md](architecture.md#cli-download-and-verification). |
| `aibomgen-sha256` | hex SHA-256 | | all | An additional pin for the archive. Required for releases from before signing (v0.2.1 and older). |

### Uploads

| Input | Type | Default | Used by | Maps to |
| --- | --- | --- | --- | --- |
| `github-token` | secret | `${{ github.token }}` | uploads | Token for the artifact and release asset APIs. Masked in the logs. |
| `upload-artifact` | boolean | `true` | commands that write files | Upload the written files as one workflow artifact |
| `artifact-name` | string | per command, see below | commands that write files | Name of the workflow artifact |
| `upload-artifact-retention` | integer 0 to 90 | `0` | commands that write files | Retention in days; `0` uses the repository default |
| `upload-release-assets` | boolean | `true` | commands that write files | Attach the written files to the release, see below |

## Outputs

| Output | Set by | Value |
| --- | --- | --- |
| `cmd` | download | Absolute path of the installed `aibomgen-cli` binary. Its directory is also added to `PATH`. |
| `executed-command` | all | The `command` that ran |
| `written-files` | all except download | Newline-separated paths of the files the command wrote. Empty for `validate`, `completeness` and a report-only `vuln-scan`. |

## Where files go

| Command | Files written | Default artifact name |
| --- | --- | --- |
| `scan`, `generate` | `dist/<model>.aibom.cdx.json` (or `.xml`), the CLI's output directory | `output-aiboms` |
| `vuln-scan` with `vuln-scan-enrich: "true"` | the input files, updated in place | `output-aiboms-vuln` |
| `merge` | `merge-output-file` | `merged` |
| `validate`, `completeness`, report-only `vuln-scan` | nothing | |

- **Workflow artifact.** One artifact per step, holding all written files. Paths inside the artifact are relative to the deepest directory that contains every file, so each file keeps its original name.
- **Release assets.** On a `release` event, the files are attached to that release. On a push of a tag that already has a release, they are attached to it. On any other event nothing is attached. Each asset is named after the file's base name; an existing asset with the same name is replaced. This needs `permissions: contents: write`.
