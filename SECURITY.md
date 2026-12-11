# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| Latest `v1` release (the `v1` tag) | Yes |
| `main` | Best effort |
| `v0` and older releases | No |

## Scope

The action runs inside the user's workflow:

- It runs with the `github-token` it is given (by default the workflow's `GITHUB_TOKEN`), and uses it only to upload workflow artifacts and release assets.
- It downloads the aibomgen-cli release archive from `github.com/idlab-discover/aibomgen-cli` and verifies it before running it: `checksums.txt` must carry a Sigstore signature from that repository's release workflow for the requested tag, and must list the archive's SHA-256. The trust root for this check comes from Sigstore's TUF repository (`tuf-repo-cdn.sigstore.dev`), so the download step also contacts it. An optional `aibomgen-sha256` input pins the archive as well.
- It passes `hf-token` to the CLI as the `HF_TOKEN` environment variable, never on the command line, and masks it in the logs.
- It uploads the files the CLI wrote as a workflow artifact, and attaches them to a release on release events and tag pushes.

In scope: misuse or leaking of the GitHub or Hugging Face token, running an unverified download, command injection through inputs, files written or uploaded from outside the workspace, the release pipeline and its signatures, and the GitHub Actions workflows in this repository.

Bugs in the AIBOM content itself usually belong to [aibomgen-cli](https://github.com/idlab-discover/aibomgen-cli/security/policy). If you are unsure, report it here and we will forward it.

## Reporting a Vulnerability

Please do not open public GitHub issues for suspected security vulnerabilities.

Report it privately via GitHub's private vulnerability reporting: <https://github.com/CRA-tools/aibomgen-cli-action/security/advisories/new>. Include:

- a clear description of the issue
- affected versions or commits
- reproduction steps or a proof of concept
- impact assessment if known
- any suggested remediation

If private reporting is not available, contact the maintainers listed in [MAINTAINERS.md](MAINTAINERS.md) privately before disclosing details publicly.

## Response Expectations

Maintainers will aim to:

- acknowledge the report within 5 business days
- confirm whether the issue is in scope
- provide status updates as investigation progresses
- coordinate disclosure after a fix is available when appropriate

## Disclosure Guidelines

Please allow time for investigation and remediation before public disclosure. Once a fix is available, maintainers may publish release notes or an advisory describing the impact and remediation guidance.

## Verifying a Release

Every release ships the packaged action, a CycloneDX SBOM of its bundled dependencies, a `checksums.txt` signed keylessly with Sigstore cosign, and a GitHub build provenance attestation. See [docs/releasing.md](docs/releasing.md#verifying-a-release).
