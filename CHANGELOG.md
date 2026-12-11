# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/). Each release names the default aibomgen-cli version it runs.

## [Unreleased]

## [1.1.0]

Default CLI: aibomgen-cli v0.3.0. No inputs changed, but the CLI download is now verified and fails closed (see Security).

### Security

- The downloaded aibomgen-cli archive is now verified by default. The action checks the Sigstore signature on the release's `checksums.txt`, which must come from aibomgen-cli's release workflow for the requested tag, and checks that the archive's SHA-256 matches its entry. Any failure stops the action. `aibomgen-sha256` is now an additional pin, and the only way to use a release from before signing (v0.2.1 and older).
- Updated all dependencies, which fixes known advisories in the bundled `undici`, `fast-xml-parser` and `cross-spawn`.

### Fixed

- `hf-mode: dummy` works with `command: scan`. The action no longer passes `--input`, which the CLI refuses in dummy mode, and the CLI writes its built-in offline AIBOM.

### Added

- Security policy, maintainers, contributing guide, code of conduct, issue and pull request templates, and this changelog.
- Requirements, architecture, API, testing and release documentation in `docs/`.
- Tests for download verification, input parsing, release asset naming per platform, argument handling, and artifact and release uploads; a coverage floor in CI.
- CI smoke test of the bundled action: signature-verified download, rejection of a wrong `aibomgen-sha256`, and an offline `scan`, `validate` and `completeness` run.
- CodeQL, dependency review, zizmor, OpenSSF Scorecard and Dependabot.
- Signed releases with a packaged action, a CycloneDX SBOM, a cosign signature and build provenance.

### Changed

- The licence in `package.json` is now `AGPL-3.0-only`, matching `LICENSE`.
- npm install scripts are disabled (`.npmrc`).

## [1.0.0]

First major release, built on [aibomgen-cli v0.3.0](https://github.com/idlab-discover/aibomgen-cli/releases/tag/v0.3.0).

### Added

- aibomgen-cli v0.3.0 is the default CLI version. AIBOMs are written as `*.aibom.cdx.json` or `*.aibom.cdx.xml`.
- `validate-fail-severity`: strict validation fails the build on Hub security findings at or above `critical`, `high`, `medium` (the default), `low` or `info`.
- Reference DevSecOps pipeline (Syft SBOM, scan, validate, merge, Sigstore signing, artifacts and product release assets), a security gate that must block a model with a critical finding, and a scheduled refresh of security findings with `vuln-scan`.
- Multiple input files for `validate` and `vuln-scan`.

### Changed

- `hf-token` is passed to the CLI as `HF_TOKEN` instead of a command-line flag.
- A failing command shows the CLI's error output in the step error.
- Release-asset upload handles releases with more than 30 assets.

### Removed

- `format: auto`. `format` accepts `json` (default) or `xml`, and only applies to `scan` and `generate`.
- `output-file`. `scan` and `generate` write to `dist/`; `merge` uses `merge-output-file`.
- `validate-check-model-card`, `completeness-plain-summary`, `vuln-scan-no-preview`, `vuln-scan-output-format`, `aibom-artifact-match`, `aibom-artifact-match-mode` and `release-ref-prefix`.
- The `download-aibomgen` sub-action. Use `command: download`.
- Building aibomgen-cli from a GitHub archive URL. `aibomgen-version` must be a release tag.

[Unreleased]: https://github.com/CRA-tools/aibomgen-cli-action/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/CRA-tools/aibomgen-cli-action/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/CRA-tools/aibomgen-cli-action/releases/tag/v1.0.0
