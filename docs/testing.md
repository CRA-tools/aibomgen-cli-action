# Testing and quality

## Test layers

| Layer | Tool | Where | What it covers |
| --- | --- | --- | --- |
| Unit tests | `node:test` via tsx | [`tests/AIBoMGenAction.test.ts`](../tests/AIBoMGenAction.test.ts) | Arguments per command, input validation and list parsing, shell metacharacters passed through literally, artifact naming, release asset names per platform and architecture, and download verification (bad checksum, missing entry, bad signature, missing bundle, `aibomgen-sha256` pin). |
| Run and upload tests | `node:test` module mocks | [`tests/run.test.ts`](../tests/run.test.ts) | The CLI is called through `exec` with an argument array; artifact upload and opt-out; release asset decisions on branch pushes, tag pushes, tags without a release, and release events. |
| Property tests (fuzzing) | [fast-check](https://fast-check.dev/) | [`tests/fuzz.test.ts`](../tests/fuzz.test.ts) | Arbitrary inputs: bad input fails with an `Error`, the HF token never reaches the command line, list inputs stay one argument each, the artifact root contains every file, release asset names keep their format. |
| Docs drift | `node:test` | [`tests/docs.test.ts`](../tests/docs.test.ts) | Every input and output in `action.yml` is documented in [api.md](api.md). |
| Smoke test | the bundled action (`uses: ./`) | `Smoke test the bundled action` job in [`ci.yml`](../.github/workflows/ci.yml) | Runs the committed `dist/` against the real aibomgen-cli release: a wrong `aibomgen-sha256` is rejected, a signature-verified download runs, and an offline `scan` (dummy mode), `validate` and `completeness` pass. |
| Reference pipelines | the bundled action, live Hugging Face Hub | `reference-*.yml` | The documented DevSecOps pipeline end to end, a security gate that must block a critical finding, and the weekly refresh. See [architecture.md](architecture.md#repository-workflows). |

## Running them

```bash
npm test                # all node:test suites
npm run test:coverage   # the same, with the coverage report and floor
npm run all             # type check, format, lint, package, tests
```

## Static analysis and supply chain checks

| Check | Runs in | Fails the build on |
| --- | --- | --- |
| `tsc --noEmit` (strict), ESLint with typescript-eslint recommended rules on `src` and `tests`, Prettier | CI | any finding |
| `dist/` matches a fresh `npm run package` | CI, release | any difference |
| `npm audit signatures` | CI, release | a package without a valid registry signature |
| npm install scripts disabled ([`.npmrc`](../.npmrc)) | everywhere | |
| Dependency review | Pull requests | a new dependency with a high or critical advisory |
| CodeQL (TypeScript, GitHub Actions; `dist/` and `examples/` excluded) | PRs, main, weekly | alerts in code scanning |
| zizmor ([`.github/zizmor.yml`](../.github/zizmor.yml)) | CI | workflow security issues |
| OpenSSF Scorecard | main, weekly | published score and code scanning alerts |
| Dependabot (npm, Actions; 7-day cooldown) | weekly | opens update PRs |

Workflows also pass `actionlint` and zizmor's pedantic persona; run them locally with `actionlint` and `zizmor --offline --persona pedantic .github/workflows`. The `self-repository` audit is turned off in `.github/zizmor.yml` until actionlint accepts the `uses: $/` syntax.

The fake product in `examples/reference-product` pins old Python packages that are never installed. [`examples/reference-product/osv-scanner.toml`](../examples/reference-product/osv-scanner.toml) tells osv-scanner (and Scorecard's Vulnerabilities check) to ignore their PyPI advisories. The action's npm dependencies are not ignored. `overrides` in `package.json` lift `glob` and `minimatch` under `@actions/artifact` to fixed versions.

## Coverage

CI fails when line coverage of `src/` drops below the floor, and prints the report in the job summary. Raise the floor when coverage goes up.

| Part | Floor | When the floor was set |
| --- | --- | --- |
| `src/` (lines) | 75% | 78.7% |

`GithubClient.ts` is a thin wrapper over the artifact and Octokit APIs. The run tests replace it with a mock, so its own lines are not counted as covered.

## Evidence

- CI runs: [Actions](https://github.com/CRA-tools/aibomgen-cli-action/actions)
- Code scanning (CodeQL, Scorecard, zizmor): [Security tab](https://github.com/CRA-tools/aibomgen-cli-action/security/code-scanning)
- OpenSSF Scorecard: [scorecard.dev](https://scorecard.dev/viewer/?uri=github.com/CRA-tools/aibomgen-cli-action)
- Signed releases with SBOMs: [Releases](https://github.com/CRA-tools/aibomgen-cli-action/releases)
