# Contributing to the aibomgen-cli Action

Thanks for contributing.

## Before You Start

- Check existing issues and pull requests before starting work.
- For larger changes, open an issue first so the approach can be discussed before implementation.
- Keep changes focused. Avoid mixing refactors with feature work unless they are directly related.
- Report security issues privately, see [SECURITY.md](SECURITY.md).

## Development Setup

Requirements: Node.js in the version from [`.nvmrc`](.nvmrc).

```bash
npm ci
npm run prepare   # installs the git pre-commit hook
```

Install scripts are disabled in [`.npmrc`](.npmrc) (`ignore-scripts=true`), which also skips the `prepare` script during `npm ci`. Run `npm run prepare` once, as above, to install the husky hook.

See [docs/architecture.md](docs/architecture.md) for how the pieces fit together and [docs/testing.md](docs/testing.md) for the test layers.

## The `dist/` folder

GitHub runs `dist/index.cjs` straight from the ref a workflow uses, so the bundle is committed. Every change to `src/` or to the dependencies needs a rebuilt `dist/`:

```bash
npm run package
```

The pre-commit hook does this for you (`npm run precommit`: format staged files, rebuild `dist/`, stage it). CI fails when `dist/` does not match the source.

Dependabot pull requests that update npm packages do not rebuild `dist/`. A maintainer checks out the branch, runs `npm ci && npm run package`, and pushes the result before merging.

## Contribution Guidelines

- Add or update tests for behaviour changes.
- The action mirrors aibomgen-cli. Do not add an input for an option the CLI lacks.
- Every input in [`action.yml`](action.yml) must be documented in [`docs/api.md`](docs/api.md); a test checks this.
- Update `README.md` and `docs/` when user-facing behaviour changes.
- Give the pull request a title that says what changed for users: it becomes a line in the release notes.

## Pull Request Checklist

CI runs all of these; running them locally first saves round-trips.

```bash
npm run all             # type check, format, lint, package, tests
npm run test:coverage   # tests with the coverage floor
```

## Commit Messages

[Conventional commits](https://www.conventionalcommits.org/) are used (`feat:`, `fix:`, `docs:`, `ci:`, `chore:`; `!` for breaking changes).

## Code Review

Every change to `main` goes through a pull request reviewed by a [maintainer](MAINTAINERS.md). Reviews focus on correctness, CLI parity, token handling, tests and documentation.

## Releases

See [docs/releasing.md](docs/releasing.md).
