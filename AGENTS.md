# Worca contributor guidance

Worca is a Node.js ESM application requiring Node.js 22.19.0 or newer. The backend is plain `.mjs`; the web UI is vanilla HTML, CSS and JavaScript under `ui/public/`. There is no build step for the app. Runtime dependencies are Express and `ws`.

## Repository map

- `src/core/`: pipeline engine, store, artifacts, phases and orchestration.
- `src/cli/`: CLI entry point.
- `ui/server.mjs` and `ui/public/`: web server and client.
- `agents/`: shipped pipeline agent prompts and metadata. This differs from `.claude/agents/`, which contains development agents.
- `skills/`, `scripts/`, `plugins/`, `extension/`, `tools/`, `test/` and `docs/`: installable skills, built-in scripts, integrations, browser extension, developer tools, tests and documentation.

## Development and verification

Install dependencies with `npm install`; use `nvm use` to select the Node version from `.nvmrc`. Run the app locally with `npm start`, or invoke the CLI with `npm run cli -- <args>`. Set `WORCA_HOME` to an isolated directory when running locally to keep its database and artifacts separate from your normal Worca state.

The test suite uses Node's built-in test runner and an isolated `WORCA_HOME`. Run `npm test` for the full suite, `npm run test:fast` or `npm run test:slow` for a tier, and `npm run test:related` to select tests related to uncommitted changes (use `npm run test:related -- --base origin/dev` for branch changes). Mock pipeline runs are offline: `npm run smoke`, `npm run smoke:workspace`, and `npm run smoke:plugin` cover the basic, workspace and plugin paths.

## Branches and pull requests

New contributions target `dev`; the `master` branch is a separate legacy product line and changes are not ported between them. Open pull requests against `dev` and include a linked issue in the description (`Closes #123` or `Refs #123`), unless a maintainer applies the `no-issue` label. See `CONTRIBUTING.md` for test, CI and review details.
