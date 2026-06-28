# package-vet

MCP server that vets dependencies **before** an agent installs them — guarding
against slopsquatting, typosquatting, known vulnerabilities, abandoned packages,
and risky brand-new releases. It is **vet-only**: it never runs `npm install`. It
analyzes a package and returns the **safest version to install** plus a verdict,
which the agent then installs itself.

Ships with **npm**. Built to add more ecosystems (PyPI, crates, Go, …) behind an
`EcosystemProvider` seam — OSV already covers their vulnerabilities.

## Tools

Each tool takes an optional `ecosystem` (default `"npm"`).

| Tool | Purpose |
|---|---|
| `analyze_package(name, range?, ecosystem?)` | Deep-vet one package → recommended safe version + verdict (`allow`/`warn`/`block`) + reasons. |
| `vet_dependencies({ dependencies? \| packages?, ecosystem? })` | Batch-vet a package.json `dependencies` map or a list of `{name, range}`. Worst-wins overall verdict. |
| `check_typosquat(name, ecosystem?)` | Cheap name-only slopsquat/typosquat screen. |

### Verdict rules (sensible hardcoded defaults)

- **block** — package doesn't exist (likely slopsquat); name is 1 edit from a
  far-more-popular package (typosquat); every in-range version has a high/critical
  vulnerability.
- **warn** — distance-2 typosquat; only-vulnerable range at moderate/low severity;
  install scripts on the recommended version; only deprecated versions; package
  <30 days old; <100 weekly downloads; no maintainers; a security source was
  unreachable (fail-closed).
- **allow** — none of the above. (A safe version is still recommended even when
  *older* versions are vulnerable; that's noted, not penalized.)

### Data sources (no API keys)

npm registry metadata + weekly downloads, **OSV.dev** and the **npm audit** bulk
advisories endpoint (cross-checked), and a bundled popular-package list
(`src/ecosystems/npm/data/popular-packages.json`) for offline typosquat distance,
with a live npm search fallback.

## Run

```sh
pnpm install
pnpm dev                              # tsx, no build
# or
pnpm build && pnpm start              # tsc -> node dist/index.js
curl http://localhost:9006/health     # {"status":"ok"}
node scripts/smoke.mjs                # drives all tools over MCP (hits live npm/OSV)
pnpm test                             # unit tests (node:test via tsx, no network)
```

Server: `POST/GET/DELETE /mcp` (StreamableHTTP, one MCP session per request) and
`GET /health`. Port `9006` (override with `PORT`).

## Maintenance

`pnpm refresh-popular` re-fetches weekly-download counts for the bundled list and
re-sorts it. It is dev-only and committed to git — the server never fetches or
writes the list at runtime, so it stays auditable. Add new popular names to the
JSON and re-run.

## Adding an ecosystem

1. Create `src/ecosystems/<id>/provider.ts` implementing `EcosystemProvider`.
2. Register it in `src/ecosystems/index.ts`.
3. Add `<id>` to the `ecosystem` enum in `src/types.ts`.

`select.ts`, `policy.ts`, `analyze.ts`, and the OSV layer need no changes.
Non-semver version schemes (e.g. PEP 440) plug their own `satisfies`/`rcompare`
into the provider's `vops`.
