# ADAScan Studio CLI

Node.js + TypeScript CLI accessibility scanner that uses Playwright (Chromium) and `axe-core` to generate:

- `results.json` (full machine-readable scan output)
- `report.html` (self-contained client-ready report)

Go-live tracking checklist: `docs/GO_LIVE_CHECKLIST.md`

## Install

```bash
npm install
```

## Usage

```bash
npm run scan -- --site <url> [--sitemap <url>] [--maxPages 50] [--concurrency 3] [--timeout 30000] [--outDir ./reports] [--ignoreRobots false] [--journeyScan true] [--maxStatesPerPage 3] [--deterministic true] [--waivers ./waivers.json]
```

### Example

```bash
npm run scan -- --site https://example.com --maxPages 25 --concurrency 3 --timeout 30000 --outDir ./reports
```

Use optional waiver file:

```bash
npm run scan -- --site https://example.com --waivers ./waivers.example.json
```

## Dashboard (localhost)

Start the dashboard locally (without Docker):

```bash
npm run dashboard -- --host 0.0.0.0 --port 4173 --dir ./reports --scanWorkers 1 [--plan starter] [--authUser admin --authPass YOUR_PASSWORD]
```

Open:

```text
http://localhost:4173/
```

You can queue scans from the UI and open each generated report directly from the reports table.

Security hardening options:

- `--authUser` and `--authPass` enable the in-app login page (`/login`) using session cookies.
- Env vars are also supported: `ADASCAN_AUTH_USER`, `ADASCAN_AUTH_PASS`.
- Optional session hardening env vars:
  - `ADASCAN_AUTH_SESSION_SECRET` (recommended custom secret)
  - `ADASCAN_AUTH_SESSION_HOURS` (default `12`)
- Dashboard and scanner APIs require login when auth is enabled; generated report URLs under `/reports/...` remain shareable.
- Health endpoints:
  - `GET /healthz` (liveness)
  - `GET /readyz` (readiness for reports dir access)
- Job lifecycle audit log is written to `<reportsDir>/_system/audit-log.ndjson`.

Persistent auth across restarts:

1. Copy `.env.example` to `.env`.
2. Set `ADASCAN_AUTH_USER` and `ADASCAN_AUTH_PASS` in `.env`.
3. Restart dashboard with `docker compose up -d --build dashboard`.

## Docker (localhost)

Build image:

```bash
docker compose build
```

Run a scan in Docker:

```bash
docker compose run --rm scanner npm run scan -- --site https://example.com --outDir /app/reports
```

Serve generated reports on localhost:

```bash
docker compose up dashboard
```

Open:

```text
http://localhost:4173/
```

### Scan a local app from Docker

If the target site runs on your machine, use `host.docker.internal` (not `localhost`) from inside the container:

```bash
docker compose run --rm scanner npm run scan -- --site http://host.docker.internal:3000 --outDir /app/reports
```

## Behavior

- Uses Playwright Chromium to render pages.
- Injects `axe-core` with `page.addScriptTag`.
- Runs `axe` checks filtered to **WCAG 2.2 AA** tags (`wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`, `wcag22a`, `wcag22aa`).
- Tries sitemap discovery first:
  - If `--sitemap` is provided, uses that URL.
  - Otherwise tries `<site>/sitemap.xml`.
- Falls back to same-origin breadth-first crawling when no sitemap URLs are found.
- Normalizes URLs (strip hash, normalize trailing slash behavior, remove default ports).
- Enforces same-origin scanning only.
- Respects `robots.txt` disallow rules by default (`--ignoreRobots true` to bypass).
- Uses a simple worker pool for concurrency and includes retry + exponential backoff on scan errors.
- Supports journey-state scanning (enabled by default) by opening interactive states (menus/modals/accordions/buttons) and running additional axe checks.
- Deterministic mode is enabled by default (`--deterministic true`) for consistent reporting across repeated scans:
  - normalizes/sorts pages and violations before writing output
  - normalizes severity values and computes a findings fingerprint
  - uses a stable browser environment (fixed viewport/locale/timezone/reduced motion)
  - uses effective concurrency `1` for crawl mode to reduce page-set drift when no sitemap exists
- Optional waiver filtering (`--waivers <file>`) suppresses known/accepted findings without removing raw rule support:
  - match on `ruleId` with optional `urlContains` and/or `selectorContains`
  - supports `expiresAt` for temporary waivers
  - reports suppression totals and matched rule IDs in output
- Each new scan computes a `Previous Scan Delta` against the latest prior run for the same domain:
  - introduced rules
  - resolved rules
  - changed rule volume/severity
- Adds `Coverage Diagnostics` so scan completeness is explicit:
  - queued/scanned/error/robots-blocked page counts
  - sitemap URL count and discovered crawl-link count
  - queue exhaustion and max-pages-reached flags
- Dashboard access policy uses scanner-access billing with unlimited site scanning:
  - users can scan any website
  - billing is based on scanner access (not per-site count)
  - configure access tier label with `--plan` (or env `ADASCAN_PLAN`)

## Output

Creates a timestamped folder:

```text
<outDir>/<domain>/<YYYYMMDD-HHMMSS>/
```

Artifacts:

- `results.json`
  - metadata: site, timing, mode, standard, scanner options, tool versions
  - metadata: deterministic mode, effective concurrency, findings fingerprint
  - metadata: automated coverage estimate and confidence potential with manual validation
  - pages: `url`, `title`, `statusCode`, `loadMs`, `error`
  - pages: state scan depth per page (`statesScanned`, `stateViolations`)
  - violations: `ruleId`, `impact`, `help`, `description`, `helpUrl`, `tags`, `nodes`
  - groupedIssues: grouped by `ruleId` with total occurrences, unique pages affected, top 5 pages impacted, and grouped node details
  - score: overall accessibility score `0-100`
  - fixOnce: likely template-level issues detected via coverage + selector-pattern heuristic
  - fixFirst: top prioritized issues sorted by severity weight × pages affected × occurrences
  - journeySummary: total scanned states and state-only issue coverage depth
  - waiverSummary: waiver source, active/expired rules, and suppression counts
  - coverageSummary: queue and discovery diagnostics for scan completeness
  - scanDelta: introduced/resolved/changed/unchanged grouped-rule deltas versus previous run
  - manualChecklist: structured human validation checklist for keyboard/screen-reader/form/content quality checks
- `report.html`
  - summary counts by severity
  - score indicator with progress bar
  - coverage diagnostics section
  - waiver summary section
  - previous scan delta section
  - journey scan coverage and confidence context
  - manual validation checklist section
  - fix-once opportunities
  - fix-first prioritized list
  - error location index (URL + selector path + fix guidance) with search/filter controls
  - issues grouped by rule ID with severity filters + search
  - WCAG tags, affected page counts, top impacted pages, expandable URL/selector/snippet details
- `locations.csv`
  - flat developer handoff list of every detected location: severity, rule ID, URL, selector path, occurrence count, and fix guidance
- `report.pdf` (dashboard route, generated on demand)
  - open `<report-folder>/report.pdf` from the dashboard or report page to download a print-ready PDF
  - append `?refresh=1` to force regeneration if you want to bypass cached/stale PDF output

## Tests

Run unit-ish tests for URL normalization and sitemap parsing:

```bash
npm test
```

## Report Server (without Docker)

Serve the report folder locally:

```bash
npm run serve:reports -- --host 0.0.0.0 --port 4173 --dir ./reports
```

## About the author

ADAScan Studio is an independent project by Sean Saliva. For business workflow automation and custom software services, see [LogicAmp](https://logicamp.co/).
