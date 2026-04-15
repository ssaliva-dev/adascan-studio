#!/usr/bin/env node
import { writeScanArtifacts } from "./report";
import { runScan } from "./scanner";
import type { ScanOptions } from "./types";
import { parseBoolean, parsePositiveInt } from "./utils";

interface RawArgs {
  [key: string]: string;
}

function parseArgs(argv: string[]): RawArgs {
  const parsed: RawArgs = {};

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token.startsWith("--")) {
      continue;
    }

    const key = token.slice(2);
    const next = argv[i + 1];

    if (!next || next.startsWith("--")) {
      parsed[key] = "true";
      continue;
    }

    parsed[key] = next;
    i += 1;
  }

  return parsed;
}

function printUsage(): void {
  console.log(`Usage:
  npm run scan -- --site <url> [--sitemap <url>] [--maxPages 50] [--concurrency 3] [--timeout 30000] [--outDir ./reports] [--ignoreRobots false] [--journeyScan true] [--maxStatesPerPage 3] [--deterministic true] [--waivers ./waivers.json]
`);
}

function toOptions(raw: RawArgs): ScanOptions {
  const site = raw.site;
  if (!site) {
    throw new Error("Missing required argument --site");
  }

  return {
    site,
    sitemap: raw.sitemap,
    maxPages: parsePositiveInt(raw.maxPages ?? raw["max-pages"], 50),
    concurrency: parsePositiveInt(raw.concurrency, 3),
    timeoutMs: parsePositiveInt(raw.timeout ?? raw.timeoutMs, 30000),
    outDir: raw.outDir ?? raw["out-dir"] ?? "./reports",
    ignoreRobots: parseBoolean(raw.ignoreRobots ?? raw["ignore-robots"], false),
    journeyScan: parseBoolean(raw.journeyScan ?? raw["journey-scan"], true),
    maxStatesPerPage: parsePositiveInt(raw.maxStatesPerPage ?? raw["max-states-per-page"], 3),
    deterministic: parseBoolean(raw.deterministic, true),
    waiversPath: raw.waivers
  };
}

async function main(): Promise<void> {
  const rawArgs = parseArgs(process.argv.slice(2));

  if (rawArgs.help || rawArgs.h) {
    printUsage();
    return;
  }

  const options = toOptions(rawArgs);
  const { results } = await runScan(options);
  const outputs = await writeScanArtifacts(results, options.outDir);

  console.log("Scan complete");
  console.log(`Mode: ${results.metadata.discoveryMode}`);
  console.log(`Pages scanned: ${results.pages.length}`);
  console.log(`Violations captured: ${results.violations.length}`);
  if (results.journeySummary) {
    console.log(
      `Journey states: ${results.journeySummary.statesScanned} across ${results.journeySummary.pagesWithStateScans} page(s)`
    );
  }
  if (results.waiverSummary?.enabled) {
    if (results.waiverSummary.loadError) {
      console.log(`Waivers: load failed (${results.waiverSummary.loadError})`);
    } else {
      console.log(
        `Waivers: ${results.waiverSummary.rulesLoaded} loaded, ${results.waiverSummary.suppressedViolations} violation(s) suppressed`
      );
    }
  }
  if (results.coverageSummary) {
    console.log(
      `Coverage: queued ${results.coverageSummary.pagesQueued}, scanned ${results.coverageSummary.pagesScanned}, errors ${results.coverageSummary.pagesErrored}, robots-blocked ${results.coverageSummary.pagesBlockedByRobots}`
    );
  }
  if (results.scanDelta?.status === "compared") {
    console.log(
      `Previous scan delta: +${results.scanDelta.introducedRules.length} / -${results.scanDelta.resolvedRules.length} / Δ${results.scanDelta.changedRules.length}`
    );
  }
  if (typeof results.metadata.automatedCoverageEstimate === "number") {
    console.log(`Automated coverage estimate: ${results.metadata.automatedCoverageEstimate}%`);
  }
  console.log(`JSON: ${outputs.jsonPath}`);
  console.log(`HTML: ${outputs.htmlPath}`);
  console.log(`CSV: ${outputs.csvPath}`);
}

main().catch((error) => {
  console.error("Scan failed:", error instanceof Error ? error.message : String(error));
  printUsage();
  process.exit(1);
});
