#!/usr/bin/env node
import { promises as fs } from "node:fs";
import path from "node:path";

import { buildInsights } from "./insights";
import { renderLocationCsv, renderReportHtml } from "./report";
import { highestSeverity, normalizeSeverity } from "./severity";
import type { PageScanResult, ScanResultsFile, ViolationRecord } from "./types";

function parseArgs(argv: string[]): Record<string, string> {
  const args: Record<string, string> = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token.startsWith("--")) {
      continue;
    }

    const key = token.slice(2);
    const next = argv[i + 1];
    if (!next || next.startsWith("--")) {
      args[key] = "true";
      continue;
    }

    args[key] = next;
    i += 1;
  }

  return args;
}

async function findResultFiles(baseDir: string): Promise<string[]> {
  const files: string[] = [];
  const queue: string[] = [baseDir];

  while (queue.length > 0) {
    const current = queue.shift();
    if (!current) {
      continue;
    }

    const entries = await fs.readdir(current, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.name.startsWith(".")) {
        continue;
      }

      const absolute = path.join(current, entry.name);
      if (entry.isDirectory()) {
        queue.push(absolute);
        continue;
      }

      if (entry.isFile() && entry.name === "results.json") {
        files.push(absolute);
      }
    }
  }

  return files.sort((left, right) => left.localeCompare(right));
}

function formatError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function normalizePages(input: unknown): PageScanResult[] {
  if (!Array.isArray(input)) {
    return [];
  }

  return input.map((page, index) => {
    const record = page as Record<string, unknown>;
    return {
      url: typeof record.url === "string" ? record.url : `unknown-page-${index + 1}`,
      title: typeof record.title === "string" ? record.title : null,
      statusCode: typeof record.statusCode === "number" ? record.statusCode : null,
      loadMs: typeof record.loadMs === "number" ? record.loadMs : 0,
      error: typeof record.error === "string" ? record.error : null,
      statesScanned: typeof record.statesScanned === "number" ? record.statesScanned : 0,
      stateViolations: typeof record.stateViolations === "number" ? record.stateViolations : 0
    };
  });
}

function normalizeViolations(input: unknown): ViolationRecord[] {
  if (!Array.isArray(input)) {
    return [];
  }

  return input.map((violation) => {
    const record = violation as Record<string, unknown>;
    const rawNodes = Array.isArray(record.nodes) ? record.nodes : [];
    const nodes = rawNodes.map((node) => {
      const nodeRecord = node as Record<string, unknown>;
      const target = Array.isArray(nodeRecord.target)
        ? nodeRecord.target.filter((value): value is string => typeof value === "string")
        : [];
      return {
        target,
        html: typeof nodeRecord.html === "string" ? nodeRecord.html : "",
        failureSummary: typeof nodeRecord.failureSummary === "string" ? nodeRecord.failureSummary : "",
        impact: normalizeSeverity(nodeRecord.impact)
      };
    });
    const impact = normalizeSeverity(record.impact) ?? highestSeverity(nodes.map((node) => node.impact));

    return {
      url: typeof record.url === "string" ? record.url : "",
      stateLabel: typeof record.stateLabel === "string" ? record.stateLabel : undefined,
      ruleId: typeof record.ruleId === "string" ? record.ruleId : "unknown-rule",
      impact,
      help: typeof record.help === "string" ? record.help : "",
      description: typeof record.description === "string" ? record.description : "",
      helpUrl: typeof record.helpUrl === "string" ? record.helpUrl : "",
      tags: Array.isArray(record.tags) ? record.tags.filter((tag): tag is string => typeof tag === "string") : [],
      nodes
    };
  });
}

function normalizeResults(input: unknown): ScanResultsFile {
  const root = (input ?? {}) as Record<string, unknown>;
  const metadata = (root.metadata ?? {}) as Record<string, unknown>;
  const pages = normalizePages(root.pages);
  const violations = normalizeViolations(root.violations);
  const insights = buildInsights(pages, violations);

  const groupedIssues = Array.isArray(root.groupedIssues) ? root.groupedIssues : insights.groupedIssues;
  const score = typeof root.score === "number" ? root.score : insights.score;
  const fixOnce = Array.isArray(root.fixOnce) ? root.fixOnce : insights.fixOnce;
  const fixFirst = Array.isArray(root.fixFirst) ? root.fixFirst : insights.fixFirst;
  const toolVersions =
    metadata.toolVersions && typeof metadata.toolVersions === "object"
      ? (metadata.toolVersions as Record<string, string>)
      : {};

  return {
    metadata: {
      site: typeof metadata.site === "string" ? metadata.site : "",
      origin: typeof metadata.origin === "string" ? metadata.origin : "",
      sitemapTried: typeof metadata.sitemapTried === "string" ? metadata.sitemapTried : "",
      discoveryMode: metadata.discoveryMode === "sitemap" ? "sitemap" : "crawl",
      standard: "WCAG 2.2 AA",
      startedAt: typeof metadata.startedAt === "string" ? metadata.startedAt : "",
      finishedAt: typeof metadata.finishedAt === "string" ? metadata.finishedAt : "",
      maxPages: typeof metadata.maxPages === "number" ? metadata.maxPages : pages.length,
      concurrency: typeof metadata.concurrency === "number" ? metadata.concurrency : 1,
      effectiveConcurrency:
        typeof metadata.effectiveConcurrency === "number" ? metadata.effectiveConcurrency : undefined,
      timeoutMs: typeof metadata.timeoutMs === "number" ? metadata.timeoutMs : 30_000,
      ignoreRobots: metadata.ignoreRobots === true,
      deterministic: metadata.deterministic !== false,
      findingsFingerprint:
        typeof metadata.findingsFingerprint === "string" ? metadata.findingsFingerprint : undefined,
      journeyScan: metadata.journeyScan === true,
      maxStatesPerPage: typeof metadata.maxStatesPerPage === "number" ? metadata.maxStatesPerPage : undefined,
      automatedCoverageEstimate:
        typeof metadata.automatedCoverageEstimate === "number" ? metadata.automatedCoverageEstimate : undefined,
      confidencePotentialWithManual:
        typeof metadata.confidencePotentialWithManual === "number"
          ? metadata.confidencePotentialWithManual
          : undefined,
      toolVersions
    },
    pages,
    violations,
    groupedIssues,
    score,
    fixOnce,
    fixFirst,
    journeySummary:
      root.journeySummary && typeof root.journeySummary === "object"
        ? (root.journeySummary as ScanResultsFile["journeySummary"])
        : undefined,
    waiverSummary:
      root.waiverSummary && typeof root.waiverSummary === "object"
        ? (root.waiverSummary as ScanResultsFile["waiverSummary"])
        : undefined,
    coverageSummary:
      root.coverageSummary && typeof root.coverageSummary === "object"
        ? (root.coverageSummary as ScanResultsFile["coverageSummary"])
        : undefined,
    scanDelta:
      root.scanDelta && typeof root.scanDelta === "object"
        ? (root.scanDelta as ScanResultsFile["scanDelta"])
        : undefined,
    manualChecklist:
      Array.isArray(root.manualChecklist) ? (root.manualChecklist as ScanResultsFile["manualChecklist"]) : undefined
  };
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const reportsDir = path.resolve(args.dir ?? "./reports");
  const dryRun = args["dry-run"] === "true";

  let updated = 0;
  let failed = 0;

  const resultFiles = await findResultFiles(reportsDir);
  if (resultFiles.length === 0) {
    console.log(`No results.json files found under ${reportsDir}`);
    return;
  }

  for (const resultFile of resultFiles) {
    const reportFile = path.join(path.dirname(resultFile), "report.html");
    const csvFile = path.join(path.dirname(resultFile), "locations.csv");
    try {
      const raw = await fs.readFile(resultFile, "utf-8");
      const parsed = JSON.parse(raw) as unknown;
      const normalized = normalizeResults(parsed);
      const html = renderReportHtml(normalized);
      const csv = renderLocationCsv(normalized);
      if (!dryRun) {
        await fs.writeFile(reportFile, html, "utf-8");
        await fs.writeFile(csvFile, csv, "utf-8");
      }
      updated += 1;
    } catch (error) {
      failed += 1;
      console.error(`Failed to refresh ${reportFile}: ${formatError(error)}`);
    }
  }

  const modeLabel = dryRun ? "Would refresh" : "Refreshed";
  console.log(`${modeLabel} ${updated} report(s) from ${reportsDir}`);
  if (failed > 0) {
    console.log(`Failed: ${failed}`);
    process.exitCode = 1;
  }
}

main().catch((error) => {
  console.error(`Failed to refresh reports: ${formatError(error)}`);
  process.exit(1);
});
