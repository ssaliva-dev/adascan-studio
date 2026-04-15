import { describe, expect, it } from "vitest";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";

import { renderReportHtml, writeScanArtifacts } from "../src/report";
import type { ScanResultsFile } from "../src/types";

function sampleResults(): ScanResultsFile {
  return {
    metadata: {
      site: "https://example.com",
      origin: "https://example.com",
      sitemapTried: "https://example.com/sitemap.xml",
      discoveryMode: "crawl",
      standard: "WCAG 2.2 AA",
      startedAt: "2026-02-18T00:00:00.000Z",
      finishedAt: "2026-02-18T00:01:00.000Z",
      maxPages: 10,
      concurrency: 2,
      timeoutMs: 30000,
      ignoreRobots: false,
      toolVersions: {}
    },
    pages: [
      {
        url: "https://example.com",
        title: "Home",
        statusCode: 200,
        loadMs: 100,
        error: null,
        statesScanned: 0,
        stateViolations: 0
      }
    ],
    violations: [],
    groupedIssues: [
      {
        ruleId: "region",
        impact: "moderate",
        help: "All page content should be contained by landmarks",
        description: "desc",
        helpUrl: "https://dequeuniversity.com/rules/axe/4.10/region",
        tags: ["wcag2a", "wcag131"],
        wcagTags: ["wcag2a", "wcag131"],
        totalOccurrences: 2,
        pagesAffected: 1,
        pageCoverage: 1,
        topPages: [{ url: "https://example.com", occurrences: 2 }],
        occurrences: [
          {
            url: "https://example.com",
            selectors: ["main"],
            html: "<main></main>",
            failureSummary: "failure"
          }
        ]
      },
      {
        ruleId: "meta-viewport",
        impact: "minor",
        help: "Zooming and scaling must not be disabled",
        description: "desc",
        helpUrl: "https://dequeuniversity.com/rules/axe/4.10/meta-viewport",
        tags: ["wcag2aa"],
        wcagTags: ["wcag2aa"],
        totalOccurrences: 1,
        pagesAffected: 1,
        pageCoverage: 1,
        topPages: [{ url: "https://example.com", occurrences: 1 }],
        occurrences: [
          {
            url: "https://example.com",
            selectors: ["meta[name='viewport']"],
            html: "<meta>",
            failureSummary: "failure"
          }
        ]
      }
    ],
    score: 82,
    fixOnce: [],
    fixFirst: [],
    journeySummary: {
      pagesWithStateScans: 0,
      statesScanned: 0,
      stateViolations: 0
    },
    manualChecklist: []
  };
}

describe("renderReportHtml", () => {
  it("renders moderate and minor severities in summary and grouped issues", () => {
    const html = renderReportHtml(sampleResults());

    expect(html).toContain("<h3>moderate</h3>");
    expect(html).toContain("<h3>minor</h3>");
    expect(html).toContain('class="pill moderate"');
    expect(html).toContain('class="pill minor"');
  });

  it("computes scan delta against the previous run when writing artifacts", async () => {
    const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "adascan-report-test-"));

    const first = sampleResults();
    first.groupedIssues = [
      {
        ...first.groupedIssues[0],
        ruleId: "region",
        totalOccurrences: 2,
        pagesAffected: 1
      }
    ];
    first.violations = [];
    first.fixOnce = [];
    first.fixFirst = [];

    const firstOutput = await writeScanArtifacts(first, tempDir);
    const firstJson = JSON.parse(await fs.readFile(firstOutput.jsonPath, "utf-8")) as ScanResultsFile;
    expect(firstJson.scanDelta?.status).toBe("none");

    await new Promise((resolve) => setTimeout(resolve, 1100));

    const second = sampleResults();
    second.groupedIssues = [
      {
        ...second.groupedIssues[0],
        ruleId: "region",
        totalOccurrences: 4,
        pagesAffected: 1
      },
      {
        ...second.groupedIssues[0],
        ruleId: "aria-required-attr",
        impact: "critical",
        totalOccurrences: 1,
        pagesAffected: 1
      }
    ];
    second.violations = [];
    second.fixOnce = [];
    second.fixFirst = [];

    const secondOutput = await writeScanArtifacts(second, tempDir);
    const secondJson = JSON.parse(await fs.readFile(secondOutput.jsonPath, "utf-8")) as ScanResultsFile;

    expect(secondJson.scanDelta?.status).toBe("compared");
    expect(secondJson.scanDelta?.introducedRules).toContain("aria-required-attr");
    expect(secondJson.scanDelta?.changedRules[0]?.ruleId).toBe("region");
  });
});
