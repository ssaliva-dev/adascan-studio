import { describe, expect, it } from "vitest";

import { applyWaivers, computeScanDelta, parseWaiverConfig } from "../src/enhancements";
import type { GroupedIssue, ViolationRecord } from "../src/types";

function sampleViolation(ruleId: string, url: string, selectors: string[]): ViolationRecord {
  return {
    url,
    ruleId,
    impact: "moderate",
    help: "help",
    description: "description",
    helpUrl: "",
    tags: [],
    nodes: selectors.map((selector) => ({
      target: [selector],
      html: "<div></div>",
      failureSummary: "summary",
      impact: "moderate"
    }))
  };
}

function groupedIssue(
  ruleId: string,
  impact: string | null,
  totalOccurrences: number,
  pagesAffected: number
): GroupedIssue {
  return {
    ruleId,
    impact,
    help: "help",
    description: "description",
    helpUrl: "",
    tags: [],
    wcagTags: [],
    totalOccurrences,
    pagesAffected,
    pageCoverage: 0,
    topPages: [],
    occurrences: []
  };
}

describe("parseWaiverConfig", () => {
  it("parses active waiver rules and skips expired entries", () => {
    const parsed = parseWaiverConfig(
      {
        waivers: [
          { waiverId: "a", ruleId: "region", expiresAt: "2027-01-01T00:00:00Z" },
          { waiverId: "b", ruleId: "aria-required-attr", expiresAt: "2020-01-01T00:00:00Z" }
        ]
      },
      "2026-02-20T00:00:00Z"
    );

    expect(parsed.rules).toHaveLength(1);
    expect(parsed.rules[0]?.ruleId).toBe("region");
    expect(parsed.rulesExpired).toBe(1);
  });
});

describe("applyWaivers", () => {
  it("suppresses violations matching rule and selector/url filters", () => {
    const input = [
      sampleViolation("region", "https://example.com/blog", ["header nav a"]),
      sampleViolation("region", "https://example.com/contact", ["main"]),
      sampleViolation("image-alt", "https://example.com/blog", ["img.hero"])
    ];

    const output = applyWaivers(input, [
      {
        waiverId: "rule-1",
        ruleId: "region",
        urlContains: "/blog",
        selectorContains: "header"
      }
    ]);

    expect(output.violations).toHaveLength(2);
    expect(output.suppressedViolations).toBe(1);
    expect(output.suppressedOccurrences).toBe(1);
    expect(output.matchedRuleIds).toEqual(["region"]);
  });
});

describe("computeScanDelta", () => {
  it("computes introduced/resolved/changed/unchanged rule sets", () => {
    const previous = [
      groupedIssue("region", "moderate", 8, 4),
      groupedIssue("image-alt", "serious", 2, 2),
      groupedIssue("meta-viewport", "minor", 1, 1)
    ];
    const current = [
      groupedIssue("region", "moderate", 8, 4),
      groupedIssue("image-alt", "critical", 3, 3),
      groupedIssue("aria-required-attr", "critical", 1, 1)
    ];

    const delta = computeScanDelta(current, previous);

    expect(delta.introducedRules).toEqual(["aria-required-attr"]);
    expect(delta.resolvedRules).toEqual(["meta-viewport"]);
    expect(delta.changedRules).toHaveLength(1);
    expect(delta.changedRules[0]?.ruleId).toBe("image-alt");
    expect(delta.unchangedRules).toBe(1);
  });
});
