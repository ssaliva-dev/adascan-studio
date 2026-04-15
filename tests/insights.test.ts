import { describe, expect, it } from "vitest";

import { buildInsights } from "../src/insights";
import type { PageScanResult, ViolationRecord } from "../src/types";

function page(url: string): PageScanResult {
  return {
    url,
    title: "x",
    statusCode: 200,
    loadMs: 100,
    error: null,
    statesScanned: 0,
    stateViolations: 0
  };
}

function violation(
  ruleId: string,
  url: string,
  impact: string,
  selector: string,
  help = "Rule help"
): ViolationRecord {
  return {
    url,
    ruleId,
    impact,
    help,
    description: "desc",
    helpUrl: "https://example.com/help",
    tags: ["wcag2a"],
    nodes: [
      {
        target: [selector],
        html: `<div class="${selector.replace(/[^a-z]/gi, "")}"></div>`,
        failureSummary: "failure",
        impact
      }
    ]
  };
}

describe("buildInsights", () => {
  it("groups violations by ruleId with counts and top pages", () => {
    const pages = [page("https://a.com/"), page("https://a.com/about"), page("https://a.com/contact")];
    const violations: ViolationRecord[] = [
      violation("color-contrast", "https://a.com/", "serious", ".hero-title"),
      violation("color-contrast", "https://a.com/", "serious", ".hero-subtitle"),
      violation("color-contrast", "https://a.com/about", "serious", ".hero-title"),
      violation("skip-link", "https://a.com/contact", "moderate", ".skip-link")
    ];

    const insights = buildInsights(pages, violations);
    const grouped = insights.groupedIssues.find((item) => item.ruleId === "color-contrast");

    expect(grouped).toBeDefined();
    expect(grouped?.totalOccurrences).toBe(3);
    expect(grouped?.pagesAffected).toBe(2);
    expect(grouped?.topPages[0]?.url).toBe("https://a.com/");
    expect(grouped?.topPages[0]?.occurrences).toBe(2);
  });

  it("detects fix-once candidates for high-coverage shared navigation selectors", () => {
    const pages = [
      page("https://a.com/"),
      page("https://a.com/one"),
      page("https://a.com/two"),
      page("https://a.com/three"),
      page("https://a.com/four")
    ];
    const violations: ViolationRecord[] = [
      violation("aria-required-attr", "https://a.com/", "critical", "header .main-nav a"),
      violation("aria-required-attr", "https://a.com/one", "critical", "header .main-nav a"),
      violation("aria-required-attr", "https://a.com/two", "critical", "header .main-nav a")
    ];

    const insights = buildInsights(pages, violations);

    expect(insights.fixOnce.length).toBe(1);
    expect(insights.fixOnce[0]?.ruleId).toBe("aria-required-attr");
    expect(insights.fixOnce[0]?.sharedPattern).toBe("header/nav");
  });

  it("builds fix-first list and score", () => {
    const pages = [page("https://a.com/"), page("https://a.com/about"), page("https://a.com/contact")];
    const violations: ViolationRecord[] = [
      violation("aria-required-attr", "https://a.com/", "critical", "header nav a"),
      violation("aria-required-attr", "https://a.com/about", "critical", "header nav a"),
      violation("color-contrast", "https://a.com/", "serious", "main .hero"),
      violation("color-contrast", "https://a.com/about", "serious", "main .hero"),
      violation("color-contrast", "https://a.com/about", "serious", "main .hero-subtitle"),
      violation("color-contrast", "https://a.com/contact", "serious", "main .hero"),
      violation("heading-order", "https://a.com/contact", "moderate", "main h3")
    ];

    const insights = buildInsights(pages, violations);

    expect(insights.fixFirst.length).toBeGreaterThan(0);
    expect(insights.fixOnce.some((item) => item.ruleId === "aria-required-attr")).toBe(true);
    expect(insights.fixFirst.some((item) => item.ruleId === "aria-required-attr")).toBe(false);
    expect(insights.fixFirst[0]?.ruleId).toBe("heading-order");
    expect(insights.score).toBeLessThan(100);
    expect(insights.score).toBeGreaterThanOrEqual(0);
  });

  it("sorts grouped occurrences deterministically", () => {
    const pages = [page("https://a.com/b"), page("https://a.com/a")];
    const violations: ViolationRecord[] = [
      {
        ...violation("region", "https://a.com/b", "moderate", "main"),
        nodes: [
          {
            target: ["main section", "body > main"],
            html: "<main><section></section></main>",
            failureSummary: "failure",
            impact: "moderate"
          }
        ]
      },
      {
        ...violation("region", "https://a.com/a", "moderate", "main"),
        nodes: [
          {
            target: ["body > main", "main article"],
            html: "<main><article></article></main>",
            failureSummary: "failure",
            impact: "moderate"
          }
        ]
      }
    ];

    const insights = buildInsights(pages, violations);
    const grouped = insights.groupedIssues.find((item) => item.ruleId === "region");

    expect(grouped).toBeDefined();
    expect(grouped?.occurrences.length).toBe(2);
    expect(grouped?.occurrences[0]?.url).toBe("https://a.com/a");
    expect(grouped?.occurrences[1]?.url).toBe("https://a.com/b");
    expect(grouped?.occurrences[0]?.selectors).toEqual(["body > main", "main article"]);
    expect(grouped?.occurrences[1]?.selectors).toEqual(["body > main", "main section"]);
  });
});
