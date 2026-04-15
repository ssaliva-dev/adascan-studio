import type {
  FixFirstItem,
  FixOnceItem,
  GroupedIssue,
  PageScanResult,
  ViolationRecord
} from "./types";

const SEVERITY_ORDER: Record<string, number> = {
  critical: 5,
  serious: 4,
  moderate: 3,
  minor: 2,
  unknown: 1
};

const SCORE_WEIGHTS: Record<string, number> = {
  critical: 10,
  serious: 6,
  moderate: 3,
  minor: 1,
  unknown: 1
};

const PRIORITY_WEIGHTS: Record<string, number> = {
  critical: 10,
  serious: 6,
  moderate: 3,
  minor: 1,
  unknown: 1
};

function toImpact(impact: string | null): string {
  if (!impact) {
    return "unknown";
  }

  const normalized = impact.toLowerCase();
  if (normalized in SEVERITY_ORDER) {
    return normalized;
  }

  return "unknown";
}

function normalizeRuleId(ruleId: string): string {
  return ruleId.trim().toLowerCase();
}

function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}

function cleanSelector(selector: string): string {
  return selector
    .replace(/:nth-child\(\d+\)/g, "")
    .replace(/:nth-of-type\(\d+\)/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

function selectorPrefix(selector: string): string {
  const cleaned = cleanSelector(selector).replace(/>/g, " ");
  const parts = cleaned.split(" ").filter((part) => part.length > 0);
  if (parts.length === 0) {
    return "(unknown)";
  }

  const first = parts[0].toLowerCase();
  if ((first === "html" || first === "body" || first === "main") && parts.length > 1) {
    return parts[1].toLowerCase();
  }

  return first;
}

function inferPattern(selector: string): string {
  const target = selector.toLowerCase();
  if (/(header|masthead|top-nav|navbar|navigation|menu|site-header|\bnav\b)/.test(target)) {
    return "header/nav";
  }

  if (/(footer|site-footer|subfooter|bottom-nav)/.test(target)) {
    return "footer";
  }

  if (/(sidebar|aside|drawer)/.test(target)) {
    return "sidebar";
  }

  if (/(main|content|wrapper|container|layout)/.test(target)) {
    return "main/content";
  }

  return "generic-template";
}

function formatPct(value: number): string {
  return `${Math.round(value * 100)}%`;
}

function compareOccurrences(
  left: { url: string; stateLabel?: string; selectors: string[]; html: string; failureSummary: string },
  right: { url: string; stateLabel?: string; selectors: string[]; html: string; failureSummary: string }
): number {
  const byUrl = left.url.localeCompare(right.url);
  if (byUrl !== 0) {
    return byUrl;
  }

  const byState = (left.stateLabel ?? "").localeCompare(right.stateLabel ?? "");
  if (byState !== 0) {
    return byState;
  }

  const bySelector = left.selectors.join(",").localeCompare(right.selectors.join(","));
  if (bySelector !== 0) {
    return bySelector;
  }

  const byHtml = left.html.localeCompare(right.html);
  if (byHtml !== 0) {
    return byHtml;
  }

  return left.failureSummary.localeCompare(right.failureSummary);
}

function guidanceForRule(ruleId: string, help: string, description: string): string {
  const rule = ruleId.toLowerCase();
  if (rule.includes("color-contrast")) {
    return "Adjust text/background color pairs in shared styles so contrast passes across all reusable components.";
  }

  if (rule.includes("aria-required-attr")) {
    return "Add missing ARIA attributes where custom roles are used, or replace custom roles with native HTML elements.";
  }

  if (rule.includes("aria-required-children")) {
    return "Ensure ARIA container roles include required child roles, ideally in the shared component template.";
  }

  if (rule.includes("landmark")) {
    return "Define one consistent page landmark structure (header, nav, main, footer) in the base layout template.";
  }

  if (rule.includes("region")) {
    return "Wrap repeated content blocks in semantic landmark regions in the shared layout/component wrappers.";
  }

  if (rule.includes("skip-link")) {
    return "Ensure the skip link targets an existing focusable main-content region in the base template.";
  }

  if (rule.includes("heading-order")) {
    return "Update heading levels to follow a logical hierarchy in reusable page sections.";
  }

  if (rule.includes("role-img-alt") || rule.includes("image-alt")) {
    return "Add meaningful alternative text for informative images and remove redundant alt text on decorative images.";
  }

  if (rule.includes("label")) {
    return "Associate visible labels with form controls in shared form field components.";
  }

  if (rule.includes("link-name")) {
    return "Ensure link text is descriptive and unique for repeated link components.";
  }

  const fallback = help || description || "Review rule guidance and address in shared components first.";
  return `Resolve: ${fallback}. Apply fixes in reusable templates where possible.`;
}

function buildGroupedIssues(pages: PageScanResult[], violations: ViolationRecord[]): GroupedIssue[] {
  const grouped = new Map<
    string,
    {
      ruleId: string;
      impact: string | null;
      help: string;
      description: string;
      helpUrl: string;
      tags: Set<string>;
      wcagTags: Set<string>;
      pageCounts: Map<string, number>;
      totalOccurrences: number;
      occurrences: GroupedIssue["occurrences"];
    }
  >();

  for (const violation of violations) {
    const ruleKey = normalizeRuleId(violation.ruleId);
    const existing = grouped.get(ruleKey);
    const issueImpact = toImpact(violation.impact);

    if (!existing) {
      const tags = new Set(violation.tags);
      const wcagTags = new Set(violation.tags.filter((tag) => tag.toLowerCase().startsWith("wcag")));
      grouped.set(ruleKey, {
        ruleId: ruleKey,
        impact: issueImpact,
        help: violation.help,
        description: violation.description,
        helpUrl: violation.helpUrl,
        tags,
        wcagTags,
        pageCounts: new Map<string, number>(),
        totalOccurrences: 0,
        occurrences: []
      });
    }

    const issue = grouped.get(ruleKey);
    if (!issue) {
      continue;
    }

    if (
      SEVERITY_ORDER[toImpact(violation.impact)] >
      SEVERITY_ORDER[toImpact(issue.impact)]
    ) {
      issue.impact = toImpact(violation.impact);
    }

    if (!issue.help && violation.help) {
      issue.help = violation.help;
    }
    if (!issue.description && violation.description) {
      issue.description = violation.description;
    }
    if (!issue.helpUrl && violation.helpUrl) {
      issue.helpUrl = violation.helpUrl;
    }

    for (const tag of violation.tags) {
      issue.tags.add(tag);
      if (tag.toLowerCase().startsWith("wcag")) {
        issue.wcagTags.add(tag);
      }
    }

    if (!Array.isArray(violation.nodes) || violation.nodes.length === 0) {
      issue.totalOccurrences += 1;
      issue.pageCounts.set(violation.url, (issue.pageCounts.get(violation.url) ?? 0) + 1);
      issue.occurrences.push({
        url: violation.url,
        stateLabel: violation.stateLabel,
        selectors: [],
        html: "",
        failureSummary: ""
      });
      continue;
    }

    for (const node of violation.nodes) {
      issue.totalOccurrences += 1;
      issue.pageCounts.set(violation.url, (issue.pageCounts.get(violation.url) ?? 0) + 1);
      issue.occurrences.push({
        url: violation.url,
        stateLabel: violation.stateLabel,
        selectors: node.target,
        html: node.html,
        failureSummary: node.failureSummary
      });
    }
  }

  const scannedPages = Math.max(1, pages.length);

  return Array.from(grouped.values())
    .map((issue) => {
      const topPages = Array.from(issue.pageCounts.entries())
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .slice(0, 5)
        .map(([url, count]) => ({ url, occurrences: count }));

      const pagesAffected = issue.pageCounts.size;
      const pageCoverage = pagesAffected / scannedPages;
      const occurrences = issue.occurrences
        .map((entry) => ({
          ...entry,
          selectors: [...entry.selectors].sort((left, right) => left.localeCompare(right))
        }))
        .sort(compareOccurrences);

      return {
        ruleId: issue.ruleId,
        impact: issue.impact,
        help: issue.help,
        description: issue.description,
        helpUrl: issue.helpUrl,
        tags: Array.from(issue.tags).sort(),
        wcagTags: Array.from(issue.wcagTags).sort(),
        totalOccurrences: issue.totalOccurrences,
        pagesAffected,
        pageCoverage,
        topPages,
        occurrences
      };
    })
    .sort((a, b) => {
      const diff = SEVERITY_ORDER[toImpact(b.impact)] - SEVERITY_ORDER[toImpact(a.impact)];
      if (diff !== 0) {
        return diff;
      }

      return b.totalOccurrences - a.totalOccurrences || a.ruleId.localeCompare(b.ruleId);
    });
}

function buildFixOnce(groupedIssues: GroupedIssue[], totalPages: number): FixOnceItem[] {
  if (totalPages <= 0) {
    return [];
  }

  const candidatePatterns = new Set(["header/nav", "footer", "sidebar", "main/content"]);
  const output: FixOnceItem[] = [];

  for (const issue of groupedIssues) {
    if (issue.pagesAffected / totalPages < 0.4) {
      continue;
    }

    const patternCounts = new Map<string, number>();
    let selectorSamples = 0;

    for (const occurrence of issue.occurrences) {
      const selectors = occurrence.selectors.length > 0 ? occurrence.selectors : ["(unknown)"];
      for (const selector of selectors) {
        const pattern = inferPattern(`${selectorPrefix(selector)} ${selector}`);
        patternCounts.set(pattern, (patternCounts.get(pattern) ?? 0) + 1);
        selectorSamples += 1;
      }
    }

    if (selectorSamples === 0) {
      continue;
    }

    let dominantPattern = "";
    let dominantCount = 0;
    for (const [pattern, count] of patternCounts.entries()) {
      if (count > dominantCount || (count === dominantCount && pattern.localeCompare(dominantPattern) < 0)) {
        dominantPattern = pattern;
        dominantCount = count;
      }
    }

    const dominantRatio = dominantCount / selectorSamples;
    if (dominantRatio < 0.55 || !candidatePatterns.has(dominantPattern)) {
      continue;
    }

    output.push({
      ruleId: issue.ruleId,
      impact: issue.impact,
      pagesAffected: issue.pagesAffected,
      pageCoverage: issue.pagesAffected / totalPages,
      totalOccurrences: issue.totalOccurrences,
      sharedPattern: dominantPattern,
      estimatedImpact: `Likely removes ~${issue.totalOccurrences} occurrence(s) across ${issue.pagesAffected} page(s).`,
      guidance: `Fix this once in the shared ${dominantPattern} template/component, then retest affected page types.`
    });
  }

  return output
    .sort((a, b) => {
      const sev = SEVERITY_ORDER[toImpact(b.impact)] - SEVERITY_ORDER[toImpact(a.impact)];
      if (sev !== 0) {
        return sev;
      }
      return b.pagesAffected - a.pagesAffected || b.totalOccurrences - a.totalOccurrences;
    })
    .slice(0, 20);
}

function buildFixFirst(groupedIssues: GroupedIssue[], excludedRuleIds: Set<string>): FixFirstItem[] {
  return groupedIssues
    .filter((issue) => !excludedRuleIds.has(normalizeRuleId(issue.ruleId)))
    .map((issue) => {
      const impact = toImpact(issue.impact);
      const priorityScore =
        (PRIORITY_WEIGHTS[impact] ?? PRIORITY_WEIGHTS.unknown) *
        issue.pagesAffected *
        Math.max(1, issue.totalOccurrences);

      return {
        ruleId: issue.ruleId,
        impact: issue.impact,
        pagesAffected: issue.pagesAffected,
        totalOccurrences: issue.totalOccurrences,
        priorityScore,
        guidance: guidanceForRule(issue.ruleId, issue.help, issue.description),
        help: issue.help,
        helpUrl: issue.helpUrl
      };
    })
    .sort((a, b) => {
      const sev = SEVERITY_ORDER[toImpact(b.impact)] - SEVERITY_ORDER[toImpact(a.impact)];
      if (sev !== 0) {
        return sev;
      }

      return (
        b.priorityScore - a.priorityScore ||
        b.pagesAffected - a.pagesAffected ||
        b.totalOccurrences - a.totalOccurrences ||
        a.ruleId.localeCompare(b.ruleId)
      );
    })
    .slice(0, 10);
}

function calculateScore(groupedIssues: GroupedIssue[], totalPages: number): number {
  if (groupedIssues.length === 0 || totalPages <= 0) {
    return 100;
  }

  let penalty = 0;
  for (const issue of groupedIssues) {
    const impact = toImpact(issue.impact);
    const severityWeight = SCORE_WEIGHTS[impact] ?? SCORE_WEIGHTS.unknown;
    const coverage = clamp(issue.pagesAffected / totalPages, 0, 1);
    const occurrenceFactor = Math.log10(issue.totalOccurrences + 1);
    penalty += severityWeight * (0.4 + coverage * 1.2) * occurrenceFactor;
  }

  const score = Math.round(100 - penalty);
  return clamp(score, 0, 100);
}

export interface DerivedInsights {
  groupedIssues: GroupedIssue[];
  score: number;
  fixOnce: FixOnceItem[];
  fixFirst: FixFirstItem[];
}

export function buildInsights(pages: PageScanResult[], violations: ViolationRecord[]): DerivedInsights {
  const groupedIssues = buildGroupedIssues(pages, violations);
  const totalPages = pages.length;
  const fixOnce = buildFixOnce(groupedIssues, totalPages);
  const fixOnceRuleIds = new Set(fixOnce.map((item) => normalizeRuleId(item.ruleId)));

  return {
    groupedIssues,
    score: calculateScore(groupedIssues, totalPages),
    fixOnce,
    fixFirst: buildFixFirst(groupedIssues, fixOnceRuleIds)
  };
}

export function formatCoverageLabel(value: number): string {
  return formatPct(clamp(value, 0, 1));
}
