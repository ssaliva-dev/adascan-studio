import { promises as fs } from "node:fs";
import path from "node:path";

import { computeScanDelta } from "./enhancements";
import type { GroupedIssue, ScanResultsFile } from "./types";
import { timestampStamp, toDomainFolderName } from "./url-utils";

const SEVERITIES = ["critical", "serious", "moderate", "minor", "unknown"] as const;
type Severity = (typeof SEVERITIES)[number];
const SEVERITY_RANK: Record<Severity, number> = {
  critical: 5,
  serious: 4,
  moderate: 3,
  minor: 2,
  unknown: 1
};

const REPORT_DISCLAIMER_TEXT =
  "Disclaimer: Automated scan results are informational only, are not legal advice, and do not guarantee ADA or WCAG compliance. Manual testing with assistive technology is required.";

export interface SavedOutputs {
  reportDir: string;
  jsonPath: string;
  htmlPath: string;
  csvPath: string;
}

function toSeverity(impact: string | null): Severity {
  if (!impact) {
    return "unknown";
  }

  const normalized = impact.toLowerCase();
  if (SEVERITIES.includes(normalized as Severity)) {
    return normalized as Severity;
  }

  return "unknown";
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function clip(text: string, limit = 320): string {
  if (text.length <= limit) {
    return text;
  }

  return `${text.slice(0, limit)}...`;
}

function pct(value: number): string {
  return `${Math.round(value * 100)}%`;
}

function compareSeverityDesc(leftImpact: string | null, rightImpact: string | null): number {
  return SEVERITY_RANK[toSeverity(rightImpact)] - SEVERITY_RANK[toSeverity(leftImpact)];
}

function normalizeRuleId(ruleId: string): string {
  return ruleId.trim().toLowerCase();
}

interface ScoreTheme {
  color: string;
  track: string;
  glow: string;
  label: string;
}

function getScoreTheme(score: number): ScoreTheme {
  if (score >= 85) {
    return {
      color: "#166534",
      track: "#dcfce7",
      glow: "rgba(22, 101, 52, 0.25)",
      label: "Strong"
    };
  }

  if (score >= 70) {
    return {
      color: "#0f766e",
      track: "#ccfbf1",
      glow: "rgba(15, 118, 110, 0.25)",
      label: "Good"
    };
  }

  if (score >= 55) {
    return {
      color: "#b45309",
      track: "#fef3c7",
      glow: "rgba(180, 83, 9, 0.25)",
      label: "Needs Work"
    };
  }

  if (score >= 40) {
    return {
      color: "#c2410c",
      track: "#ffedd5",
      glow: "rgba(194, 65, 12, 0.25)",
      label: "High Risk"
    };
  }

  return {
    color: "#b91c1c",
    track: "#fee2e2",
    glow: "rgba(185, 28, 28, 0.25)",
    label: "Critical Risk"
  };
}

function buildSeveritySummary(groupedIssues: GroupedIssue[]): Map<Severity, number> {
  const counts = new Map<Severity, number>(SEVERITIES.map((severity) => [severity, 0]));
  for (const issue of groupedIssues) {
    const severity = toSeverity(issue.impact);
    counts.set(severity, (counts.get(severity) ?? 0) + issue.totalOccurrences);
  }

  return counts;
}

function renderTopPages(issue: GroupedIssue): string {
  if (issue.topPages.length === 0) {
    return "n/a";
  }

  return issue.topPages
    .slice(0, 5)
    .map(
      (entry) =>
        `<div><a href="${escapeHtml(entry.url)}" target="_blank" rel="noreferrer">${escapeHtml(
          entry.url
        )}</a> <span class="muted">(${entry.occurrences})</span></div>`
    )
    .join("");
}

function renderIssueOccurrences(issue: GroupedIssue, occurrenceGroupId: string): string {
  if (issue.occurrences.length === 0) {
    return "<p class=\"muted\">No node-level details captured.</p>";
  }

  const visibleLimit = 3;
  const hiddenCount = Math.max(0, issue.occurrences.length - visibleLimit);

  const items = issue.occurrences
    .map((occurrence, index) => {
      const selectors = occurrence.selectors.length > 0 ? occurrence.selectors.join(", ") : "(no selector)";
      const snippet = clip(occurrence.html || "(no snippet)");
      const failure = clip(occurrence.failureSummary || "", 260);
      const stateLabel = occurrence.stateLabel ? `<span class="state-chip">${escapeHtml(occurrence.stateLabel)}</span>` : "";
      const hiddenClass = index >= visibleLimit ? " occurrence-extra" : "";

      return `<div class="occurrence${hiddenClass}">
        <p class="occurrence-url"><a href="${escapeHtml(occurrence.url)}" target="_blank" rel="noreferrer">${escapeHtml(
          occurrence.url
        )}</a>${stateLabel}</p>
        <div class="selector"><code>${escapeHtml(selectors)}</code></div>
        <pre>${escapeHtml(snippet)}</pre>
        ${failure ? `<p class="failure">${escapeHtml(failure)}</p>` : ""}
      </div>`;
    })
    .join("");

  const showMoreButton =
    hiddenCount > 0
      ? `<button
            type="button"
            class="evidence-toggle"
            data-group-id="${escapeHtml(occurrenceGroupId)}"
            data-open-label="Show ${hiddenCount} more evidence item(s)"
            data-close-label="Show fewer evidence items"
            aria-expanded="false"
          >Show ${hiddenCount} more evidence item(s)</button>`
      : "";

  return `<div id="${escapeHtml(occurrenceGroupId)}" class="occurrence-group">
    ${items}
  </div>
  ${showMoreButton}`;
}

function buildGroupedIssueRows(groupedIssues: GroupedIssue[], pdfMode: boolean): string {
  if (groupedIssues.length === 0) {
    return `<tr><td colspan="7">No violations detected for the selected standard.</td></tr>`;
  }

  return [...groupedIssues]
    .sort((a, b) => {
      const sev = compareSeverityDesc(a.impact, b.impact);
      if (sev !== 0) {
        return sev;
      }

      return b.totalOccurrences - a.totalOccurrences || a.ruleId.localeCompare(b.ruleId);
    })
    .map((issue, index) => {
      const severity = toSeverity(issue.impact);
      const wcagTags = issue.wcagTags.join(", ") || "n/a";
      const searchable = [
        issue.ruleId,
        issue.help,
        issue.description,
        issue.tags.join(" "),
        wcagTags
      ]
        .join(" ")
        .toLowerCase();
      const detailId = `issue-detail-${index}-${issue.ruleId
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-+|-+$/g, "") || "rule"}`;
      const occurrenceGroupId = `${detailId}-occurrences`;
      const detailButton = pdfMode
        ? `<span class="muted">Open HTML report</span>`
        : `<button
            type="button"
            class="detail-toggle"
            data-detail-id="${detailId}"
            data-open-label="View details"
            data-close-label="Hide details"
            aria-expanded="false"
          >View evidence</button>`;
      const detailContent = pdfMode
        ? `<p class="muted">Node-level selectors/snippets are intentionally omitted in PDF mode. Open the HTML report for full details.</p>`
        : renderIssueOccurrences(issue, occurrenceGroupId);

      return `<tr class="issue-row" data-severity="${severity}" data-search="${escapeHtml(searchable)}" data-detail-id="${detailId}">
        <td><span class="pill ${severity}">${severity}</span></td>
        <td>
          <strong>${escapeHtml(issue.ruleId)}</strong>
          <p>${escapeHtml(issue.help || issue.description || "No description")}</p>
          ${issue.helpUrl ? `<a href="${escapeHtml(issue.helpUrl)}" target="_blank" rel="noreferrer">Rule help</a>` : ""}
        </td>
        <td>${escapeHtml(wcagTags)}</td>
        <td>${issue.pagesAffected} <span class="muted">(${pct(issue.pageCoverage)})</span></td>
        <td>${issue.totalOccurrences}</td>
        <td>${renderTopPages(issue)}</td>
        <td>
          ${detailButton}
        </td>
      </tr>
      <tr id="${detailId}" class="issue-detail-row" aria-hidden="true">
        <td colspan="7">
          <div class="issue-detail-content">
            ${detailContent}
          </div>
        </td>
      </tr>`;
    })
    .join("");
}

interface LocationIndexEntry {
  severity: Severity;
  ruleId: string;
  help: string;
  guidance: string;
  url: string;
  stateLabel: string;
  selector: string;
  occurrences: number;
  failureSummary: string;
  snippet: string;
  helpUrl: string;
  searchable: string;
}

function buildLocationIndexEntries(results: ScanResultsFile): LocationIndexEntry[] {
  const fixGuidanceByRule = new Map<string, string>();
  for (const item of results.fixFirst) {
    fixGuidanceByRule.set(normalizeRuleId(item.ruleId), item.guidance);
  }

  const grouped = new Map<string, LocationIndexEntry>();

  for (const issue of results.groupedIssues) {
    const severity = toSeverity(issue.impact);
    const ruleId = issue.ruleId;
    const ruleKey = normalizeRuleId(ruleId);
    const help = issue.help || issue.description || "No rule description available.";
    const guidance =
      fixGuidanceByRule.get(ruleKey) ||
      issue.help ||
      issue.description ||
      "Review this rule and update shared markup/components first.";

    const fallbackOccurrences =
      issue.occurrences.length > 0
        ? issue.occurrences
        : [
            {
              url: issue.topPages[0]?.url ?? "",
              selectors: [],
              stateLabel: undefined,
              html: "",
              failureSummary: ""
            }
          ];

    for (const occurrence of fallbackOccurrences) {
      const url = occurrence.url || issue.topPages[0]?.url || "";
      const selector =
        occurrence.selectors.length > 0 ? occurrence.selectors.join(" | ") : "(no selector captured)";
      const stateLabel = occurrence.stateLabel ?? "";
      const key = `${ruleKey}\u0000${url}\u0000${stateLabel}\u0000${selector}`;
      const existing = grouped.get(key);
      if (existing) {
        existing.occurrences += 1;
        if (!existing.failureSummary && occurrence.failureSummary) {
          existing.failureSummary = clip(occurrence.failureSummary, 260);
        }
        if (!existing.snippet && occurrence.html) {
          existing.snippet = clip(occurrence.html, 260);
        }
        continue;
      }

      grouped.set(key, {
        severity,
        ruleId,
        help,
        guidance,
        url,
        stateLabel,
        selector,
        occurrences: 1,
        failureSummary: clip(occurrence.failureSummary || "", 260),
        snippet: clip(occurrence.html || "", 260),
        helpUrl: issue.helpUrl || "",
        searchable: [severity, ruleId, help, guidance, url, stateLabel, selector].join(" ").toLowerCase()
      });
    }
  }

  return Array.from(grouped.values()).sort((left, right) => {
    const sev = SEVERITY_RANK[right.severity] - SEVERITY_RANK[left.severity];
    if (sev !== 0) {
      return sev;
    }

    const byRule = left.ruleId.localeCompare(right.ruleId);
    if (byRule !== 0) {
      return byRule;
    }

    const byUrl = left.url.localeCompare(right.url);
    if (byUrl !== 0) {
      return byUrl;
    }

    return left.selector.localeCompare(right.selector);
  });
}

function buildLocationIndexRows(results: ScanResultsFile, pdfMode: boolean): string {
  const entries = buildLocationIndexEntries(results);
  if (entries.length === 0) {
    return `<tr><td colspan="7">No error locations available.</td></tr>`;
  }

  return entries
    .map((entry, index) => {
      const detailId = `location-detail-${index}-${entry.ruleId
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-+|-+$/g, "") || "rule"}`;
      const detailButton = pdfMode
        ? `<span class="muted">Open HTML report</span>`
        : `<button
            type="button"
            class="detail-toggle"
            data-detail-id="${detailId}"
            data-open-label="View context"
            data-close-label="Hide context"
            aria-expanded="false"
          >View context</button>`;
      const detailContent =
        entry.failureSummary || entry.snippet
          ? `<p><strong>Failure summary:</strong> ${escapeHtml(entry.failureSummary || "n/a")}</p>
             ${entry.snippet ? `<pre>${escapeHtml(entry.snippet)}</pre>` : ""}`
          : `<p class="muted">No node-level snippet captured for this location.</p>`;
      const ruleCell = entry.helpUrl
        ? `<strong>${escapeHtml(entry.ruleId)}</strong><p>${escapeHtml(clip(entry.help, 120))}</p><a href="${escapeHtml(
            entry.helpUrl
          )}" target="_blank" rel="noreferrer">Rule help</a>`
        : `<strong>${escapeHtml(entry.ruleId)}</strong><p>${escapeHtml(clip(entry.help, 120))}</p>`;
      const urlCell = entry.url
        ? `<a href="${escapeHtml(entry.url)}" target="_blank" rel="noreferrer">${escapeHtml(entry.url)}</a>${
            entry.stateLabel ? `<div class="muted">State: ${escapeHtml(entry.stateLabel)}</div>` : ""
          }`
        : `<span class="muted">n/a</span>`;

      return `<tr class="location-row" data-severity="${entry.severity}" data-search="${escapeHtml(
        entry.searchable
      )}" data-detail-id="${detailId}">
        <td><span class="pill ${entry.severity}">${entry.severity}</span></td>
        <td>${ruleCell}</td>
        <td class="location-cell-url">${urlCell}</td>
        <td class="location-cell-selector"><code>${escapeHtml(entry.selector)}</code></td>
        <td>${entry.occurrences}</td>
        <td>${escapeHtml(clip(entry.guidance, 170))}</td>
        <td>${detailButton}</td>
      </tr>
      <tr id="${detailId}" class="issue-detail-row location-detail-row" aria-hidden="true">
        <td colspan="7">
          <div class="issue-detail-content">
            ${detailContent}
          </div>
        </td>
      </tr>`;
    })
    .join("");
}

function escapeCsvValue(value: string): string {
  const escaped = value.replaceAll('"', '""');
  return `"${escaped}"`;
}

export function renderLocationCsv(results: ScanResultsFile): string {
  const entries = buildLocationIndexEntries(results);
  const header = [
    "severity",
    "rule_id",
    "page_url",
    "state_label",
    "selector_path",
    "occurrences",
    "rule_summary",
    "fix_guidance",
    "failure_summary",
    "html_snippet",
    "rule_help_url"
  ];

  const rows = entries.map((entry) =>
    [
      entry.severity,
      entry.ruleId,
      entry.url,
      entry.stateLabel,
      entry.selector,
      String(entry.occurrences),
      entry.help,
      entry.guidance,
      entry.failureSummary,
      entry.snippet,
      entry.helpUrl
    ]
      .map((value) => escapeCsvValue(value))
      .join(",")
  );

  return [header.join(","), ...rows].join("\n");
}

function buildRemediationChecklistItems(results: ScanResultsFile): string {
  if (results.groupedIssues.length === 0) {
    return `<li class="manual-empty">No automated findings were detected in this run.</li>`;
  }

  const fixFirstByRule = new Map(results.fixFirst.map((item) => [normalizeRuleId(item.ruleId), item]));

  return [...results.groupedIssues]
    .sort((a, b) => {
      const sev = compareSeverityDesc(a.impact, b.impact);
      if (sev !== 0) {
        return sev;
      }

      return b.pagesAffected - a.pagesAffected || b.totalOccurrences - a.totalOccurrences;
    })
    .map((issue, index) => {
      const severity = toSeverity(issue.impact);
      const normalizedRuleId = normalizeRuleId(issue.ruleId);
      const fixFirstItem = fixFirstByRule.get(normalizedRuleId);
      const slug =
        issue.ruleId
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, "-")
          .replace(/^-+|-+$/g, "") || `issue-${index + 1}`;
      const inputId = `remediation-check-${slug}-${index + 1}`;
      const summary = fixFirstItem?.help || issue.help || issue.description || "No summary available.";
      const guidance =
        fixFirstItem?.guidance ||
        issue.help ||
        issue.description ||
        "Review the affected template/component and update markup to satisfy WCAG requirements.";
      const wcagTags = issue.wcagTags.length > 0 ? issue.wcagTags.join(", ") : "n/a";
      const topPages =
        issue.topPages.length > 0
          ? `<ul class="remediation-pages-list">${issue.topPages
              .slice(0, 3)
              .map(
                (entry) =>
                  `<li><a href="${escapeHtml(entry.url)}" target="_blank" rel="noreferrer">${escapeHtml(
                    entry.url
                  )}</a> <span class="muted">(${entry.occurrences})</span></li>`
              )
              .join("")}</ul>`
          : `<span class="muted">n/a</span>`;

      return `<li class="remediation-item ${severity}" data-remediate-id="${escapeHtml(normalizedRuleId)}">
        <label class="remediation-head" for="${inputId}">
          <input id="${inputId}" class="remediation-check-input" type="checkbox" data-remediate-id="${escapeHtml(normalizedRuleId)}">
          <span class="pill ${severity}">${severity}</span>
          <span class="remediation-title">${escapeHtml(issue.ruleId)}</span>
          <span class="remediation-inline-metrics">${issue.pagesAffected} page(s) • ${issue.totalOccurrences} occurrence(s)</span>
        </label>
        <p class="remediation-summary">${escapeHtml(summary)}</p>
        <p class="remediation-guidance"><strong>Action:</strong> ${escapeHtml(guidance)}</p>
        <p class="remediation-meta-line"><strong>WCAG tags:</strong> ${escapeHtml(wcagTags)}${
          fixFirstItem ? ` | <strong>Priority score:</strong> ${fixFirstItem.priorityScore.toFixed(2)}` : ""
        }</p>
        <div class="remediation-pages"><strong>Start with pages:</strong>${topPages}</div>
        ${
          issue.helpUrl
            ? `<p class="remediation-link"><a href="${escapeHtml(issue.helpUrl)}" target="_blank" rel="noreferrer">Rule reference</a></p>`
            : ""
        }
      </li>`;
    })
    .join("");
}

function buildFixOnceRows(results: ScanResultsFile): string {
  if (results.fixOnce.length === 0) {
    return `<tr><td colspan="7">No strong fix-once template opportunities detected in this run.</td></tr>`;
  }

  return [...results.fixOnce]
    .sort((a, b) => {
      const sev = compareSeverityDesc(a.impact, b.impact);
      if (sev !== 0) {
        return sev;
      }

      return b.pagesAffected - a.pagesAffected || b.totalOccurrences - a.totalOccurrences;
    })
    .map((item, index) => {
      const severity = toSeverity(item.impact);
      const detailId = `fix-once-detail-${index}-${item.ruleId
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-+|-+$/g, "") || "rule"}`;

      return `<tr>
        <td><span class="pill ${severity}">${severity}</span></td>
        <td><strong>${escapeHtml(item.ruleId)}</strong></td>
        <td>${item.pagesAffected} <span class="muted">(${pct(item.pageCoverage)})</span></td>
        <td>${item.totalOccurrences}</td>
        <td>${escapeHtml(item.sharedPattern)}</td>
        <td>${escapeHtml(item.estimatedImpact)}</td>
        <td>
          <button
            type="button"
            class="detail-toggle"
            data-detail-id="${detailId}"
            data-open-label="View guidance"
            data-close-label="Hide guidance"
            aria-expanded="false"
          >View guidance</button>
        </td>
      </tr>
      <tr id="${detailId}" class="issue-detail-row fix-once-detail-row" aria-hidden="true">
        <td colspan="7">
          <div class="issue-detail-content">
            <div class="guidance-detail-copy">
              <p><strong>Fix guidance:</strong> ${escapeHtml(item.guidance)}</p>
              <p><strong>Why this is likely template-level:</strong> The issue appears across ${item.pagesAffected} page(s) and maps to shared pattern <code>${escapeHtml(item.sharedPattern)}</code>.</p>
              <p><strong>Estimated impact:</strong> ${escapeHtml(item.estimatedImpact)}</p>
            </div>
          </div>
        </td>
      </tr>`;
    })
    .join("");
}

function buildFixFirstRows(results: ScanResultsFile): string {
  if (results.fixFirst.length === 0) {
    return `<tr><td colspan="7">No prioritized fixes available.</td></tr>`;
  }

  return [...results.fixFirst]
    .sort((a, b) => {
      const sev = compareSeverityDesc(a.impact, b.impact);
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
    .map((item, index) => {
      const severity = toSeverity(item.impact);
      const detailId = `fix-first-detail-${index}-${item.ruleId
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-+|-+$/g, "") || "rule"}`;
      const guidancePreview = clip(item.guidance, 110);

      return `<tr>
        <td>${index + 1}</td>
        <td><span class="pill ${severity}">${severity}</span></td>
        <td><strong>${escapeHtml(item.ruleId)}</strong></td>
        <td>${item.pagesAffected}</td>
        <td>${item.totalOccurrences}</td>
        <td>${escapeHtml(guidancePreview)}</td>
        <td>
          <button
            type="button"
            class="detail-toggle"
            data-detail-id="${detailId}"
            data-open-label="View guidance"
            data-close-label="Hide guidance"
            aria-expanded="false"
          >View guidance</button>
        </td>
      </tr>
      <tr id="${detailId}" class="issue-detail-row fix-first-detail-row" aria-hidden="true">
        <td colspan="7">
          <div class="issue-detail-content">
            <div class="guidance-detail-copy">
              <p><strong>Fix guidance:</strong> ${escapeHtml(item.guidance)}</p>
              <p><strong>Why this is prioritized:</strong> ${severity} severity affecting ${item.pagesAffected} page(s) with ${item.totalOccurrences} occurrence(s); computed priority score ${item.priorityScore.toFixed(
                2
              )}.</p>
              <p><strong>Rule summary:</strong> ${escapeHtml(item.help || "n/a")}</p>
              ${
                item.helpUrl
                  ? `<p><strong>Reference:</strong> <a href="${escapeHtml(item.helpUrl)}" target="_blank" rel="noreferrer">${escapeHtml(item.helpUrl)}</a></p>`
                  : ""
              }
            </div>
          </div>
        </td>
      </tr>`;
    })
    .join("");
}

function buildManualChecklistItems(results: ScanResultsFile): string {
  const items = results.manualChecklist ?? [];
  if (items.length === 0) {
    return `<li class="manual-empty">No manual checklist included for this scan.</li>`;
  }

  return items
    .map((item, index) => {
      const slug =
        item.id
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, "-")
          .replace(/^-+|-+$/g, "") || `check-${index + 1}`;
      const inputId = `manual-check-${slug}-${index + 1}`;
      const sampleUrls =
        item.sampleUrls.length > 0
          ? `<ul class="manual-sample-list">${item.sampleUrls
              .slice(0, 3)
              .map(
                (url) =>
                  `<li><a href="${escapeHtml(url)}" target="_blank" rel="noreferrer">${escapeHtml(url)}</a></li>`
              )
              .join("")}</ul>`
          : `<span class="muted">n/a</span>`;
      const checked = item.status === "completed" ? " checked" : "";

      return `<li class="manual-item" data-check-id="${escapeHtml(item.id)}">
        <label class="manual-check-head" for="${inputId}">
          <input id="${inputId}" class="manual-check-input" type="checkbox" data-check-id="${escapeHtml(item.id)}"${checked}>
          <span class="manual-check-title">${escapeHtml(item.title)}</span>
          <span class="manual-check-id">${escapeHtml(item.id)}</span>
        </label>
        <p class="manual-why">${escapeHtml(item.why)}</p>
        <p class="manual-how"><strong>How to test:</strong> ${escapeHtml(item.howToTest)}</p>
        <div class="manual-samples"><strong>Sample URLs:</strong>${sampleUrls}</div>
      </li>`;
    })
    .join("");
}

function buildCoverageCards(results: ScanResultsFile): string {
  const summary = results.coverageSummary;
  if (!summary) {
    return `<div class="grid">
      <div class="card"><h3>Pages Queued</h3><p>${results.pages.length}</p></div>
      <div class="card"><h3>Pages Scanned</h3><p>${results.pages.length}</p></div>
      <div class="card"><h3>Page Errors</h3><p>${results.pages.filter((page) => page.error).length}</p></div>
      <div class="card"><h3>Discovery</h3><p>${escapeHtml(results.metadata.discoveryMode)}</p></div>
    </div>`;
  }

  return `<div class="grid">
    <div class="card"><h3>Pages Queued</h3><p>${summary.pagesQueued}</p></div>
    <div class="card"><h3>Pages Scanned</h3><p>${summary.pagesScanned}</p></div>
    <div class="card"><h3>Page Errors</h3><p>${summary.pagesErrored}</p></div>
    <div class="card"><h3>Robots Blocked</h3><p>${summary.pagesBlockedByRobots}</p></div>
    <div class="card"><h3>Sitemap URLs</h3><p>${summary.sitemapUrlsDiscovered}</p></div>
    <div class="card"><h3>Crawl Links</h3><p>${summary.crawlLinksDiscovered}</p></div>
  </div>
  <p class="muted">
    Queue ended: <strong>${summary.queueExhausted ? "yes" : "no"}</strong> |
    Max pages reached: <strong>${summary.maxPagesReached ? "yes" : "no"}</strong>
  </p>`;
}

function buildWaiverSummary(results: ScanResultsFile): string {
  const summary = results.waiverSummary;
  if (!summary || !summary.enabled) {
    return `<p class="muted">Waiver rules are disabled for this scan.</p>`;
  }

  if (summary.loadError) {
    return `<p class="muted">Waiver file could not be loaded: ${escapeHtml(summary.loadError)}</p>`;
  }

  const matchedRules =
    summary.matchedRuleIds.length > 0
      ? summary.matchedRuleIds.map((ruleId) => `<code>${escapeHtml(ruleId)}</code>`).join(" ")
      : "none";

  return `<p><strong>Source:</strong> <code>${escapeHtml(summary.sourcePath ?? "n/a")}</code></p>
  <p><strong>Rules loaded:</strong> ${summary.rulesLoaded} | <strong>Expired:</strong> ${summary.rulesExpired}</p>
  <p><strong>Suppressed violations:</strong> ${summary.suppressedViolations} | <strong>Suppressed occurrences:</strong> ${summary.suppressedOccurrences}</p>
  <p><strong>Matched rule IDs:</strong> ${matchedRules}</p>`;
}

function renderRuleList(ruleIds: string[]): string {
  if (ruleIds.length === 0) {
    return `<span class="muted">none</span>`;
  }

  return ruleIds.map((ruleId) => `<code>${escapeHtml(ruleId)}</code>`).join(" ");
}

function buildScanDeltaSummary(results: ScanResultsFile): string {
  const delta = results.scanDelta;
  if (!delta || delta.status === "none") {
    return `<p class="muted">No previous scan found for this site yet.</p>`;
  }

  const changedRows =
    delta.changedRules.length === 0
      ? `<tr><td colspan="4">No changed rules.</td></tr>`
      : delta.changedRules
          .map(
            (rule) => `<tr>
      <td><code>${escapeHtml(rule.ruleId)}</code></td>
      <td>${rule.previousOccurrences} → ${rule.currentOccurrences}</td>
      <td>${rule.previousPages} → ${rule.currentPages}</td>
      <td>${escapeHtml(rule.previousImpact ?? "unknown")} → ${escapeHtml(rule.currentImpact ?? "unknown")}</td>
    </tr>`
          )
          .join("");

  return `<p><strong>Compared to run:</strong> ${escapeHtml(delta.previousRunId ?? "n/a")} ${
    delta.previousFinishedAt ? `(${escapeHtml(delta.previousFinishedAt)})` : ""
  }</p>
  <div class="grid">
    <div class="card"><h3>Introduced</h3><p>${delta.introducedRules.length}</p></div>
    <div class="card"><h3>Resolved</h3><p>${delta.resolvedRules.length}</p></div>
    <div class="card"><h3>Changed</h3><p>${delta.changedRules.length}</p></div>
    <div class="card"><h3>Unchanged</h3><p>${delta.unchangedRules}</p></div>
  </div>
  <p><strong>Introduced:</strong> ${renderRuleList(delta.introducedRules)}</p>
  <p><strong>Resolved:</strong> ${renderRuleList(delta.resolvedRules)}</p>
  <table>
    <thead>
      <tr>
        <th>Rule</th>
        <th>Occurrences</th>
        <th>Pages</th>
        <th>Impact</th>
      </tr>
    </thead>
    <tbody>${changedRows}</tbody>
  </table>`;
}

interface ReportRenderOptions {
  pdfMode?: boolean;
}

function buildHtml(results: ScanResultsFile, options: ReportRenderOptions = {}): string {
  const pdfMode = options.pdfMode === true;
  const severityCounts = buildSeveritySummary(results.groupedIssues);
  const summaryCards = SEVERITIES.map((severity) => {
    const count = severityCounts.get(severity) ?? 0;
    return `<div class="card ${severity}">
      <h3>${severity}</h3>
      <p>${count}</p>
    </div>`;
  }).join("");

  const pageErrors = results.pages.filter((page) => page.error).length;
  const groupedRows = buildGroupedIssueRows(results.groupedIssues, pdfMode);
  const locationRows = buildLocationIndexRows(results, pdfMode);
  const fixOnceRows = buildFixOnceRows(results);
  const fixFirstRows = buildFixFirstRows(results);
  const remediationChecklistItems = buildRemediationChecklistItems(results);
  const manualChecklistItems = buildManualChecklistItems(results);
  const score = Math.max(0, Math.min(100, Math.round(results.score)));
  const scoreTheme = getScoreTheme(score);
  const journeySummary = results.journeySummary ?? {
    pagesWithStateScans: results.pages.filter((page) => page.statesScanned > 0).length,
    statesScanned: results.pages.reduce((sum, page) => sum + (page.statesScanned ?? 0), 0),
    stateViolations: results.pages.reduce((sum, page) => sum + (page.stateViolations ?? 0), 0)
  };
  const deterministicMode = results.metadata.deterministic !== false;
  const effectiveConcurrency =
    typeof results.metadata.effectiveConcurrency === "number"
      ? results.metadata.effectiveConcurrency
      : results.metadata.concurrency;
  const findingsFingerprint = results.metadata.findingsFingerprint || null;

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Accessibility Scan Report</title>
  <style>
    :root {
      color-scheme: light;
      --bg: #edf2f8;
      --bg-soft: #f6f9fc;
      --panel: #ffffff;
      --text: #0f172a;
      --muted: #475569;
      --line: #d7e1eb;
      --line-soft: #e7edf4;
      --primary: #1b75bc;
      --primary-hover: #155f99;
      --primary-soft: #e7f1f9;
      --brand-mid: #2c8ed1;
      --brand-deep: #0f4f81;
      --focus: #0b74da;
      --elev-1: 0 1px 2px rgba(15, 23, 42, 0.06), 0 12px 28px rgba(15, 23, 42, 0.06);
      --critical: #c62828;
      --serious: #ef6c00;
      --moderate: #2e7d32;
      --minor: #1565c0;
      --unknown: #546e7a;
      --score-track: ${scoreTheme.track};
      --score-fill: ${scoreTheme.color};
      --score-text: ${scoreTheme.color};
      --score-glow: ${scoreTheme.glow};
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: "Segoe UI Variable Text", "SF Pro Text", "Avenir Next", "Nunito Sans", ui-sans-serif, sans-serif;
      color: var(--text);
      background:
        radial-gradient(circle at 10% 0%, #d4e8f8 0%, transparent 32%),
        radial-gradient(circle at 100% 0%, #e7f1f9 0%, transparent 30%),
        linear-gradient(180deg, #f8fbff 0%, var(--bg) 100%);
      -webkit-print-color-adjust: exact;
      print-color-adjust: exact;
    }
    .top-nav {
      position: sticky;
      top: 0;
      z-index: 40;
      background: rgba(255, 255, 255, 0.9);
      border-bottom: 1px solid var(--line-soft);
      backdrop-filter: blur(8px);
      box-shadow: 0 6px 24px rgba(15, 23, 42, 0.06);
    }
    .top-nav-inner {
      max-width: 1220px;
      margin: 0 auto;
      padding: 10px 18px;
      display: grid;
      grid-template-columns: auto 1fr auto;
      gap: 14px;
      align-items: center;
    }
    .brand {
      display: inline-flex;
      align-items: center;
      gap: 10px;
      color: var(--text);
      text-decoration: none;
      font-weight: 700;
    }
    .brand-logo {
      height: 36px;
      width: auto;
      display: block;
      object-fit: contain;
    }
    .brand-text {
      font-size: 0.98rem;
      font-weight: 700;
      letter-spacing: 0.04em;
    }
    .nav-center,
    .nav-right {
      display: inline-flex;
      align-items: center;
      gap: 10px;
    }
    .nav-center { justify-content: center; }
    .nav-right { justify-content: flex-end; }
    .icon-link {
      width: 38px;
      height: 38px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      border-radius: 12px;
      border: 1px solid var(--line);
      color: #244567;
      background: #f5f9ff;
      text-decoration: none;
      transition: transform 0.15s ease, background 0.15s ease, border-color 0.15s ease;
    }
    .icon-link:hover {
      transform: translateY(-1px);
      background: var(--primary-soft);
      border-color: #bfd6ee;
      text-decoration: none;
    }
    .icon-link:focus-visible {
      outline: 2px solid var(--focus);
      outline-offset: 2px;
    }
    .icon-link.ghost {
      background: #fff;
    }
    .icon {
      width: 18px;
      height: 18px;
      fill: none;
      stroke: currentColor;
      stroke-width: 1.8;
      stroke-linecap: round;
      stroke-linejoin: round;
    }
    .report-main {
      max-width: 1220px;
      margin: 0 auto;
      padding: 18px 14px 24px;
    }
    h1, h2, h3, p { margin: 0 0 8px; }
    h1 {
      font-size: clamp(1.4rem, 2.4vw, 1.95rem);
      letter-spacing: 0.01em;
    }
    h2 {
      font-size: 1.08rem;
      letter-spacing: 0.01em;
      color: #112641;
    }
    .overview-panel {
      padding-top: 0;
      overflow: hidden;
    }
    .report-hero {
      margin: -1px -1px 14px;
      border-radius: 16px 16px 14px 14px;
      padding: 14px;
      display: flex;
      align-items: center;
      gap: 12px;
      background: linear-gradient(130deg, var(--primary) 0%, var(--brand-mid) 45%, var(--brand-deep) 100%);
      color: #f8fcff;
      box-shadow: inset 0 -1px 0 rgba(255, 255, 255, 0.2);
    }
    .report-hero-logo-wrap {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      border-radius: 11px;
      border: 1px solid rgba(255, 255, 255, 0.28);
      background: rgba(255, 255, 255, 0.12);
      padding: 4px 8px;
      flex: 0 0 auto;
    }
    .report-hero-logo {
      height: 36px;
      width: auto;
      display: block;
      object-fit: contain;
    }
    .report-hero h1 {
      margin: 0;
      color: #fff;
      letter-spacing: 0.015em;
    }
    .report-hero-subtitle {
      margin: 2px 0 0;
      color: rgba(255, 255, 255, 0.95);
      font-size: 0.84rem;
    }
    .meta-list {
      display: grid;
      gap: 4px;
      margin-bottom: 8px;
    }
    .meta-list p {
      margin: 0;
      line-height: 1.4;
    }
    .panel {
      background: var(--panel);
      border: 1px solid var(--line-soft);
      border-radius: 18px;
      padding: 14px;
      margin-bottom: 12px;
      box-shadow: var(--elev-1);
    }
    .score-wrap {
      border: 1px solid var(--score-glow);
      border-radius: 14px;
      padding: 14px;
      background: linear-gradient(180deg, #fff, var(--score-track));
      box-shadow: inset 0 0 0 1px var(--score-glow);
    }
    .score-head {
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      gap: 8px;
    }
    .score-value {
      font-size: 1.8rem;
      font-weight: 800;
      letter-spacing: 0.02em;
      color: var(--score-text);
      margin: 0;
    }
    .score-band {
      display: inline-flex;
      align-items: center;
      border-radius: 999px;
      border: 1px solid var(--score-glow);
      background: var(--score-track);
      color: var(--score-text);
      padding: 4px 10px;
      font-size: 0.7rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      margin: 0;
    }
    .score-note {
      color: var(--muted);
      font-size: 0.84rem;
      margin: 0;
    }
    .score-bar {
      width: 100%;
      height: 11px;
      border-radius: 999px;
      background: var(--score-track);
      border: 1px solid var(--score-glow);
      overflow: hidden;
      margin: 10px 0 8px;
    }
    .score-fill {
      height: 100%;
      background: var(--score-fill);
      width: ${score}%;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(128px, 1fr));
      gap: 12px;
    }
    .card {
      border-radius: 14px;
      border: 1px solid var(--line);
      padding: 12px;
      background: var(--bg-soft);
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.9);
    }
    .card h3 {
      font-size: 0.8rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      margin-bottom: 6px;
    }
    .card p {
      font-size: 1.45rem;
      font-weight: 800;
      margin: 0;
    }
    .card.critical { border-top: 3px solid var(--critical); }
    .card.serious { border-top: 3px solid var(--serious); }
    .card.moderate { border-top: 3px solid var(--moderate); }
    .card.minor { border-top: 3px solid var(--minor); }
    .card.unknown { border-top: 3px solid var(--unknown); }
    .card.critical p { color: var(--critical); }
    .card.serious p { color: var(--serious); }
    .card.moderate p { color: var(--moderate); }
    .card.minor p { color: var(--minor); }
    .card.unknown p { color: var(--unknown); }
    .filters {
      display: flex;
      flex-wrap: wrap;
      gap: 10px 14px;
      align-items: center;
      margin-bottom: 10px;
    }
    .filters .severity-group {
      display: inline-flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
    }
    .filters label {
      display: inline-flex;
      align-items: center;
      gap: 7px;
      font-size: 0.84rem;
      color: #15304c;
      border: 1px solid var(--line);
      background: #f8fbff;
      border-radius: 999px;
      padding: 4px 10px;
    }
    .filters input[type="checkbox"] { accent-color: var(--focus); }
    .filters input[type="text"] {
      min-width: 260px;
      max-width: 460px;
      width: 100%;
      border: 1px solid var(--line);
      border-radius: 12px;
      padding: 9px 12px;
      font: inherit;
      background: #f9fcff;
      color: var(--text);
    }
    .filters input[type="text"]:focus {
      border-color: #9cc6ec;
      outline: 2px solid rgba(11, 116, 218, 0.15);
      outline-offset: 1px;
    }
    table {
      width: 100%;
      border-collapse: separate;
      border-spacing: 0;
      font-size: 0.91rem;
      border: 1px solid var(--line-soft);
      border-radius: 14px;
      overflow: hidden;
    }
    th, td {
      border-bottom: 1px solid var(--line-soft);
      text-align: left;
      padding: 10px 8px;
      vertical-align: top;
      background: #fff;
    }
    th {
      color: var(--muted);
      font-size: 0.72rem;
      text-transform: uppercase;
      letter-spacing: 0.07em;
      background: #f5f9ff;
      position: sticky;
      top: 0;
      z-index: 1;
    }
    .location-cell-url,
    .location-cell-selector {
      max-width: 340px;
    }
    .location-cell-url a {
      word-break: break-all;
    }
    .location-cell-selector code {
      white-space: pre-wrap;
      word-break: break-word;
    }
    .pill {
      display: inline-block;
      min-width: 76px;
      text-align: center;
      font-size: 0.7rem;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      font-weight: 800;
      border-radius: 999px;
      padding: 4px 9px;
      color: #fff;
    }
    .pill.critical { background: var(--critical); }
    .pill.serious { background: var(--serious); }
    .pill.moderate { background: var(--moderate); }
    .pill.minor { background: var(--minor); }
    .pill.unknown { background: var(--unknown); }
    .detail-toggle {
      border: 1px solid var(--line);
      background: #f6fbff;
      color: #1b4f7a;
      border-radius: 10px;
      padding: 5px 10px;
      font: inherit;
      font-size: 0.82rem;
      font-weight: 700;
      cursor: pointer;
    }
    .detail-toggle:hover {
      background: var(--primary-soft);
      border-color: #bfd6ee;
    }
    .detail-toggle[aria-expanded="true"] {
      background: var(--primary-soft);
      border-color: #9cc6ec;
      color: #0f3f67;
    }
    .detail-toggle:focus-visible {
      outline: 2px solid var(--focus);
      outline-offset: 2px;
    }
    .issue-detail-row {
      display: none;
    }
    .issue-detail-row.open {
      display: table-row;
    }
    .issue-detail-row td {
      padding: 0;
      border-bottom: 0;
      background: #f8fbff;
    }
    .issue-detail-content {
      padding: 0 12px;
      max-height: 0;
      overflow: hidden;
      opacity: 0;
      transform: translateY(-6px);
      transition:
        max-height 300ms ease,
        opacity 220ms ease,
        transform 220ms ease,
        padding 220ms ease;
    }
    .issue-detail-row.open .issue-detail-content {
      padding: 12px 12px 6px;
      max-height: 1400px;
      opacity: 1;
      transform: translateY(0);
    }
    @media (prefers-reduced-motion: reduce) {
      .issue-detail-content {
        transition: none;
      }
    }
    .occurrence {
      border-top: 1px dashed var(--line);
      margin-top: 10px;
      padding-top: 10px;
    }
    .occurrence-extra {
      display: none;
    }
    .occurrence-group.show-all .occurrence-extra {
      display: block;
    }
    .evidence-toggle {
      border: 1px solid var(--line);
      background: #fff;
      color: #1b4f7a;
      border-radius: 10px;
      padding: 6px 10px;
      font: inherit;
      font-size: 0.8rem;
      font-weight: 700;
      cursor: pointer;
      margin-top: 10px;
    }
    .evidence-toggle:hover {
      background: var(--primary-soft);
      border-color: #bfd6ee;
    }
    .evidence-toggle:focus-visible {
      outline: 2px solid var(--focus);
      outline-offset: 2px;
    }
    .occurrence-url {
      margin: 0 0 6px;
      word-break: break-all;
      font-weight: 600;
    }
    .state-chip {
      display: inline-flex;
      margin-left: 8px;
      vertical-align: middle;
      padding: 2px 7px;
      border-radius: 999px;
      border: 1px solid #bfd6ee;
      background: var(--primary-soft);
      color: #0f3f67;
      font-size: 0.7rem;
      font-weight: 700;
      letter-spacing: 0.05em;
      text-transform: uppercase;
    }
    pre {
      margin: 6px 0;
      padding: 10px;
      background: #0f172a;
      color: #dbeafe;
      border-radius: 10px;
      white-space: pre-wrap;
      word-break: break-word;
      font-size: 0.75rem;
    }
    .selector code {
      font-size: 0.75rem;
      color: #244567;
      background: #e8f1fb;
      border: 1px solid #cde0f2;
      padding: 2px 6px;
      border-radius: 8px;
    }
    .failure {
      margin: 6px 0 0;
      color: #334155;
      font-size: 0.85rem;
    }
    .guidance-detail-copy p {
      margin: 0 0 8px;
      color: #223a54;
      font-size: 0.86rem;
      line-height: 1.45;
    }
    .guidance-detail-copy p:last-child {
      margin-bottom: 0;
    }
    .muted {
      color: var(--muted);
      font-size: 0.84rem;
    }
    .manual-meta {
      margin-bottom: 10px;
    }
    .manual-progress {
      display: inline-flex;
      align-items: center;
      border-radius: 999px;
      border: 1px solid #c6daed;
      background: #eaf4fd;
      color: #143b62;
      padding: 4px 10px;
      font-size: 0.74rem;
      font-weight: 800;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      white-space: nowrap;
    }
    .manual-checklist-list {
      list-style: none;
      margin: 0;
      padding: 0;
      display: grid;
      gap: 10px;
    }
    .remediation-list {
      list-style: none;
      margin: 0;
      padding: 0;
      display: grid;
      gap: 10px;
    }
    .remediation-item {
      border: 1px solid var(--line);
      border-left-width: 4px;
      border-radius: 14px;
      padding: 11px 12px;
      background: #fff;
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.9);
      transition: border-color 160ms ease, background-color 160ms ease;
    }
    .remediation-item.critical { border-left-color: var(--critical); }
    .remediation-item.serious { border-left-color: var(--serious); }
    .remediation-item.moderate { border-left-color: var(--moderate); }
    .remediation-item.minor { border-left-color: var(--minor); }
    .remediation-item.unknown { border-left-color: var(--unknown); }
    .remediation-item.is-checked {
      background: #edf8ef;
      border-color: #b6ddb8;
    }
    .remediation-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      margin: 0 0 8px;
      cursor: pointer;
    }
    .remediation-check-input {
      width: 18px;
      height: 18px;
      margin: 0;
      accent-color: var(--moderate);
      cursor: pointer;
      flex: 0 0 auto;
    }
    .remediation-title {
      font-weight: 800;
      color: #112641;
      letter-spacing: 0.01em;
    }
    .remediation-inline-metrics {
      margin-left: auto;
      font-size: 0.8rem;
      color: #264566;
      font-weight: 700;
      white-space: nowrap;
    }
    .remediation-item.is-checked .remediation-title {
      color: #1f5130;
      text-decoration: line-through;
      text-decoration-thickness: 1px;
    }
    .remediation-summary,
    .remediation-guidance,
    .remediation-meta-line,
    .remediation-pages,
    .remediation-link {
      margin: 0 0 7px;
      color: #223a54;
      font-size: 0.86rem;
      line-height: 1.44;
    }
    .remediation-guidance strong,
    .remediation-meta-line strong,
    .remediation-pages strong {
      color: #112641;
    }
    .remediation-link {
      margin-bottom: 0;
    }
    .remediation-pages-list {
      margin: 6px 0 0;
      padding-left: 18px;
    }
    .remediation-pages-list li {
      margin-bottom: 3px;
    }
    .manual-item {
      border: 1px solid var(--line);
      border-radius: 14px;
      padding: 12px;
      background: #fff;
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.9);
      transition: border-color 160ms ease, background-color 160ms ease;
    }
    .manual-item.is-checked {
      border-color: #b6ddb8;
      background: #edf8ef;
    }
    .manual-check-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      margin: 0 0 8px;
      cursor: pointer;
    }
    .manual-check-input {
      width: 18px;
      height: 18px;
      margin: 0;
      accent-color: var(--moderate);
      cursor: pointer;
      flex: 0 0 auto;
    }
    .manual-check-title {
      font-weight: 700;
      color: #112641;
      font-size: 0.95rem;
      line-height: 1.3;
    }
    .manual-item.is-checked .manual-check-title {
      color: #1f5130;
      text-decoration: line-through;
      text-decoration-thickness: 1px;
    }
    .manual-check-id {
      margin-left: auto;
      display: inline-flex;
      align-items: center;
      border-radius: 999px;
      border: 1px solid #c8dcf0;
      background: #fff;
      color: #0d3a66;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.72rem;
      font-weight: 700;
      padding: 3px 9px;
      word-break: break-word;
    }
    .manual-why,
    .manual-how,
    .manual-samples {
      margin: 0 0 8px;
      color: #223a54;
      font-size: 0.87rem;
      line-height: 1.45;
    }
    .manual-how strong,
    .manual-samples strong {
      color: #112641;
    }
    .manual-samples {
      margin-bottom: 0;
    }
    .manual-sample-list {
      margin: 6px 0 0;
      padding-left: 18px;
    }
    .manual-sample-list li {
      margin-bottom: 4px;
    }
    .manual-empty {
      list-style: none;
      border: 1px dashed var(--line);
      border-radius: 12px;
      padding: 12px;
      color: var(--muted);
      background: #f8fbff;
      font-size: 0.9rem;
    }
    a {
      color: var(--primary);
      text-decoration: none;
      font-weight: 600;
    }
    a:hover { text-decoration: underline; }
    .no-match {
      display: none;
      margin-top: 8px;
      color: var(--muted);
      font-size: 0.9rem;
    }
    .report-footer {
      margin-top: 10px;
      width: 100%;
      border-top: 1px solid rgba(255, 255, 255, 0.24);
      background: linear-gradient(135deg, #0f4f81 0%, #1b75bc 45%, #2c8ed1 100%);
      color: #f8fcff;
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.12);
      padding: 12px 16px;
    }
    .report-disclaimer {
      margin: 0 auto;
      max-width: 1220px;
      border: 1px solid rgba(255, 255, 255, 0.24);
      border-radius: 12px;
      background: rgba(11, 35, 63, 0.34);
      color: #f3f8ff;
      padding: 10px 12px;
      font-size: 0.77rem;
      line-height: 1.45;
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.08);
    }
    .print-disclaimer {
      display: none;
    }
    @media (max-width: 860px) {
      .top-nav-inner {
        grid-template-columns: auto auto;
        gap: 8px;
      }
      .nav-center {
        grid-column: 1 / -1;
        justify-content: center;
      }
      .filters input[type="text"] {
        min-width: 160px;
      }
      .report-main {
        padding: 12px;
      }
      .report-hero {
        flex-direction: column;
        align-items: flex-start;
      }
      .report-hero-logo {
        height: 32px;
      }
      .meta-list {
        gap: 8px;
      }
      .report-footer {
        margin-top: 0;
      }
    }
    @page {
      size: A4;
      margin: 10mm 10mm 12mm;
    }
    @media print {
      html,
      body {
        background: #fff !important;
      }
      .top-nav,
      .filters,
      .detail-toggle,
      .evidence-toggle,
      .no-match,
      .report-footer {
        display: none !important;
      }
      .report-main {
        max-width: none;
        padding: 0;
        margin-bottom: 10mm;
      }
      .panel {
        box-shadow: none;
        border-color: #d6e0ea;
        margin-bottom: 8px;
        page-break-inside: auto;
        break-inside: auto;
      }
      .panel.print-keep {
        page-break-inside: avoid;
        break-inside: avoid-page;
      }
      .panel > h2 {
        page-break-after: avoid;
        break-after: avoid-page;
      }
      .panel > h2 + p {
        page-break-after: avoid;
        break-after: avoid-page;
      }
      table {
        font-size: 10.4px;
        page-break-inside: auto;
        break-inside: auto;
      }
      th {
        position: static;
        background: #f5f9ff !important;
      }
      thead {
        display: table-header-group;
      }
      tr {
        page-break-inside: avoid;
        break-inside: avoid-page;
      }
      td,
      th {
        break-inside: auto;
      }
      .issue-detail-row {
        display: none !important;
      }
      .grid,
      .card {
        page-break-inside: avoid;
        break-inside: avoid-page;
      }
      .occurrence,
      .remediation-item,
      .manual-item {
        break-inside: avoid-page;
      }
      p,
      li {
        orphans: 3;
        widows: 3;
      }
      a[href^="http"]::after {
        content: "";
      }
      .print-disclaimer {
        display: block;
        position: fixed;
        left: 0;
        right: 0;
        bottom: 0;
        border-top: 1px solid #d6e0ea;
        background: #fff;
        color: #334e68;
        text-align: center;
        font-size: 9px;
        line-height: 1.35;
        padding: 3px 10mm 4px;
        z-index: 999;
      }
    }
  </style>
</head>
<body>
  <header class="top-nav">
    <div class="top-nav-inner">
      <a class="brand" href="/" aria-label="Dashboard home">
        <img class="brand-logo" src="../../../public/allyra-logo.png" alt="Allyra logo">
        <span class="brand-text">ADAScan</span>
      </a>
      <nav class="nav-center" aria-label="Report sections">
        <a class="icon-link" href="#overview" title="Overview" aria-label="Overview">
          <svg class="icon" viewBox="0 0 24 24"><path d="M4 13h6V4H4zM14 20h6v-8h-6zM14 10h6V4h-6zM4 20h6v-5H4z"/></svg>
        </a>
        <a class="icon-link" href="#fix-first" title="Fix First" aria-label="Fix First">
          <svg class="icon" viewBox="0 0 24 24"><path d="M12 3v18M3 12h18"/></svg>
        </a>
        <a class="icon-link" href="#remediation-checklist" title="Checklist" aria-label="Checklist">
          <svg class="icon" viewBox="0 0 24 24"><path d="M9 11l2 2 4-4"/><path d="M5 5h14v14H5z"/></svg>
        </a>
        <a class="icon-link" href="#locations" title="Locations" aria-label="Locations">
          <svg class="icon" viewBox="0 0 24 24"><path d="M12 21s7-5.5 7-11a7 7 0 1 0-14 0c0 5.5 7 11 7 11z"/><path d="M12 11a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z"/></svg>
        </a>
        <a class="icon-link" href="#issues" title="Issues" aria-label="Issues">
          <svg class="icon" viewBox="0 0 24 24"><path d="M4 6h16M4 12h16M4 18h16"/></svg>
        </a>
      </nav>
      <div class="nav-right">
        <a class="icon-link ghost" href="/" title="Back Home" aria-label="Back Home">
          <svg class="icon" viewBox="0 0 24 24"><path d="m15 18-6-6 6-6"/><path d="M9 12h10"/></svg>
        </a>
        <a class="icon-link ghost" href="report.pdf" target="_blank" rel="noreferrer" title="Download PDF" aria-label="Download PDF">
          <svg class="icon" viewBox="0 0 24 24"><path d="M12 3v11"/><path d="m8 10 4 4 4-4"/><path d="M4 20h16"/></svg>
        </a>
        <a class="icon-link ghost" href="locations.csv" target="_blank" rel="noreferrer" title="Download Locations CSV" aria-label="Download Locations CSV">
          <svg class="icon" viewBox="0 0 24 24"><path d="M8 4h8l4 4v12H8z"/><path d="M16 4v4h4"/><path d="M11 12h6"/><path d="M11 16h6"/><path d="M8 12h.01"/><path d="M8 16h.01"/></svg>
        </a>
        <a class="icon-link ghost" href="results.json" target="_blank" rel="noreferrer" title="Open JSON" aria-label="Open JSON">
          <svg class="icon" viewBox="0 0 24 24"><path d="M7 3h7l5 5v13H7z"/><path d="M14 3v5h5"/></svg>
        </a>
      </div>
    </div>
  </header>

  <main class="report-main">
    <section id="overview" class="panel overview-panel print-keep">
      <div class="report-hero">
        <div class="report-hero-logo-wrap">
          <img class="report-hero-logo" src="../../../public/allyra-logo-white.png" alt="Allyra logo">
        </div>
        <div>
          <h1>Accessibility Scan Report</h1>
          <p class="report-hero-subtitle">${escapeHtml(results.metadata.standard)} • Client-ready export</p>
        </div>
      </div>
      <div class="meta-list">
        <p><strong>Site:</strong> ${escapeHtml(results.metadata.site)}</p>
        <p><strong>Started:</strong> ${escapeHtml(results.metadata.startedAt)}</p>
        <p><strong>Finished:</strong> ${escapeHtml(results.metadata.finishedAt)}</p>
        <p><strong>Mode:</strong> ${escapeHtml(results.metadata.discoveryMode)}</p>
        <p><strong>Standard:</strong> ${escapeHtml(results.metadata.standard)}</p>
        <p><strong>Consistency mode:</strong> ${deterministicMode ? "deterministic" : "best-effort"} | <strong>Concurrency:</strong> ${
          results.metadata.concurrency
        } requested / ${effectiveConcurrency} effective</p>
        ${findingsFingerprint ? `<p><strong>Findings fingerprint:</strong> <code>${escapeHtml(findingsFingerprint)}</code></p>` : ""}
        <p><strong>Pages scanned:</strong> ${results.pages.length} | <strong>Pages with errors:</strong> ${pageErrors}</p>
        <p><strong>Journey states scanned:</strong> ${journeySummary.statesScanned} across ${journeySummary.pagesWithStateScans} page(s) | <strong>State-only violations:</strong> ${journeySummary.stateViolations}</p>
      </div>
      <div class="score-wrap">
        <div class="score-head">
          <p class="score-value">${score}/100</p>
          <p class="score-band">${escapeHtml(scoreTheme.label)}</p>
        </div>
        <div class="score-bar"><div class="score-fill"></div></div>
        <p class="score-note">Score penalizes severe issues and broad page coverage. Higher is better.</p>
      </div>
    </section>

    <section class="panel print-keep">
      <h2>Summary by Severity (Occurrences)</h2>
      <div class="grid">
        ${summaryCards}
      </div>
    </section>

    <section class="panel print-keep">
      <h2>Coverage Diagnostics</h2>
      <p class="muted">Shows how much of the site was discovered and scanned during this run.</p>
      ${buildCoverageCards(results)}
    </section>

    <section class="panel print-keep">
      <h2>Waiver Summary</h2>
      <p class="muted">Use waivers to suppress acknowledged findings without deleting rule evidence permanently.</p>
      ${buildWaiverSummary(results)}
    </section>

    <section class="panel">
      <h2>Previous Scan Delta</h2>
      <p class="muted">Compares grouped issue rules against the most recent prior run for this site.</p>
      ${buildScanDeltaSummary(results)}
    </section>

    <section id="remediation-checklist" class="panel">
      <h2>Remediation Checklist</h2>
      <p class="muted">Use this as your working punch list. Each item is one grouped issue that can impact multiple pages.</p>
      <div class="manual-meta">
        <span id="remediation-progress" class="manual-progress">0 / 0 remediation items completed</span>
      </div>
      <ul id="remediation-checklist-list" class="remediation-list">${remediationChecklistItems}</ul>
    </section>

    <section id="manual-checklist" class="panel">
      <h2>Manual Validation Checklist</h2>
      <p class="muted">Use this checklist to close the automation gap and raise confidence toward production-grade accessibility assurance.</p>
      <div class="manual-meta">
        <span id="manual-progress" class="manual-progress">0 / 0 manually verified</span>
      </div>
      <ul id="manual-checklist-list" class="manual-checklist-list">${manualChecklistItems}</ul>
    </section>

    <section id="fix-once" class="panel">
      <h2>Fix Once Opportunities</h2>
      <p class="muted">Heuristic: appears on 40%+ of scanned pages with similar template selector patterns.</p>
      <table>
        <thead>
          <tr>
            <th>Severity</th>
            <th>Rule</th>
            <th>Pages Affected</th>
            <th>Occurrences</th>
            <th>Shared Pattern</th>
            <th>Estimated Impact</th>
            <th>Details</th>
          </tr>
        </thead>
        <tbody>${fixOnceRows}</tbody>
      </table>
    </section>

    <section id="fix-first" class="panel">
      <h2>Fix First Priorities</h2>
      <p class="muted">Sorted by severity weight × pages affected × occurrences.</p>
      <table>
        <thead>
          <tr>
            <th>#</th>
            <th>Severity</th>
            <th>Rule</th>
            <th>Pages</th>
            <th>Occurrences</th>
            <th>Guidance Summary</th>
            <th>Details</th>
          </tr>
        </thead>
        <tbody>${fixFirstRows}</tbody>
      </table>
    </section>

    <section id="locations" class="panel">
      <h2>Error Location Index</h2>
      <p class="muted">Exact page URL and selector path for each issue location, with concise developer guidance.</p>
      <div class="filters">
        <div class="severity-group">
          ${SEVERITIES.map(
            (severity) =>
              `<label><input type="checkbox" class="location-severity-filter" value="${severity}" checked> ${severity}</label>`
          ).join("")}
        </div>
        <input id="location-search" type="text" placeholder="Search URL, selector, rule ID, or fix guidance">
      </div>
      <p class="muted"><a href="locations.csv" target="_blank" rel="noreferrer">Download CSV location checklist</a></p>
      <table>
        <thead>
          <tr>
            <th>Severity</th>
            <th>Rule</th>
            <th>Page URL</th>
            <th>Location (Selector)</th>
            <th>Count</th>
            <th>How To Fix</th>
            <th>Details</th>
          </tr>
        </thead>
        <tbody id="locations-body">${locationRows}</tbody>
      </table>
      <p id="location-no-match" class="no-match">No location rows match the current filters.</p>
    </section>

    <section id="issues" class="panel">
      <h2>Grouped Issues</h2>
      <div class="filters">
        <div class="severity-group">
          ${SEVERITIES.map(
            (severity) =>
              `<label><input type="checkbox" class="severity-filter" value="${severity}" checked> ${severity}</label>`
          ).join("")}
        </div>
        <input id="issue-search" type="text" placeholder="Search by rule ID, help text, description, or tags">
      </div>
      <table>
        <thead>
          <tr>
            <th>Severity</th>
            <th>Rule</th>
            <th>WCAG Tags</th>
            <th>Pages Affected</th>
            <th>Occurrences</th>
            <th>Top 5 Pages Impacted</th>
            <th>Details</th>
          </tr>
        </thead>
        <tbody id="issues-body">${groupedRows}</tbody>
      </table>
      <p id="no-match" class="no-match">No grouped issues match the current filters.</p>
    </section>
  </main>
  <footer class="report-footer" role="contentinfo">
    <p class="report-disclaimer">${escapeHtml(REPORT_DISCLAIMER_TEXT)}</p>
  </footer>
  <div class="print-disclaimer" aria-hidden="true">${escapeHtml(REPORT_DISCLAIMER_TEXT)}</div>

  <script>
    const searchInput = document.getElementById("issue-search");
    const severityFilters = Array.from(document.querySelectorAll(".severity-filter"));
    const issueRows = Array.from(document.querySelectorAll(".issue-row"));
    const locationSearchInput = document.getElementById("location-search");
    const locationSeverityFilters = Array.from(document.querySelectorAll(".location-severity-filter"));
    const locationRows = Array.from(document.querySelectorAll(".location-row"));
    const locationNoMatch = document.getElementById("location-no-match");
    const detailToggles = Array.from(document.querySelectorAll(".detail-toggle"));
    const noMatch = document.getElementById("no-match");
    const evidenceToggles = Array.from(document.querySelectorAll(".evidence-toggle"));
    const remediationCheckInputs = Array.from(document.querySelectorAll(".remediation-check-input"));
    const remediationProgress = document.getElementById("remediation-progress");
    const manualCheckInputs = Array.from(document.querySelectorAll(".manual-check-input"));
    const manualProgress = document.getElementById("manual-progress");

    function manualChecklistStorageKey() {
      const normalizedPath = (window.location.pathname || "")
        .replace(/\\/report\\.html$/, "/")
        .replace(/\\/+$/, "/");
      return "adascan:manual-checklist:" + normalizedPath;
    }

    function readManualChecklistState() {
      try {
        const raw = window.localStorage.getItem(manualChecklistStorageKey());
        if (!raw) {
          return null;
        }
        const parsed = JSON.parse(raw);
        if (!Array.isArray(parsed)) {
          return null;
        }
        return new Set(parsed.filter((value) => typeof value === "string"));
      } catch {
        return null;
      }
    }

    function writeManualChecklistState() {
      try {
        const checkedIds = manualCheckInputs
          .filter((input) => input.checked)
          .map((input) => input.getAttribute("data-check-id") || "")
          .filter((value) => value.length > 0);
        window.localStorage.setItem(manualChecklistStorageKey(), JSON.stringify(checkedIds));
      } catch {
        // Ignore localStorage write failures.
      }
    }

    function updateManualChecklistUi() {
      if (manualCheckInputs.length === 0) {
        return;
      }

      let completed = 0;
      for (const input of manualCheckInputs) {
        const checked = Boolean(input.checked);
        if (checked) {
          completed += 1;
        }
        const item = input.closest(".manual-item");
        if (item) {
          item.classList.toggle("is-checked", checked);
        }
      }

      if (manualProgress) {
        manualProgress.textContent = completed + " / " + manualCheckInputs.length + " manually verified";
      }
    }

    function remediationChecklistStorageKey() {
      const normalizedPath = (window.location.pathname || "")
        .replace(/\\/report\\.html$/, "/")
        .replace(/\\/+$/, "/");
      return "adascan:remediation-checklist:" + normalizedPath;
    }

    function readRemediationChecklistState() {
      try {
        const raw = window.localStorage.getItem(remediationChecklistStorageKey());
        if (!raw) {
          return null;
        }
        const parsed = JSON.parse(raw);
        if (!Array.isArray(parsed)) {
          return null;
        }
        return new Set(parsed.filter((value) => typeof value === "string"));
      } catch {
        return null;
      }
    }

    function writeRemediationChecklistState() {
      try {
        const checkedIds = remediationCheckInputs
          .filter((input) => input.checked)
          .map((input) => input.getAttribute("data-remediate-id") || "")
          .filter((value) => value.length > 0);
        window.localStorage.setItem(remediationChecklistStorageKey(), JSON.stringify(checkedIds));
      } catch {
        // Ignore localStorage write failures.
      }
    }

    function updateRemediationChecklistUi() {
      if (remediationCheckInputs.length === 0) {
        return;
      }

      let completed = 0;
      for (const input of remediationCheckInputs) {
        const checked = Boolean(input.checked);
        if (checked) {
          completed += 1;
        }
        const item = input.closest(".remediation-item");
        if (item) {
          item.classList.toggle("is-checked", checked);
        }
      }

      if (remediationProgress) {
        remediationProgress.textContent = completed + " / " + remediationCheckInputs.length + " remediation items completed";
      }
    }

    function collapseEvidence(detailRow) {
      const groups = Array.from(detailRow.querySelectorAll(".occurrence-group"));
      const buttons = Array.from(detailRow.querySelectorAll(".evidence-toggle"));
      for (const group of groups) {
        group.classList.remove("show-all");
      }
      for (const button of buttons) {
        const openLabel = button.getAttribute("data-open-label") || "Show more";
        button.setAttribute("aria-expanded", "false");
        button.textContent = openLabel;
      }
    }

    function getDetailToggle(detailId) {
      return detailToggles.find((toggle) => toggle.getAttribute("data-detail-id") === detailId) || null;
    }

    function setDetailRowState(detailRow, toggle, isOpen) {
      if (!isOpen) {
        collapseEvidence(detailRow);
      }
      detailRow.classList.toggle("open", isOpen);
      detailRow.setAttribute("aria-hidden", isOpen ? "false" : "true");
      detailRow.style.display = isOpen ? "table-row" : "none";
      if (toggle) {
        const openLabel = toggle.getAttribute("data-open-label") || "View details";
        const closeLabel = toggle.getAttribute("data-close-label") || "Hide details";
        toggle.setAttribute("aria-expanded", isOpen ? "true" : "false");
        toggle.textContent = isOpen ? closeLabel : openLabel;
      }
    }

    function applyFilters() {
      const activeSeverities = new Set(
        severityFilters.filter((node) => node.checked).map((node) => node.value)
      );
      const query = (searchInput.value || "").trim().toLowerCase();
      let visible = 0;

      for (const row of issueRows) {
        const severity = row.getAttribute("data-severity") || "unknown";
        const searchable = row.getAttribute("data-search") || "";

        const severityPass = activeSeverities.has(severity);
        const textPass = query.length === 0 || searchable.includes(query);
        const show = severityPass && textPass;
        const detailId = row.getAttribute("data-detail-id");
        const detailRow = detailId ? document.getElementById(detailId) : null;
        const toggle = row.querySelector(".detail-toggle");

        row.style.display = show ? "" : "none";
        if (detailRow) {
          if (!show) {
            setDetailRowState(detailRow, toggle, false);
          } else {
            detailRow.style.display = detailRow.classList.contains("open") ? "table-row" : "none";
          }
        }

        if (show) {
          visible += 1;
        }
      }

      noMatch.style.display = visible === 0 ? "block" : "none";
    }

    function applyLocationFilters() {
      if (locationRows.length === 0) {
        return;
      }

      const activeSeverities = new Set(
        locationSeverityFilters.filter((node) => node.checked).map((node) => node.value)
      );
      const query = ((locationSearchInput && locationSearchInput.value) || "").trim().toLowerCase();
      let visible = 0;

      for (const row of locationRows) {
        const severity = row.getAttribute("data-severity") || "unknown";
        const searchable = row.getAttribute("data-search") || "";
        const severityPass = activeSeverities.has(severity);
        const textPass = query.length === 0 || searchable.includes(query);
        const show = severityPass && textPass;
        const detailId = row.getAttribute("data-detail-id");
        const detailRow = detailId ? document.getElementById(detailId) : null;
        const toggle = getDetailToggle(detailId);

        row.style.display = show ? "" : "none";
        if (detailRow) {
          if (!show) {
            setDetailRowState(detailRow, toggle, false);
          } else {
            detailRow.style.display = detailRow.classList.contains("open") ? "table-row" : "none";
          }
        }

        if (show) {
          visible += 1;
        }
      }

      if (locationNoMatch) {
        locationNoMatch.style.display = visible === 0 ? "block" : "none";
      }
    }

    for (const node of severityFilters) {
      node.addEventListener("change", applyFilters);
    }
    for (const node of locationSeverityFilters) {
      node.addEventListener("change", applyLocationFilters);
    }
    for (const toggle of detailToggles) {
      toggle.addEventListener("click", () => {
        const detailId = toggle.getAttribute("data-detail-id");
        if (!detailId) {
          return;
        }

        const detailRow = document.getElementById(detailId);
        if (!detailRow) {
          return;
        }

        const isOpen = !detailRow.classList.contains("open");
        setDetailRowState(detailRow, toggle, isOpen);
      });
    }
    for (const toggle of evidenceToggles) {
      toggle.addEventListener("click", () => {
        const groupId = toggle.getAttribute("data-group-id");
        if (!groupId) {
          return;
        }

        const group = document.getElementById(groupId);
        if (!group) {
          return;
        }

        const isOpen = !group.classList.contains("show-all");
        group.classList.toggle("show-all", isOpen);
        const openLabel = toggle.getAttribute("data-open-label") || "Show more";
        const closeLabel = toggle.getAttribute("data-close-label") || "Show less";
        toggle.setAttribute("aria-expanded", isOpen ? "true" : "false");
        toggle.textContent = isOpen ? closeLabel : openLabel;
      });
    }
    if (searchInput) {
      searchInput.addEventListener("input", applyFilters);
    }
    if (locationSearchInput) {
      locationSearchInput.addEventListener("input", applyLocationFilters);
    }

    const savedRemediationState = readRemediationChecklistState();
    if (savedRemediationState) {
      for (const input of remediationCheckInputs) {
        const id = input.getAttribute("data-remediate-id") || "";
        input.checked = savedRemediationState.has(id);
      }
    }
    for (const input of remediationCheckInputs) {
      input.addEventListener("change", () => {
        updateRemediationChecklistUi();
        writeRemediationChecklistState();
      });
    }

    const savedManualState = readManualChecklistState();
    if (savedManualState) {
      for (const input of manualCheckInputs) {
        const id = input.getAttribute("data-check-id") || "";
        input.checked = savedManualState.has(id);
      }
    }
    for (const input of manualCheckInputs) {
      input.addEventListener("change", () => {
        updateManualChecklistUi();
        writeManualChecklistState();
      });
    }

    updateRemediationChecklistUi();
    updateManualChecklistUi();
    applyFilters();
    applyLocationFilters();
  </script>
</body>
</html>`;
}

type DeltaIssueLike = Pick<GroupedIssue, "ruleId" | "impact" | "totalOccurrences" | "pagesAffected">;

function asDeltaIssues(value: unknown): DeltaIssueLike[] {
  if (!Array.isArray(value)) {
    return [];
  }

  const output: DeltaIssueLike[] = [];
  for (const item of value) {
    if (!item || typeof item !== "object") {
      continue;
    }

    const record = item as Record<string, unknown>;
    if (typeof record.ruleId !== "string") {
      continue;
    }

    const totalOccurrences =
      typeof record.totalOccurrences === "number" && Number.isFinite(record.totalOccurrences)
        ? Math.max(0, Math.floor(record.totalOccurrences))
        : 0;
    const pagesAffected =
      typeof record.pagesAffected === "number" && Number.isFinite(record.pagesAffected)
        ? Math.max(0, Math.floor(record.pagesAffected))
        : 0;

    output.push({
      ruleId: record.ruleId,
      impact: typeof record.impact === "string" ? record.impact : null,
      totalOccurrences,
      pagesAffected
    });
  }

  return output;
}

async function findMostRecentPriorResults(
  outDir: string,
  domain: string,
  currentRunId: string
): Promise<{ runId: string; jsonPath: string } | null> {
  const domainDir = path.resolve(outDir, domain);
  let entries: string[] = [];

  try {
    const dirEntries = await fs.readdir(domainDir, { withFileTypes: true });
    entries = dirEntries.filter((entry) => entry.isDirectory()).map((entry) => entry.name);
  } catch {
    return null;
  }

  const runIds = entries
    .filter((name) => name !== currentRunId)
    .sort((left, right) => right.localeCompare(left));

  for (const runId of runIds) {
    const jsonPath = path.join(domainDir, runId, "results.json");
    try {
      const stat = await fs.stat(jsonPath);
      if (stat.isFile()) {
        return { runId, jsonPath };
      }
    } catch {
      // Keep searching older runs.
    }
  }

  return null;
}

async function computeScanDeltaForRun(
  results: ScanResultsFile,
  outDir: string,
  domain: string,
  currentRunId: string
): Promise<ScanResultsFile["scanDelta"]> {
  const previous = await findMostRecentPriorResults(outDir, domain, currentRunId);
  if (!previous) {
    return {
      status: "none",
      previousRunId: null,
      previousFinishedAt: null,
      introducedRules: [],
      resolvedRules: [],
      changedRules: [],
      unchangedRules: 0
    };
  }

  try {
    const raw = await fs.readFile(previous.jsonPath, "utf-8");
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    const previousIssues = asDeltaIssues(parsed.groupedIssues);
    const previousMetadata = parsed.metadata as Record<string, unknown> | undefined;
    const previousFinishedAt =
      previousMetadata && typeof previousMetadata.finishedAt === "string" ? previousMetadata.finishedAt : null;
    const delta = computeScanDelta(results.groupedIssues, previousIssues);

    return {
      status: "compared",
      previousRunId: previous.runId,
      previousFinishedAt,
      introducedRules: delta.introducedRules,
      resolvedRules: delta.resolvedRules,
      changedRules: delta.changedRules,
      unchangedRules: delta.unchangedRules
    };
  } catch {
    return {
      status: "none",
      previousRunId: null,
      previousFinishedAt: null,
      introducedRules: [],
      resolvedRules: [],
      changedRules: [],
      unchangedRules: 0
    };
  }
}

export function renderReportHtml(results: ScanResultsFile, options?: ReportRenderOptions): string {
  return buildHtml(results, options);
}

export async function writeScanArtifacts(results: ScanResultsFile, outDir: string): Promise<SavedOutputs> {
  const domain = toDomainFolderName(results.metadata.site);
  const timestamp = timestampStamp();
  const reportDir = path.resolve(outDir, domain, timestamp);

  await fs.mkdir(reportDir, { recursive: true });

  results.scanDelta = await computeScanDeltaForRun(results, outDir, domain, timestamp);

  const jsonPath = path.join(reportDir, "results.json");
  const htmlPath = path.join(reportDir, "report.html");
  const csvPath = path.join(reportDir, "locations.csv");

  await fs.writeFile(jsonPath, JSON.stringify(results, null, 2), "utf-8");
  await fs.writeFile(htmlPath, renderReportHtml(results), "utf-8");
  await fs.writeFile(csvPath, renderLocationCsv(results), "utf-8");

  return {
    reportDir,
    jsonPath,
    htmlPath,
    csvPath
  };
}
