import { createHash } from "node:crypto";
import { promises as fs } from "node:fs";
import path from "node:path";
import axeCore from "axe-core";
import { chromium, type BrowserContext, type Page } from "playwright";

import { applyWaivers, parseWaiverConfig } from "./enhancements";
import { RateLimiter } from "./rate-limit";
import { fetchRobotsPolicy, isAllowedByRobots, type RobotsPolicy } from "./robots";
import { highestSeverity, normalizeSeverity } from "./severity";
import { discoverUrlsFromSitemap } from "./sitemap";
import { buildInsights } from "./insights";
import type {
  GroupedIssue,
  ManualChecklistItem,
  PageScanResult,
  ScanCoverageSummary,
  ScanOptions,
  ScanRunResult,
  ViolationRecord,
  WaiverRule,
  WaiverSummary
} from "./types";
import { defaultSitemapUrl, normalizeUrl } from "./url-utils";
import { formatError, getPackageVersion, sleep } from "./utils";

const REQUESTS_PER_SECOND_PER_WORKER = 3;
const PAGE_SCAN_ATTEMPTS = 3;
const INITIAL_BACKOFF_MS = 500;
const JOURNEY_ACTION_LIMIT = 12;
const CLICK_SETTLE_MS = 350;
const WCAG_22_AA_TAGS = [
  "wcag2a",
  "wcag2aa",
  "wcag21a",
  "wcag21aa",
  "wcag22a",
  "wcag22aa"
] as const;

interface AxeNodeLike {
  target?: unknown;
  html?: unknown;
  failureSummary?: unknown;
  impact?: unknown;
}

interface AxeViolationLike {
  id?: unknown;
  impact?: unknown;
  help?: unknown;
  description?: unknown;
  helpUrl?: unknown;
  tags?: unknown;
  nodes?: unknown;
}

interface AxeResultsLike {
  violations?: unknown;
}

interface ScanPageOutput {
  page: PageScanResult;
  violations: ViolationRecord[];
  discoveredLinks: string[];
  finalUrl: string;
}

interface JourneyCandidate {
  selector: string;
  label: string;
}

interface JourneyScanOutput {
  statesScanned: number;
  stateViolations: number;
  violations: ViolationRecord[];
}

function toStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }

  return value.filter((item): item is string => typeof item === "string");
}

function uniqueSortedStrings(values: string[]): string[] {
  return Array.from(new Set(values.map((value) => value.trim()).filter((value) => value.length > 0))).sort((left, right) =>
    left.localeCompare(right)
  );
}

function normalizeText(value: string): string {
  return value.trim().replace(/\s+/g, " ");
}

function compareNullableString(left: string | null | undefined, right: string | null | undefined): number {
  const leftValue = left ?? "";
  const rightValue = right ?? "";
  return leftValue.localeCompare(rightValue);
}

function compareNullableNumber(left: number | null | undefined, right: number | null | undefined): number {
  const leftValue = left ?? Number.POSITIVE_INFINITY;
  const rightValue = right ?? Number.POSITIVE_INFINITY;
  return leftValue - rightValue;
}

function canonicalizePages(rawPages: PageScanResult[]): PageScanResult[] {
  return [...rawPages]
    .map((page) => ({
      ...page,
      title: page.title ? normalizeText(page.title) : null,
      error: page.error ? normalizeText(page.error) : null
    }))
    .sort((left, right) => {
      const byUrl = left.url.localeCompare(right.url);
      if (byUrl !== 0) {
        return byUrl;
      }

      const byStatus = compareNullableNumber(left.statusCode, right.statusCode);
      if (byStatus !== 0) {
        return byStatus;
      }

      const byTitle = compareNullableString(left.title, right.title);
      if (byTitle !== 0) {
        return byTitle;
      }

      const byError = compareNullableString(left.error, right.error);
      if (byError !== 0) {
        return byError;
      }

      if (left.loadMs !== right.loadMs) {
        return left.loadMs - right.loadMs;
      }

      if (left.statesScanned !== right.statesScanned) {
        return left.statesScanned - right.statesScanned;
      }

      return left.stateViolations - right.stateViolations;
    });
}

function canonicalizeViolations(rawViolations: ViolationRecord[]): ViolationRecord[] {
  const canonical = rawViolations.map((violation) => {
    const nodes = [...violation.nodes]
      .map((node) => ({
        ...node,
        target: uniqueSortedStrings(node.target),
        html: normalizeText(node.html),
        failureSummary: normalizeText(node.failureSummary),
        impact: normalizeSeverity(node.impact)
      }))
      .sort((left, right) => {
        const leftKey = `${left.impact ?? ""}|${left.target.join(",")}|${left.html}|${left.failureSummary}`;
        const rightKey = `${right.impact ?? ""}|${right.target.join(",")}|${right.html}|${right.failureSummary}`;
        return leftKey.localeCompare(rightKey);
      });

    return {
      ...violation,
      ruleId: normalizeText(violation.ruleId).toLowerCase(),
      impact: normalizeSeverity(violation.impact) ?? highestSeverity(nodes.map((node) => node.impact)),
      help: normalizeText(violation.help),
      description: normalizeText(violation.description),
      helpUrl: violation.helpUrl.trim(),
      tags: uniqueSortedStrings(violation.tags.map((tag) => tag.toLowerCase())),
      nodes
    };
  });

  return canonical.sort((left, right) => {
    const leftKey = [
      left.impact ?? "unknown",
      left.ruleId,
      left.url,
      left.stateLabel ?? "",
      left.helpUrl,
      left.help,
      left.description,
      left.tags.join(","),
      left.nodes
        .map((node) => `${node.impact ?? ""}|${node.target.join(",")}|${node.html}|${node.failureSummary}`)
        .join("||")
    ].join("|");
    const rightKey = [
      right.impact ?? "unknown",
      right.ruleId,
      right.url,
      right.stateLabel ?? "",
      right.helpUrl,
      right.help,
      right.description,
      right.tags.join(","),
      right.nodes
        .map((node) => `${node.impact ?? ""}|${node.target.join(",")}|${node.html}|${node.failureSummary}`)
        .join("||")
    ].join("|");
    return leftKey.localeCompare(rightKey);
  });
}

function buildFindingsFingerprint(pageUrls: string[], groupedIssues: GroupedIssue[]): string {
  const payload = JSON.stringify({
    pages: pageUrls,
    groupedIssues: groupedIssues.map((issue) => ({
      ruleId: issue.ruleId,
      impact: issue.impact ?? "unknown",
      pagesAffected: issue.pagesAffected,
      totalOccurrences: issue.totalOccurrences,
      occurrences: issue.occurrences.map((occurrence) => ({
        url: occurrence.url,
        stateLabel: occurrence.stateLabel ?? "",
        selectors: occurrence.selectors
      }))
    }))
  });
  return createHash("sha256").update(payload).digest("hex").slice(0, 16);
}

function parseAxeViolations(url: string, results: AxeResultsLike | null, stateLabel?: string): ViolationRecord[] {
  if (!results || !Array.isArray(results.violations)) {
    return [];
  }

  const violations: ViolationRecord[] = [];

  for (const rawViolation of results.violations) {
    const violation = rawViolation as AxeViolationLike;
    if (typeof violation.id !== "string") {
      continue;
    }

    const nodes = Array.isArray(violation.nodes) ? violation.nodes : [];
    const nodeOccurrences = nodes.map((rawNode) => {
      const node = rawNode as AxeNodeLike;
      return {
        target: uniqueSortedStrings(toStringArray(node.target)),
        html: typeof node.html === "string" ? node.html : "",
        failureSummary: typeof node.failureSummary === "string" ? node.failureSummary : "",
        impact: normalizeSeverity(node.impact)
      };
    });
    const impact = normalizeSeverity(violation.impact) ?? highestSeverity(nodeOccurrences.map((node) => node.impact));
    const tags = uniqueSortedStrings(toStringArray(violation.tags).map((tag) => tag.toLowerCase()));

    violations.push({
      url,
      stateLabel,
      ruleId: violation.id,
      impact,
      help: typeof violation.help === "string" ? violation.help : "",
      description: typeof violation.description === "string" ? violation.description : "",
      helpUrl: typeof violation.helpUrl === "string" ? violation.helpUrl : "",
      tags,
      nodes: nodeOccurrences
    });
  }

  return violations;
}

async function runAxeOnPage(page: Page): Promise<AxeResultsLike | null> {
  await page.addScriptTag({ content: axeCore.source });

  const rawAxeResults = (await page.evaluate(async (wcagTags) => {
    const axeInstance = (window as unknown as {
      axe?: { run: (...args: unknown[]) => Promise<unknown> };
    }).axe;
    if (!axeInstance) {
      return null;
    }

    return axeInstance.run(document, {
      runOnly: {
        type: "tag",
        values: wcagTags
      }
    });
  }, WCAG_22_AA_TAGS)) as AxeResultsLike | null;

  return rawAxeResults;
}

async function discoverJourneyCandidates(page: Page): Promise<JourneyCandidate[]> {
  const candidates = (await page.evaluate((limit) => {
    const selectors = new Map<string, string>();
    const riskyWords = [
      "delete",
      "remove",
      "destroy",
      "sign out",
      "logout",
      "checkout",
      "purchase",
      "pay",
      "submit",
      "confirm"
    ];

    const isVisible = (el: Element): boolean => {
      const element = el as HTMLElement;
      const style = window.getComputedStyle(element);
      if (style.display === "none" || style.visibility === "hidden" || Number(style.opacity) === 0) {
        return false;
      }

      const rect = element.getBoundingClientRect();
      return rect.width > 0 && rect.height > 0;
    };

    const safeText = (el: Element): string =>
      ((el as HTMLElement).innerText || el.getAttribute("aria-label") || el.getAttribute("title") || "")
        .trim()
        .toLowerCase();

    const cssPath = (el: Element): string => {
      const id = el.getAttribute("id");
      if (id) {
        return `#${CSS.escape(id)}`;
      }

      const testId = el.getAttribute("data-testid");
      if (testId) {
        return `${el.tagName.toLowerCase()}[data-testid="${CSS.escape(testId)}"]`;
      }

      const ariaControls = el.getAttribute("aria-controls");
      if (ariaControls) {
        return `${el.tagName.toLowerCase()}[aria-controls="${CSS.escape(ariaControls)}"]`;
      }

      const parts: string[] = [];
      let current: Element | null = el;
      let depth = 0;
      while (current && depth < 5) {
        let segment = current.tagName.toLowerCase();
        const className = (current as HTMLElement).className;
        if (typeof className === "string" && className.trim().length > 0) {
          const firstClass = className.trim().split(/\s+/)[0];
          if (firstClass) {
            segment += `.${CSS.escape(firstClass)}`;
          }
        }

        const currentTag = current.tagName.toLowerCase();
        const parentElement = current.parentElement as Element | null;
        if (parentElement) {
          const siblings = Array.from(parentElement.children) as Element[];
          const sameTag = siblings.filter((node) => node.tagName.toLowerCase() === currentTag);
          if (sameTag.length > 1) {
            segment += `:nth-of-type(${sameTag.indexOf(current) + 1})`;
          }
        }

        parts.unshift(segment);
        current = parentElement;
        depth += 1;
      }

      return parts.join(" > ");
    };

    const pool = Array.from(
      document.querySelectorAll(
        [
          "button",
          "[role='button']",
          "[aria-expanded]",
          "details summary",
          "[aria-controls]",
          "[data-bs-toggle]",
          "[data-toggle]",
          "[data-testid*='menu']",
          "[data-testid*='modal']",
          "[data-testid*='dialog']"
        ].join(",")
      )
    );

    for (const element of pool) {
      if (selectors.size >= limit) {
        break;
      }

      if (!isVisible(element)) {
        continue;
      }

      if ((element as HTMLButtonElement).disabled) {
        continue;
      }

      const text = safeText(element);
      if (riskyWords.some((word) => text.includes(word))) {
        continue;
      }

      const selector = cssPath(element);
      if (!selector || selectors.has(selector)) {
        continue;
      }

      const labelText = text.replace(/\s+/g, " ").slice(0, 60);
      const label = labelText ? `State: ${labelText}` : `State: ${selector.slice(0, 50)}`;
      selectors.set(selector, label);
    }

    return Array.from(selectors.entries()).map(([selector, label]) => ({ selector, label }));
  }, JOURNEY_ACTION_LIMIT)) as JourneyCandidate[];

  return [...candidates].sort((left, right) => {
    const bySelector = left.selector.localeCompare(right.selector);
    if (bySelector !== 0) {
      return bySelector;
    }

    return left.label.localeCompare(right.label);
  });
}

async function scanJourneyStates(
  url: string,
  context: BrowserContext,
  timeoutMs: number,
  maxStatesPerPage: number
): Promise<JourneyScanOutput> {
  if (maxStatesPerPage <= 0) {
    return { statesScanned: 0, stateViolations: 0, violations: [] };
  }

  const seedPage = await context.newPage();
  let candidates: JourneyCandidate[] = [];
  try {
    await seedPage.goto(url, { waitUntil: "domcontentloaded", timeout: timeoutMs });
    candidates = await discoverJourneyCandidates(seedPage);
  } catch {
    // Ignore candidate discovery failures.
  } finally {
    await seedPage.close();
  }

  const selected = candidates.slice(0, maxStatesPerPage);
  const output: JourneyScanOutput = {
    statesScanned: 0,
    stateViolations: 0,
    violations: []
  };

  for (const candidate of selected) {
    const page = await context.newPage();
    try {
      await page.goto(url, { waitUntil: "domcontentloaded", timeout: timeoutMs });

      const locator = page.locator(candidate.selector).first();
      await locator.waitFor({ state: "visible", timeout: Math.min(5000, timeoutMs) });
      await locator.scrollIntoViewIfNeeded().catch(() => {});
      await locator.click({ timeout: Math.min(5000, timeoutMs) });
      await page.waitForTimeout(CLICK_SETTLE_MS);
      await page.waitForLoadState("networkidle", { timeout: Math.min(3000, timeoutMs) }).catch(() => {});

      const stateResults = await runAxeOnPage(page);
      const stateViolations = parseAxeViolations(url, stateResults, candidate.label);
      output.statesScanned += 1;
      output.stateViolations += stateViolations.length;
      output.violations.push(...stateViolations);
    } catch {
      // Ignore individual state interaction failures.
    } finally {
      await page.close();
    }
  }

  return output;
}

async function scanPageWithRetries(
  url: string,
  context: BrowserContext,
  timeoutMs: number,
  collectLinks: boolean,
  journeyScan: boolean,
  maxStatesPerPage: number
): Promise<ScanPageOutput> {
  let lastError: string | null = null;

  for (let attempt = 1; attempt <= PAGE_SCAN_ATTEMPTS; attempt += 1) {
    const page = await context.newPage();

    try {
      const started = Date.now();
      const response = await page.goto(url, {
        waitUntil: "domcontentloaded",
        timeout: timeoutMs
      });
      const loadMs = Date.now() - started;
      const statusCode = response?.status() ?? null;

      const title = await page.title().catch(() => null);

      const rawAxeResults = await runAxeOnPage(page);

      let discoveredLinks: string[] = [];
      if (collectLinks) {
        discoveredLinks = await page.evaluate(() =>
          Array.from(document.querySelectorAll("a[href]")).map(
            (anchor) => (anchor as HTMLAnchorElement).href
          )
        );
      }

      const pageError = statusCode !== null && statusCode >= 400 ? `HTTP ${statusCode}` : null;
      const journeyOutput =
        journeyScan && pageError === null
          ? await scanJourneyStates(url, context, timeoutMs, maxStatesPerPage)
          : { statesScanned: 0, stateViolations: 0, violations: [] };

      return {
        page: {
          url,
          title,
          statusCode,
          loadMs,
          error: pageError,
          statesScanned: journeyOutput.statesScanned,
          stateViolations: journeyOutput.stateViolations
        },
        violations: [
          ...parseAxeViolations(url, rawAxeResults),
          ...journeyOutput.violations
        ],
        discoveredLinks,
        finalUrl: page.url()
      };
    } catch (error) {
      lastError = formatError(error);

      if (attempt < PAGE_SCAN_ATTEMPTS) {
        const backoff = INITIAL_BACKOFF_MS * 2 ** (attempt - 1);
        await sleep(backoff);
      }
    } finally {
      await page.close();
    }
  }

  return {
    page: {
      url,
      title: null,
      statusCode: null,
      loadMs: 0,
      error: lastError ?? "Unknown scan failure",
      statesScanned: 0,
      stateViolations: 0
    },
    violations: [],
    discoveredLinks: [],
    finalUrl: url
  };
}

function stripLeadingWww(hostname: string): string {
  return hostname.toLowerCase().replace(/^www\./, "");
}

function isAllowedSiteOrigin(url: string, allowedOrigins: Set<string>): boolean {
  try {
    const candidate = new URL(url);
    for (const allowedOrigin of allowedOrigins) {
      const allowed = new URL(allowedOrigin);
      if (candidate.origin === allowed.origin) {
        return true;
      }

      // Treat www/non-www host aliases as the same site to follow canonical redirects.
      if (
        candidate.protocol === allowed.protocol &&
        candidate.port === allowed.port &&
        stripLeadingWww(candidate.hostname) === stripLeadingWww(allowed.hostname)
      ) {
        return true;
      }
    }

    return false;
  } catch {
    return false;
  }
}

function getSitemapToTry(site: string, explicitSitemap: string | undefined): string {
  if (explicitSitemap) {
    const normalized = normalizeUrl(explicitSitemap, site);
    if (normalized) {
      return normalized;
    }
  }

  return defaultSitemapUrl(site);
}

function buildBlockedByRobotsResult(url: string, policy: RobotsPolicy): PageScanResult {
  return {
    url,
    title: null,
    statusCode: null,
    loadMs: 0,
    error: `Blocked by robots.txt (${policy.sourceUrl})`,
    statesScanned: 0,
    stateViolations: 0
  };
}

function buildDeterministicStyleScript(): string {
  return (
    "(() => {" +
    "const inject = () => {" +
    'const id = "__adascan_deterministic_style__";' +
    "if (document.getElementById(id)) return;" +
    "const style = document.createElement('style');" +
    "style.id = id;" +
    "style.textContent = \"*,*::before,*::after{animation:none !important;transition:none !important;scroll-behavior:auto !important;}\";" +
    "document.head && document.head.appendChild(style);" +
    "};" +
    "if (document.readyState === 'loading') {" +
    "document.addEventListener('DOMContentLoaded', inject, { once: true });" +
    "} else { inject(); }" +
    "})();"
  );
}

async function applyDeterministicContextStabilizers(context: BrowserContext): Promise<void> {
  await context.addInitScript({
    content: buildDeterministicStyleScript()
  });
}

function getToolVersions(): Record<string, string> {
  return {
    node: process.version,
    playwright: getPackageVersion("playwright"),
    "axe-core": getPackageVersion("axe-core"),
    "fast-xml-parser": getPackageVersion("fast-xml-parser")
  };
}

function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}

function estimateAutomatedCoverage(pages: PageScanResult[]): number {
  if (pages.length === 0) {
    return 0;
  }

  const statesScanned = pages.reduce((sum, page) => sum + page.statesScanned, 0);
  const pagesWithStates = pages.filter((page) => page.statesScanned > 0).length;
  const pageCoverageRatio = pagesWithStates / pages.length;

  const base = 42;
  const pageDepthBonus = Math.min(16, pages.length * 0.35);
  const stateCoverageBonus = Math.min(16, pageCoverageRatio * 22);
  const stateCountBonus = Math.min(10, statesScanned * 1.2);

  return clamp(Math.round(base + pageDepthBonus + stateCoverageBonus + stateCountBonus), 0, 78);
}

function buildManualChecklist(pages: PageScanResult[]): ManualChecklistItem[] {
  const sampleUrls = pages.slice(0, 5).map((page) => page.url);
  const checklist: ManualChecklistItem[] = [
    {
      id: "keyboard-nav",
      title: "Keyboard-only Navigation",
      why: "Automation cannot fully validate natural tab order and workflow usability.",
      howToTest: "Tab through top navigation, menus, forms, and CTA buttons on key pages. Confirm logical order and no keyboard traps.",
      sampleUrls,
      status: "pending"
    },
    {
      id: "screen-reader",
      title: "Screen Reader Smoke Test",
      why: "Semantic correctness does not guarantee understandable spoken output.",
      howToTest: "Using NVDA/JAWS/VoiceOver, verify page title, heading structure, landmark announcements, link names, and form labels.",
      sampleUrls,
      status: "pending"
    },
    {
      id: "focus-visible",
      title: "Visible Focus Indicator",
      why: "Focus visibility quality often requires visual/manual verification.",
      howToTest: "Tab through interactive components and verify focus ring contrast, persistence, and clarity on all themes/components.",
      sampleUrls,
      status: "pending"
    },
    {
      id: "forms-errors",
      title: "Forms, Validation, and Error Recovery",
      why: "Error messaging quality and recovery paths are not fully machine-detectable.",
      howToTest: "Submit forms with invalid input and verify clear error text, field association, focus movement, and correction flow.",
      sampleUrls,
      status: "pending"
    },
    {
      id: "dynamic-content",
      title: "Dynamic UI States (menus/modals/accordions)",
      why: "Interaction states may still have accessibility issues beyond initial page load.",
      howToTest: "Open/close menus, modals, tabs, and accordions. Verify focus trap/return, escape behavior, and state announcements.",
      sampleUrls,
      status: "pending"
    },
    {
      id: "meaning-quality",
      title: "Content Meaning Quality",
      why: "Alt text accuracy, instruction clarity, and wording quality require human judgment.",
      howToTest: "Review images, link text, headings, and instructions for clarity, context, and avoidance of ambiguous wording.",
      sampleUrls,
      status: "pending"
    }
  ];

  return checklist;
}

async function loadWaiverRules(
  waiversPath: string | undefined,
  nowIso: string
): Promise<{ rules: WaiverRule[]; summary: WaiverSummary }> {
  if (!waiversPath) {
    return {
      rules: [],
      summary: {
        enabled: false,
        sourcePath: null,
        rulesLoaded: 0,
        rulesExpired: 0,
        suppressedViolations: 0,
        suppressedOccurrences: 0,
        matchedRuleIds: []
      }
    };
  }

  const absolutePath = path.resolve(waiversPath);
  try {
    const raw = await fs.readFile(absolutePath, "utf-8");
    const parsed = JSON.parse(raw) as unknown;
    const config = parseWaiverConfig(parsed, nowIso);
    return {
      rules: config.rules,
      summary: {
        enabled: true,
        sourcePath: absolutePath,
        rulesLoaded: config.rules.length,
        rulesExpired: config.rulesExpired,
        suppressedViolations: 0,
        suppressedOccurrences: 0,
        matchedRuleIds: []
      }
    };
  } catch (error) {
    return {
      rules: [],
      summary: {
        enabled: true,
        sourcePath: absolutePath,
        rulesLoaded: 0,
        rulesExpired: 0,
        suppressedViolations: 0,
        suppressedOccurrences: 0,
        matchedRuleIds: [],
        loadError: formatError(error)
      }
    };
  }
}

function buildCoverageSummary(
  discoveryMode: "sitemap" | "crawl",
  sitemapUrlsDiscovered: number,
  crawlLinksDiscovered: number,
  pages: PageScanResult[],
  pagesQueued: number,
  maxPages: number,
  queueExhausted: boolean
): ScanCoverageSummary {
  const pagesErrored = pages.filter((page) => page.error !== null).length;
  const pagesBlockedByRobots = pages.filter(
    (page) => typeof page.error === "string" && page.error.startsWith("Blocked by robots.txt")
  ).length;

  return {
    discoveryMode,
    sitemapUrlsDiscovered,
    crawlLinksDiscovered,
    pagesQueued,
    pagesScanned: pages.length,
    pagesErrored,
    pagesBlockedByRobots,
    queueExhausted,
    maxPagesReached: pagesQueued >= maxPages
  };
}

export async function runScan(options: ScanOptions): Promise<ScanRunResult> {
  const normalizedSite = normalizeUrl(options.site);
  if (!normalizedSite) {
    throw new Error(`Invalid --site URL: ${options.site}`);
  }

  const deterministicMode = options.deterministic !== false;
  const journeyScanEnabled = options.journeyScan !== false;
  const maxStatesPerPage = Math.max(1, options.maxStatesPerPage || 3);

  const siteOrigin = new URL(normalizedSite).origin;
  const startedAt = new Date();
  const sitemapToTry = getSitemapToTry(normalizedSite, options.sitemap);

  const sitemapResult = await discoverUrlsFromSitemap(
    sitemapToTry,
    siteOrigin,
    options.maxPages,
    options.timeoutMs
  );

  const useSitemap = sitemapResult.sitemapFound && sitemapResult.urls.length > 0;
  const discoveryMode = useSitemap ? "sitemap" : "crawl";
  const allowedOrigins = new Set<string>([siteOrigin]);

  const queue: string[] = [];
  const queued = new Set<string>();
  const scheduled = new Set<string>();
  const pages: PageScanResult[] = [];
  const violations: ViolationRecord[] = [];
  const crawlLinksDiscovered = new Set<string>();
  const waiverLoad = await loadWaiverRules(options.waiversPath, startedAt.toISOString());

  const enqueue = (rawUrl: string): void => {
    const normalized = normalizeUrl(rawUrl, normalizedSite);
    if (!normalized) {
      return;
    }

    if (!isAllowedSiteOrigin(normalized, allowedOrigins)) {
      return;
    }

    if (scheduled.has(normalized) || queued.has(normalized)) {
      return;
    }

    if (deterministicMode) {
      const insertAt = queue.findIndex((existing) => existing.localeCompare(normalized) > 0);
      if (insertAt === -1) {
        queue.push(normalized);
      } else {
        queue.splice(insertAt, 0, normalized);
      }
    } else {
      queue.push(normalized);
    }
    queued.add(normalized);
  };

  const dequeue = (): string | undefined => {
    if (scheduled.size >= options.maxPages) {
      return undefined;
    }

    while (queue.length > 0) {
      const next = queue.shift();
      if (!next) {
        continue;
      }

      queued.delete(next);
      if (scheduled.has(next)) {
        continue;
      }

      scheduled.add(next);
      return next;
    }

    return undefined;
  };

  if (useSitemap) {
    for (const url of sitemapResult.urls) {
      enqueue(url);
    }
  } else {
    enqueue(normalizedSite);
  }

  const robotsPolicyByOrigin = new Map<string, RobotsPolicy>();
  const getRobotsPolicy = async (origin: string): Promise<RobotsPolicy | null> => {
    if (options.ignoreRobots) {
      return null;
    }

    const existing = robotsPolicyByOrigin.get(origin);
    if (existing) {
      return existing;
    }

    const fetched = await fetchRobotsPolicy(origin, options.timeoutMs);
    robotsPolicyByOrigin.set(origin, fetched);
    return fetched;
  };

  if (!options.ignoreRobots) {
    const initialPolicy = await fetchRobotsPolicy(siteOrigin, options.timeoutMs);
    robotsPolicyByOrigin.set(siteOrigin, initialPolicy);
  }

  const browser = await chromium.launch({ headless: true });

  try {
    const context = await browser.newContext({
      ignoreHTTPSErrors: true,
      bypassCSP: true,
      ...(deterministicMode
        ? {
            viewport: { width: 1366, height: 900 },
            locale: "en-US",
            timezoneId: "UTC",
            colorScheme: "light" as const,
            reducedMotion: "reduce" as const
          }
        : {})
    });

    if (deterministicMode) {
      await applyDeterministicContextStabilizers(context);
    }

    const requestedConcurrency = Math.max(1, options.concurrency);
    const workerCount = deterministicMode && discoveryMode === "crawl" ? 1 : requestedConcurrency;
    const minIntervalMs = Math.ceil(1000 / REQUESTS_PER_SECOND_PER_WORKER);

    const workers = Array.from({ length: workerCount }, async () => {
      const limiter = new RateLimiter(minIntervalMs);

      while (true) {
        const nextUrl = dequeue();
        if (!nextUrl) {
          return;
        }

        const urlOrigin = new URL(nextUrl).origin;
        const robotsPolicy = await getRobotsPolicy(urlOrigin);
        if (robotsPolicy && !isAllowedByRobots(nextUrl, robotsPolicy)) {
          pages.push(buildBlockedByRobotsResult(nextUrl, robotsPolicy));
          continue;
        }

        await limiter.waitTurn();
        const scanOutput = await scanPageWithRetries(
          nextUrl,
          context,
          options.timeoutMs,
          discoveryMode === "crawl",
          journeyScanEnabled,
          maxStatesPerPage
        );

        pages.push(scanOutput.page);
        violations.push(...scanOutput.violations);

        const normalizedFinal = normalizeUrl(scanOutput.finalUrl);
        if (normalizedFinal) {
          const finalOrigin = new URL(normalizedFinal).origin;
          allowedOrigins.add(finalOrigin);
        }

        if (discoveryMode === "crawl") {
          const discoveredLinks = deterministicMode
            ? [...scanOutput.discoveredLinks].sort((left, right) => left.localeCompare(right))
            : scanOutput.discoveredLinks;
          for (const discoveredUrl of discoveredLinks) {
            const normalizedDiscovered = normalizeUrl(discoveredUrl, normalizedSite);
            if (normalizedDiscovered && isAllowedSiteOrigin(normalizedDiscovered, allowedOrigins)) {
              crawlLinksDiscovered.add(normalizedDiscovered);
            }
            enqueue(discoveredUrl);
          }
        }
      }
    });

    await Promise.all(workers);
    await context.close();
  } finally {
    await browser.close();
  }

  const finishedAt = new Date();
  const normalizedPages = canonicalizePages(pages);
  const normalizedViolations = canonicalizeViolations(violations);
  const waiverApplication = applyWaivers(normalizedViolations, waiverLoad.rules);
  const filteredViolations = waiverApplication.violations;
  const waiverSummary: WaiverSummary = {
    ...waiverLoad.summary,
    suppressedViolations: waiverApplication.suppressedViolations,
    suppressedOccurrences: waiverApplication.suppressedOccurrences,
    matchedRuleIds: waiverApplication.matchedRuleIds
  };
  const coverageSummary = buildCoverageSummary(
    discoveryMode,
    sitemapResult.urls.length,
    crawlLinksDiscovered.size,
    normalizedPages,
    scheduled.size,
    options.maxPages,
    queue.length === 0 && scheduled.size < options.maxPages
  );
  const derivedInsights = buildInsights(normalizedPages, filteredViolations);
  const pagesWithStateScans = normalizedPages.filter((page) => page.statesScanned > 0).length;
  const statesScanned = normalizedPages.reduce((sum, page) => sum + page.statesScanned, 0);
  const stateViolations = normalizedPages.reduce((sum, page) => sum + page.stateViolations, 0);
  const automatedCoverageEstimate = estimateAutomatedCoverage(normalizedPages);
  const confidencePotentialWithManual = clamp(automatedCoverageEstimate + 22, 0, 95);
  const manualChecklist = buildManualChecklist(normalizedPages);
  const findingsFingerprint = buildFindingsFingerprint(
    normalizedPages.map((page) => page.url),
    derivedInsights.groupedIssues
  );
  const requestedConcurrency = Math.max(1, options.concurrency);
  const effectiveConcurrency = deterministicMode && discoveryMode === "crawl" ? 1 : requestedConcurrency;

  return {
    results: {
      metadata: {
        site: normalizedSite,
        origin: siteOrigin,
        sitemapTried: sitemapToTry,
        discoveryMode,
        standard: "WCAG 2.2 AA",
        startedAt: startedAt.toISOString(),
        finishedAt: finishedAt.toISOString(),
        maxPages: options.maxPages,
        concurrency: options.concurrency,
        effectiveConcurrency,
        timeoutMs: options.timeoutMs,
        ignoreRobots: options.ignoreRobots,
        deterministic: deterministicMode,
        findingsFingerprint,
        journeyScan: journeyScanEnabled,
        maxStatesPerPage,
        automatedCoverageEstimate,
        confidencePotentialWithManual,
        toolVersions: getToolVersions()
      },
      pages: normalizedPages,
      violations: filteredViolations,
      groupedIssues: derivedInsights.groupedIssues,
      score: derivedInsights.score,
      fixOnce: derivedInsights.fixOnce,
      fixFirst: derivedInsights.fixFirst,
      journeySummary: {
        pagesWithStateScans,
        statesScanned,
        stateViolations
      },
      waiverSummary,
      coverageSummary,
      manualChecklist
    }
  };
}
