export type Severity = "critical" | "serious" | "moderate" | "minor" | "unknown";

export interface ScanOptions {
  site: string;
  sitemap?: string;
  maxPages: number;
  concurrency: number;
  timeoutMs: number;
  outDir: string;
  ignoreRobots: boolean;
  journeyScan: boolean;
  maxStatesPerPage: number;
  deterministic: boolean;
  waiversPath?: string;
}

export interface PageScanResult {
  url: string;
  title: string | null;
  statusCode: number | null;
  loadMs: number;
  error: string | null;
  statesScanned: number;
  stateViolations: number;
}

export interface ViolationNodeOccurrence {
  target: string[];
  html: string;
  failureSummary: string;
  impact: string | null;
}

export interface ViolationRecord {
  url: string;
  stateLabel?: string;
  ruleId: string;
  impact: string | null;
  help: string;
  description: string;
  helpUrl: string;
  tags: string[];
  nodes: ViolationNodeOccurrence[];
}

export interface GroupedIssueOccurrence {
  url: string;
  stateLabel?: string;
  selectors: string[];
  html: string;
  failureSummary: string;
}

export interface GroupedIssueTopPage {
  url: string;
  occurrences: number;
}

export interface GroupedIssue {
  ruleId: string;
  impact: string | null;
  help: string;
  description: string;
  helpUrl: string;
  tags: string[];
  wcagTags: string[];
  totalOccurrences: number;
  pagesAffected: number;
  pageCoverage: number;
  topPages: GroupedIssueTopPage[];
  occurrences: GroupedIssueOccurrence[];
}

export interface FixOnceItem {
  ruleId: string;
  impact: string | null;
  pagesAffected: number;
  pageCoverage: number;
  totalOccurrences: number;
  sharedPattern: string;
  estimatedImpact: string;
  guidance: string;
}

export interface FixFirstItem {
  ruleId: string;
  impact: string | null;
  pagesAffected: number;
  totalOccurrences: number;
  priorityScore: number;
  guidance: string;
  help: string;
  helpUrl: string;
}

export interface ScanMetadata {
  site: string;
  origin: string;
  sitemapTried: string;
  discoveryMode: "sitemap" | "crawl";
  standard: "WCAG 2.2 AA";
  startedAt: string;
  finishedAt: string;
  maxPages: number;
  concurrency: number;
  effectiveConcurrency?: number;
  timeoutMs: number;
  ignoreRobots: boolean;
  deterministic?: boolean;
  findingsFingerprint?: string;
  journeyScan?: boolean;
  maxStatesPerPage?: number;
  automatedCoverageEstimate?: number;
  confidencePotentialWithManual?: number;
  toolVersions: Record<string, string>;
}

export interface JourneySummary {
  pagesWithStateScans: number;
  statesScanned: number;
  stateViolations: number;
}

export interface WaiverRule {
  waiverId: string;
  ruleId: string;
  reason?: string;
  urlContains?: string;
  selectorContains?: string;
  expiresAt?: string;
}

export interface WaiverSummary {
  enabled: boolean;
  sourcePath: string | null;
  rulesLoaded: number;
  rulesExpired: number;
  suppressedViolations: number;
  suppressedOccurrences: number;
  matchedRuleIds: string[];
  loadError?: string;
}

export interface ScanCoverageSummary {
  discoveryMode: "sitemap" | "crawl";
  sitemapUrlsDiscovered: number;
  crawlLinksDiscovered: number;
  pagesQueued: number;
  pagesScanned: number;
  pagesErrored: number;
  pagesBlockedByRobots: number;
  queueExhausted: boolean;
  maxPagesReached: boolean;
}

export interface ScanDeltaChangedRule {
  ruleId: string;
  previousImpact: string | null;
  currentImpact: string | null;
  previousOccurrences: number;
  currentOccurrences: number;
  previousPages: number;
  currentPages: number;
}

export interface ScanDeltaSummary {
  status: "none" | "compared";
  previousRunId: string | null;
  previousFinishedAt: string | null;
  introducedRules: string[];
  resolvedRules: string[];
  changedRules: ScanDeltaChangedRule[];
  unchangedRules: number;
}

export interface ManualChecklistItem {
  id: string;
  title: string;
  why: string;
  howToTest: string;
  sampleUrls: string[];
  status: "pending" | "completed";
}

export interface ScanResultsFile {
  metadata: ScanMetadata;
  pages: PageScanResult[];
  violations: ViolationRecord[];
  groupedIssues: GroupedIssue[];
  score: number;
  fixOnce: FixOnceItem[];
  fixFirst: FixFirstItem[];
  journeySummary?: JourneySummary;
  waiverSummary?: WaiverSummary;
  coverageSummary?: ScanCoverageSummary;
  scanDelta?: ScanDeltaSummary;
  manualChecklist?: ManualChecklistItem[];
}

export interface ScanRunResult {
  results: ScanResultsFile;
}
