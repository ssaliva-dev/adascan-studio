import type {
  GroupedIssue,
  ScanDeltaChangedRule,
  ViolationRecord,
  WaiverRule
} from "./types";

type DeltaIssueLike = Pick<GroupedIssue, "ruleId" | "impact" | "totalOccurrences" | "pagesAffected">;

interface RuleSnapshot {
  ruleId: string;
  impact: string | null;
  totalOccurrences: number;
  pagesAffected: number;
}

export interface ParsedWaiverConfig {
  rules: WaiverRule[];
  rulesExpired: number;
}

export interface WaiverApplicationResult {
  violations: ViolationRecord[];
  suppressedViolations: number;
  suppressedOccurrences: number;
  matchedRuleIds: string[];
}

export interface ScanDeltaComputation {
  introducedRules: string[];
  resolvedRules: string[];
  changedRules: ScanDeltaChangedRule[];
  unchangedRules: number;
}

function normalizeRuleId(value: string): string {
  return value.trim().toLowerCase();
}

function toTrimmedString(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }

  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function parseWaiverEntries(payload: unknown): unknown[] {
  if (Array.isArray(payload)) {
    return payload;
  }

  if (payload && typeof payload === "object") {
    const root = payload as Record<string, unknown>;
    if (Array.isArray(root.waivers)) {
      return root.waivers;
    }
    if (Array.isArray(root.rules)) {
      return root.rules;
    }
  }

  return [];
}

function isExpired(expiresAt: string | undefined, nowMs: number): boolean {
  if (!expiresAt) {
    return false;
  }

  const parsed = Date.parse(expiresAt);
  if (Number.isNaN(parsed)) {
    return false;
  }

  return parsed < nowMs;
}

export function parseWaiverConfig(payload: unknown, nowIso: string): ParsedWaiverConfig {
  const rules: WaiverRule[] = [];
  let rulesExpired = 0;
  const nowMs = Date.parse(nowIso);
  const entries = parseWaiverEntries(payload);

  for (let index = 0; index < entries.length; index += 1) {
    const entry = entries[index];
    if (!entry || typeof entry !== "object") {
      continue;
    }

    const record = entry as Record<string, unknown>;
    const rawRuleId = toTrimmedString(record.ruleId) ?? toTrimmedString(record.id);
    if (!rawRuleId) {
      continue;
    }

    const expiresAt = toTrimmedString(record.expiresAt) ?? undefined;
    if (isExpired(expiresAt, nowMs)) {
      rulesExpired += 1;
      continue;
    }

    const waiverId = toTrimmedString(record.waiverId) ?? toTrimmedString(record.id) ?? `waiver-${index + 1}`;
    const reason = toTrimmedString(record.reason) ?? undefined;
    const urlContains = toTrimmedString(record.urlContains) ?? undefined;
    const selectorContains = toTrimmedString(record.selectorContains) ?? undefined;

    rules.push({
      waiverId,
      ruleId: normalizeRuleId(rawRuleId),
      reason,
      urlContains,
      selectorContains,
      expiresAt
    });
  }

  return {
    rules,
    rulesExpired
  };
}

function ruleMatchesViolation(rule: WaiverRule, violation: ViolationRecord): boolean {
  if (normalizeRuleId(violation.ruleId) !== rule.ruleId) {
    return false;
  }

  if (rule.urlContains && !violation.url.includes(rule.urlContains)) {
    return false;
  }

  if (rule.selectorContains) {
    const selectorNeedle = rule.selectorContains.toLowerCase();
    const hasSelectorMatch = violation.nodes.some((node) =>
      node.target.some((selector) => selector.toLowerCase().includes(selectorNeedle))
    );
    if (!hasSelectorMatch) {
      return false;
    }
  }

  return true;
}

function violationOccurrenceCount(violation: ViolationRecord): number {
  return violation.nodes.length > 0 ? violation.nodes.length : 1;
}

export function applyWaivers(violations: ViolationRecord[], rules: WaiverRule[]): WaiverApplicationResult {
  if (rules.length === 0) {
    return {
      violations: [...violations],
      suppressedViolations: 0,
      suppressedOccurrences: 0,
      matchedRuleIds: []
    };
  }

  const kept: ViolationRecord[] = [];
  let suppressedViolations = 0;
  let suppressedOccurrences = 0;
  const matchedRuleIds = new Set<string>();

  for (const violation of violations) {
    const matchedRule = rules.find((rule) => ruleMatchesViolation(rule, violation));
    if (!matchedRule) {
      kept.push(violation);
      continue;
    }

    suppressedViolations += 1;
    suppressedOccurrences += violationOccurrenceCount(violation);
    matchedRuleIds.add(matchedRule.ruleId);
  }

  return {
    violations: kept,
    suppressedViolations,
    suppressedOccurrences,
    matchedRuleIds: [...matchedRuleIds].sort((left, right) => left.localeCompare(right))
  };
}

function toRuleSnapshotMap(issues: DeltaIssueLike[]): Map<string, RuleSnapshot> {
  const output = new Map<string, RuleSnapshot>();

  for (const issue of issues) {
    const key = normalizeRuleId(issue.ruleId);
    if (!key) {
      continue;
    }

    output.set(key, {
      ruleId: issue.ruleId,
      impact: issue.impact,
      totalOccurrences: issue.totalOccurrences,
      pagesAffected: issue.pagesAffected
    });
  }

  return output;
}

export function computeScanDelta(currentIssues: DeltaIssueLike[], previousIssues: DeltaIssueLike[]): ScanDeltaComputation {
  const current = toRuleSnapshotMap(currentIssues);
  const previous = toRuleSnapshotMap(previousIssues);

  const introducedRules: string[] = [];
  const resolvedRules: string[] = [];
  const changedRules: ScanDeltaChangedRule[] = [];
  let unchangedRules = 0;

  for (const [key, currentRule] of current.entries()) {
    const previousRule = previous.get(key);
    if (!previousRule) {
      introducedRules.push(currentRule.ruleId);
      continue;
    }

    const changed =
      (previousRule.impact ?? "unknown") !== (currentRule.impact ?? "unknown") ||
      previousRule.totalOccurrences !== currentRule.totalOccurrences ||
      previousRule.pagesAffected !== currentRule.pagesAffected;

    if (!changed) {
      unchangedRules += 1;
      continue;
    }

    changedRules.push({
      ruleId: currentRule.ruleId,
      previousImpact: previousRule.impact,
      currentImpact: currentRule.impact,
      previousOccurrences: previousRule.totalOccurrences,
      currentOccurrences: currentRule.totalOccurrences,
      previousPages: previousRule.pagesAffected,
      currentPages: currentRule.pagesAffected
    });
  }

  for (const [key, previousRule] of previous.entries()) {
    if (!current.has(key)) {
      resolvedRules.push(previousRule.ruleId);
    }
  }

  introducedRules.sort((left, right) => left.localeCompare(right));
  resolvedRules.sort((left, right) => left.localeCompare(right));
  changedRules.sort((left, right) => left.ruleId.localeCompare(right.ruleId));

  return {
    introducedRules,
    resolvedRules,
    changedRules,
    unchangedRules
  };
}
