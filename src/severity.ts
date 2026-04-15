import type { Severity } from "./types";

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 5,
  serious: 4,
  moderate: 3,
  minor: 2,
  unknown: 1
};

export function normalizeSeverity(value: unknown): Severity | null {
  if (typeof value !== "string") {
    return null;
  }

  const normalized = value.trim().toLowerCase();
  if (normalized === "critical" || normalized === "serious" || normalized === "moderate" || normalized === "minor" || normalized === "unknown") {
    return normalized;
  }

  return null;
}

export function highestSeverity(values: unknown[]): Severity | null {
  let best: Severity | null = null;
  let bestRank = -1;

  for (const value of values) {
    const severity = normalizeSeverity(value);
    if (!severity) {
      continue;
    }

    const rank = SEVERITY_ORDER[severity];
    if (rank > bestRank) {
      best = severity;
      bestRank = rank;
    }
  }

  return best;
}
