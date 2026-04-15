import { formatError } from "./utils";

interface RobotsRule {
  type: "allow" | "disallow";
  pattern: string;
}

interface RobotsGroup {
  agents: string[];
  rules: RobotsRule[];
}

export interface RobotsPolicy {
  sourceUrl: string;
  fetched: boolean;
  rules: RobotsRule[];
  error: string | null;
}

function cleanLine(line: string): string {
  const stripped = line.split("#")[0];
  return stripped.trim();
}

function parseRuleLine(line: string): { key: string; value: string } | null {
  const idx = line.indexOf(":");
  if (idx === -1) {
    return null;
  }

  const key = line.slice(0, idx).trim().toLowerCase();
  const value = line.slice(idx + 1).trim();
  return { key, value };
}

function finalizeGroup(groups: RobotsGroup[], group: RobotsGroup): void {
  if (group.agents.length === 0 && group.rules.length === 0) {
    return;
  }

  groups.push({
    agents: [...group.agents],
    rules: [...group.rules]
  });
}

export function parseRobotsTxt(content: string, userAgent = "adascan"): RobotsRule[] {
  const lines = content.split(/\r?\n/);
  const groups: RobotsGroup[] = [];
  let group: RobotsGroup = { agents: [], rules: [] };
  let seenRule = false;

  for (const rawLine of lines) {
    const line = cleanLine(rawLine);
    if (!line) {
      continue;
    }

    const parsed = parseRuleLine(line);
    if (!parsed) {
      continue;
    }

    if (parsed.key === "user-agent") {
      if (seenRule) {
        finalizeGroup(groups, group);
        group = { agents: [], rules: [] };
        seenRule = false;
      }

      group.agents.push(parsed.value.toLowerCase());
      continue;
    }

    if (parsed.key === "allow" || parsed.key === "disallow") {
      seenRule = true;
      const value = parsed.value.trim();
      if (value.length === 0) {
        continue;
      }

      group.rules.push({
        type: parsed.key,
        pattern: value
      });
    }
  }

  finalizeGroup(groups, group);

  const normalizedUa = userAgent.toLowerCase();
  const matched = groups.filter((g) =>
    g.agents.some((agent) => agent === "*" || normalizedUa === agent || normalizedUa.startsWith(agent))
  );

  return matched.flatMap((g) => g.rules);
}

function escapeRegex(input: string): string {
  return input.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function toRegex(pattern: string): RegExp {
  let normalized = pattern;
  let isEndAnchored = false;
  if (normalized.endsWith("$")) {
    isEndAnchored = true;
    normalized = normalized.slice(0, -1);
  }

  const regexBody = normalized
    .split("*")
    .map((part) => escapeRegex(part))
    .join(".*");

  return new RegExp(`^${regexBody}${isEndAnchored ? "$" : ""}`);
}

export function isAllowedByRobots(url: string, policy: RobotsPolicy): boolean {
  if (!policy.fetched || policy.rules.length === 0) {
    return true;
  }

  const parsed = new URL(url);
  const path = `${parsed.pathname}${parsed.search}`;

  let bestMatch: { length: number; type: "allow" | "disallow" } | null = null;

  for (const rule of policy.rules) {
    if (!rule.pattern) {
      continue;
    }

    const regex = toRegex(rule.pattern);
    if (!regex.test(path)) {
      continue;
    }

    const candidate = { length: rule.pattern.length, type: rule.type };
    if (!bestMatch || candidate.length > bestMatch.length) {
      bestMatch = candidate;
      continue;
    }

    if (candidate.length === bestMatch.length && candidate.type === "allow") {
      bestMatch = candidate;
    }
  }

  if (!bestMatch) {
    return true;
  }

  return bestMatch.type === "allow";
}

export async function fetchRobotsPolicy(origin: string, timeoutMs: number): Promise<RobotsPolicy> {
  const robotsUrl = new URL("/robots.txt", origin).toString();
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(robotsUrl, { signal: controller.signal });
    if (!response.ok) {
      return {
        sourceUrl: robotsUrl,
        fetched: false,
        rules: [],
        error: `HTTP ${response.status}`
      };
    }

    const text = await response.text();
    return {
      sourceUrl: robotsUrl,
      fetched: true,
      rules: parseRobotsTxt(text),
      error: null
    };
  } catch (error) {
    return {
      sourceUrl: robotsUrl,
      fetched: false,
      rules: [],
      error: formatError(error)
    };
  } finally {
    clearTimeout(timeout);
  }
}
