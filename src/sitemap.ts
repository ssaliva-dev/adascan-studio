import { XMLParser } from "fast-xml-parser";

import { isSameOrigin, normalizeUrl } from "./url-utils";
import { formatError } from "./utils";

interface ParsedSitemap {
  urls: string[];
  childSitemaps: string[];
}

interface FetchResponse {
  ok: boolean;
  status: number;
  text: string;
  error: string | null;
}

function asArray<T>(value: T | T[] | undefined): T[] {
  if (value === undefined) {
    return [];
  }

  return Array.isArray(value) ? value : [value];
}

export function parseSitemapXml(xml: string): ParsedSitemap {
  const parser = new XMLParser({
    trimValues: true,
    ignoreAttributes: false
  });

  const parsed = parser.parse(xml);
  const urls: string[] = [];
  const childSitemaps: string[] = [];

  const urlEntries = asArray(parsed?.urlset?.url);
  for (const entry of urlEntries) {
    if (typeof entry?.loc === "string" && entry.loc.length > 0) {
      urls.push(entry.loc.trim());
    }
  }

  const sitemapEntries = asArray(parsed?.sitemapindex?.sitemap);
  for (const entry of sitemapEntries) {
    if (typeof entry?.loc === "string" && entry.loc.length > 0) {
      childSitemaps.push(entry.loc.trim());
    }
  }

  return { urls, childSitemaps };
}

async function fetchTextWithTimeout(url: string, timeoutMs: number): Promise<FetchResponse> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(url, { signal: controller.signal });
    const text = await response.text();

    return {
      ok: response.ok,
      status: response.status,
      text,
      error: null
    };
  } catch (error) {
    return {
      ok: false,
      status: 0,
      text: "",
      error: formatError(error)
    };
  } finally {
    clearTimeout(timeout);
  }
}

export interface SitemapDiscoveryResult {
  sitemapFound: boolean;
  urls: string[];
  attempted: string[];
}

export async function discoverUrlsFromSitemap(
  sitemapUrl: string,
  siteOrigin: string,
  maxPages: number,
  timeoutMs: number
): Promise<SitemapDiscoveryResult> {
  const queue: string[] = [sitemapUrl];
  const visited = new Set<string>();
  const attempted: string[] = [];
  const discovered = new Set<string>();
  let sitemapFound = false;

  while (queue.length > 0 && discovered.size < maxPages) {
    const current = queue.shift();
    if (!current) {
      continue;
    }

    const normalizedCurrent = normalizeUrl(current);
    if (!normalizedCurrent || visited.has(normalizedCurrent)) {
      continue;
    }

    visited.add(normalizedCurrent);
    attempted.push(normalizedCurrent);

    const response = await fetchTextWithTimeout(normalizedCurrent, timeoutMs);
    if (!response.ok || response.text.length === 0) {
      continue;
    }

    sitemapFound = true;
    let parsed: ParsedSitemap;
    try {
      parsed = parseSitemapXml(response.text);
    } catch {
      continue;
    }

    for (const rawUrl of parsed.urls) {
      const normalized = normalizeUrl(rawUrl, normalizedCurrent);
      if (!normalized) {
        continue;
      }

      if (!isSameOrigin(normalized, siteOrigin)) {
        continue;
      }

      discovered.add(normalized);
      if (discovered.size >= maxPages) {
        break;
      }
    }

    for (const rawChildSitemap of parsed.childSitemaps) {
      const normalized = normalizeUrl(rawChildSitemap, normalizedCurrent);
      if (!normalized) {
        continue;
      }

      if (!isSameOrigin(normalized, siteOrigin)) {
        continue;
      }

      if (!visited.has(normalized)) {
        queue.push(normalized);
      }
    }
  }

  return {
    sitemapFound,
    attempted,
    urls: Array.from(discovered).slice(0, maxPages)
  };
}
