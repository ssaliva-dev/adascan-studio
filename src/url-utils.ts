function hasProtocol(input: string): boolean {
  return /^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(input);
}

export function ensureAbsoluteUrl(input: string): URL {
  const trimmed = input.trim();
  const candidate = hasProtocol(trimmed) ? trimmed : `https://${trimmed}`;
  return new URL(candidate);
}

function isHttpProtocol(protocol: string): boolean {
  return protocol === "http:" || protocol === "https:";
}

export function normalizeUrl(input: string, base?: string | URL): string | null {
  try {
    const url = base ? new URL(input, base) : ensureAbsoluteUrl(input);

    if (!isHttpProtocol(url.protocol)) {
      return null;
    }

    url.hash = "";
    url.username = "";
    url.password = "";
    url.hostname = url.hostname.toLowerCase();

    if ((url.protocol === "http:" && url.port === "80") || (url.protocol === "https:" && url.port === "443")) {
      url.port = "";
    }

    if (url.pathname !== "/") {
      url.pathname = url.pathname.replace(/\/+$/, "");
      if (url.pathname.length === 0) {
        url.pathname = "/";
      }
    }

    if (url.search === "?") {
      url.search = "";
    }

    return url.toString();
  } catch {
    return null;
  }
}

export function isSameOrigin(candidate: string, origin: string): boolean {
  try {
    return new URL(candidate).origin === new URL(origin).origin;
  } catch {
    return false;
  }
}

export function toDomainFolderName(siteUrl: string): string {
  const url = ensureAbsoluteUrl(siteUrl);
  return url.hostname.replace(/[^a-zA-Z0-9.-]/g, "_");
}

function pad(num: number): string {
  return String(num).padStart(2, "0");
}

export function timestampStamp(date = new Date()): string {
  const yyyy = date.getFullYear();
  const mm = pad(date.getMonth() + 1);
  const dd = pad(date.getDate());
  const hh = pad(date.getHours());
  const min = pad(date.getMinutes());
  const ss = pad(date.getSeconds());
  return `${yyyy}${mm}${dd}-${hh}${min}${ss}`;
}

export function defaultSitemapUrl(site: string): string {
  const normalized = normalizeUrl(site);
  if (!normalized) {
    throw new Error(`Invalid site URL: ${site}`);
  }

  const url = new URL(normalized);
  url.hash = "";
  url.search = "";

  const basePath = url.pathname.replace(/\/+$/, "");
  url.pathname = `${basePath}/sitemap.xml`;
  return url.toString();
}
