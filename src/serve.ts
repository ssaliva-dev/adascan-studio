#!/usr/bin/env node
import { createReadStream } from "node:fs";
import { promises as fs } from "node:fs";
import http from "node:http";
import path from "node:path";

function parseArgs(argv: string[]): Record<string, string> {
  const args: Record<string, string> = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token.startsWith("--")) {
      continue;
    }

    const key = token.slice(2);
    const next = argv[i + 1];
    if (!next || next.startsWith("--")) {
      args[key] = "true";
      continue;
    }

    args[key] = next;
    i += 1;
  }

  return args;
}

function contentTypeFor(filePath: string): string {
  const ext = path.extname(filePath).toLowerCase();
  switch (ext) {
    case ".html":
      return "text/html; charset=utf-8";
    case ".json":
      return "application/json; charset=utf-8";
    case ".css":
      return "text/css; charset=utf-8";
    case ".js":
      return "text/javascript; charset=utf-8";
    case ".png":
      return "image/png";
    case ".jpg":
    case ".jpeg":
      return "image/jpeg";
    case ".svg":
      return "image/svg+xml";
    case ".txt":
      return "text/plain; charset=utf-8";
    default:
      return "application/octet-stream";
  }
}

function escapeHtml(input: string): string {
  return input
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function toPathname(requestUrl: string): string {
  try {
    return decodeURIComponent(new URL(requestUrl, "http://localhost").pathname);
  } catch {
    return "/";
  }
}

function safeResolve(baseDir: string, requestPathname: string): string | null {
  const normalizedPath = requestPathname.replace(/^\/+/, "");
  const resolved = path.resolve(baseDir, normalizedPath);
  const relative = path.relative(baseDir, resolved);

  if (relative.startsWith("..") || path.isAbsolute(relative)) {
    return null;
  }

  return resolved;
}

function directoryListingHtml(
  title: string,
  requestPathname: string,
  entries: { name: string; href: string; isDirectory: boolean }[]
): string {
  const listItems = entries
    .map((entry) => {
      const label = `${entry.name}${entry.isDirectory ? "/" : ""}`;
      return `<li><a href="${encodeURI(entry.href)}">${escapeHtml(label)}</a></li>`;
    })
    .join("");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(title)}</title>
  <style>
    body { font-family: "Segoe UI", sans-serif; margin: 24px; color: #1f2937; }
    h1 { margin: 0 0 8px; }
    p { margin: 0 0 16px; color: #4b5563; }
    ul { margin: 0; padding-left: 20px; }
    li { margin: 6px 0; }
    a { color: #1d4ed8; text-decoration: none; }
    a:hover { text-decoration: underline; }
  </style>
</head>
<body>
  <h1>${escapeHtml(title)}</h1>
  <p>Directory: ${escapeHtml(requestPathname)}</p>
  <ul>${listItems || "<li>(empty)</li>"}</ul>
</body>
</html>`;
}

function normalizeDirHref(currentPath: string, entryName: string, isDirectory: boolean): string {
  const base = currentPath.endsWith("/") ? currentPath : `${currentPath}/`;
  return `${base}${entryName}${isDirectory ? "/" : ""}`;
}

async function handleRequest(baseDir: string, request: http.IncomingMessage, response: http.ServerResponse): Promise<void> {
  const pathname = toPathname(request.url ?? "/");
  const absolutePath = safeResolve(baseDir, pathname);

  if (!absolutePath) {
    response.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
    response.end("Forbidden");
    return;
  }

  let stats;
  try {
    stats = await fs.stat(absolutePath);
  } catch {
    response.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    response.end("Not found");
    return;
  }

  if (stats.isDirectory()) {
    const indexPath = path.join(absolutePath, "index.html");
    try {
      const indexStats = await fs.stat(indexPath);
      if (indexStats.isFile()) {
        response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        createReadStream(indexPath).pipe(response);
        return;
      }
    } catch {
      // Fall through to directory listing.
    }

    const dirEntries = await fs.readdir(absolutePath, { withFileTypes: true });
    const listingEntries = dirEntries
      .filter((entry) => !entry.name.startsWith("."))
      .map((entry) => ({
        name: entry.name,
        href: normalizeDirHref(pathname, entry.name, entry.isDirectory()),
        isDirectory: entry.isDirectory()
      }))
      .sort((a, b) => a.name.localeCompare(b.name));

    const html = directoryListingHtml("ADAScan Reports", pathname, listingEntries);
    response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    response.end(html);
    return;
  }

  if (!stats.isFile()) {
    response.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    response.end("Not found");
    return;
  }

  response.writeHead(200, { "Content-Type": contentTypeFor(absolutePath) });
  createReadStream(absolutePath).pipe(response);
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const host = args.host ?? "0.0.0.0";
  const port = Number.parseInt(args.port ?? "4173", 10);
  const dir = path.resolve(args.dir ?? "./reports");

  await fs.mkdir(dir, { recursive: true });

  const server = http.createServer((req, res) => {
    void handleRequest(dir, req, res).catch((error) => {
      res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
      res.end(error instanceof Error ? error.message : "Internal server error");
    });
  });

  server.listen(port, host, () => {
    console.log(`Serving reports from ${dir}`);
    console.log(`Open http://${host === "0.0.0.0" ? "localhost" : host}:${port}/`);
  });
}

main().catch((error) => {
  console.error("Failed to start report server:", error instanceof Error ? error.message : String(error));
  process.exit(1);
});

