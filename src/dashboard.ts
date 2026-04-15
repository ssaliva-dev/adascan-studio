#!/usr/bin/env node
import { constants as fsConstants, createReadStream } from "node:fs";
import { promises as fs } from "node:fs";
import http from "node:http";
import path from "node:path";
import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { chromium } from "playwright";

import { buildInsights } from "./insights";
import { renderLocationCsv, renderReportHtml, writeScanArtifacts } from "./report";
import { runScan } from "./scanner";
import { highestSeverity, normalizeSeverity } from "./severity";
import type { PageScanResult, ScanOptions, ScanResultsFile, ViolationRecord } from "./types";
import { normalizeUrl } from "./url-utils";
import { formatError, parseBoolean, parsePositiveInt } from "./utils";

type JobStatus = "queued" | "running" | "completed" | "failed";

interface DashboardScanInput {
  site: string;
  sitemap?: string;
  maxPages: number;
  concurrency: number;
  timeoutMs: number;
  ignoreRobots: boolean;
  journeyScan: boolean;
  maxStatesPerPage: number;
  deterministic: boolean;
  waiversPath?: string;
}

interface JobResultSummary {
  site: string;
  pages: number;
  violations: number;
  discoveryMode: "sitemap" | "crawl";
  reportUrl: string;
  jsonUrl: string;
}

interface ScanJob {
  id: string;
  status: JobStatus;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  input: DashboardScanInput;
  result: JobResultSummary | null;
  error: string | null;
}

interface SeverityCounts {
  critical: number;
  serious: number;
  moderate: number;
  minor: number;
  unknown: number;
}

interface ReportSummary {
  domain: string;
  runId: string;
  site: string;
  startedAt: string | null;
  finishedAt: string | null;
  pages: number;
  violations: number;
  severity: SeverityCounts;
  reportUrl: string;
  jsonUrl: string;
}

interface AccessPolicy {
  plan: string;
  siteScanning: "unlimited";
  billingModel: "scanner-access";
  message: string;
}

interface AuthConfig {
  enabled: boolean;
  username: string;
  password: string;
  realm: string;
  cookieName: string;
  sessionSecret: string;
  sessionTtlSeconds: number;
}

const SITE_DISCLAIMER_TEXT =
  "Disclaimer: Automated scan results are informational only, are not legal advice, and do not guarantee ADA or WCAG compliance. Manual testing with assistive technology is required.";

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
    case ".csv":
      return "text/csv; charset=utf-8";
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
    case ".pdf":
      return "application/pdf";
    case ".txt":
      return "text/plain; charset=utf-8";
    default:
      return "application/octet-stream";
  }
}

function json(response: http.ServerResponse, statusCode: number, payload: unknown): void {
  response.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store"
  });
  response.end(JSON.stringify(payload));
}

function text(response: http.ServerResponse, statusCode: number, payload: string): void {
  response.writeHead(statusCode, { "Content-Type": "text/plain; charset=utf-8" });
  response.end(payload);
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function toIso(date = new Date()): string {
  return date.toISOString();
}

function normalizePlanName(input: string | undefined): string {
  const value = (input ?? "").trim().toLowerCase();
  if (!value) {
    return "starter";
  }
  return value;
}

function buildAuthConfig(args: Record<string, string>): AuthConfig {
  const username = (args.authUser ?? process.env.ADASCAN_AUTH_USER ?? "admin").trim() || "admin";
  const password = (args.authPass ?? process.env.ADASCAN_AUTH_PASS ?? "").trim();
  const realm = (args.authRealm ?? "ADAScan Dashboard").trim() || "ADAScan Dashboard";
  const cookieName =
    (args.authCookieName ?? process.env.ADASCAN_AUTH_COOKIE ?? "adascan_session").trim() || "adascan_session";
  const sessionHours = parsePositiveInt(
    args.authSessionHours ?? process.env.ADASCAN_AUTH_SESSION_HOURS,
    12
  );
  const sessionSecretRaw = (
    args.authSessionSecret ??
    process.env.ADASCAN_AUTH_SESSION_SECRET ??
    password ??
    "adascan-local-session-secret"
  ).trim();

  return {
    enabled: password.length > 0,
    username,
    password,
    realm,
    cookieName,
    sessionSecret: sessionSecretRaw || "adascan-local-session-secret",
    sessionTtlSeconds: Math.max(3600, sessionHours * 3600)
  };
}

function parseCookieMap(headerValue: string | undefined): Map<string, string> {
  const output = new Map<string, string>();
  if (!headerValue) {
    return output;
  }

  const segments = headerValue.split(";");
  for (const segment of segments) {
    const [rawName, ...rawValue] = segment.split("=");
    const name = rawName.trim();
    if (!name) {
      continue;
    }
    output.set(name, rawValue.join("=").trim());
  }

  return output;
}

function toHexSignature(payload: string, secret: string): string {
  return createHmac("sha256", secret).update(payload).digest("hex");
}

function verifySignature(expectedHex: string, actualHex: string): boolean {
  if (expectedHex.length !== actualHex.length || expectedHex.length === 0) {
    return false;
  }

  try {
    return timingSafeEqual(Buffer.from(expectedHex, "hex"), Buffer.from(actualHex, "hex"));
  } catch {
    return false;
  }
}

function buildSessionToken(auth: AuthConfig, username: string): string {
  const payloadObj = {
    u: username,
    exp: Date.now() + auth.sessionTtlSeconds * 1000
  };
  const payload = Buffer.from(JSON.stringify(payloadObj), "utf-8").toString("base64url");
  const signature = toHexSignature(payload, auth.sessionSecret);
  return `${payload}.${signature}`;
}

function parseSessionToken(token: string, auth: AuthConfig): { username: string; expiresAt: number } | null {
  const separator = token.lastIndexOf(".");
  if (separator <= 0) {
    return null;
  }

  const payload = token.slice(0, separator);
  const signature = token.slice(separator + 1);
  const expected = toHexSignature(payload, auth.sessionSecret);
  if (!verifySignature(expected, signature)) {
    return null;
  }

  try {
    const decoded = Buffer.from(payload, "base64url").toString("utf-8");
    const parsed = JSON.parse(decoded) as { u?: unknown; exp?: unknown };
    if (typeof parsed.u !== "string" || typeof parsed.exp !== "number") {
      return null;
    }
    if (!Number.isFinite(parsed.exp) || parsed.exp <= Date.now()) {
      return null;
    }

    return {
      username: parsed.u,
      expiresAt: parsed.exp
    };
  } catch {
    return null;
  }
}

function getSessionUsername(request: http.IncomingMessage, auth: AuthConfig): string | null {
  if (!auth.enabled) {
    return auth.username;
  }

  const cookies = parseCookieMap(request.headers.cookie);
  const token = cookies.get(auth.cookieName);
  if (!token) {
    return null;
  }

  const parsed = parseSessionToken(token, auth);
  if (!parsed) {
    return null;
  }

  return parsed.username;
}

function isAuthenticated(request: http.IncomingMessage, auth: AuthConfig): boolean {
  if (!auth.enabled) {
    return true;
  }

  return getSessionUsername(request, auth) !== null;
}

function setSessionCookie(response: http.ServerResponse, auth: AuthConfig, token: string): void {
  response.setHeader(
    "Set-Cookie",
    `${auth.cookieName}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${auth.sessionTtlSeconds}`
  );
}

function clearSessionCookie(response: http.ServerResponse, auth: AuthConfig): void {
  response.setHeader("Set-Cookie", `${auth.cookieName}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`);
}

function redirect(response: http.ServerResponse, location: string, statusCode = 302): void {
  response.writeHead(statusCode, {
    Location: location,
    "Cache-Control": "no-store"
  });
  response.end();
}

function shouldReturnJsonForUnauthorized(request: http.IncomingMessage, pathname: string): boolean {
  if (pathname.startsWith("/api/")) {
    return true;
  }

  const accept = request.headers.accept ?? "";
  return accept.includes("application/json");
}

function isPublicReportRoute(method: string, pathname: string): boolean {
  return method === "GET" && (pathname === "/reports" || pathname.startsWith("/reports/"));
}

async function isReportsDirReady(reportsDir: string): Promise<boolean> {
  try {
    await fs.access(reportsDir, fsConstants.R_OK | fsConstants.W_OK);
    return true;
  } catch {
    return false;
  }
}

async function appendAuditEvent(auditLogPath: string, event: string, payload: Record<string, unknown>): Promise<void> {
  const line = JSON.stringify({
    at: toIso(),
    event,
    ...payload
  });
  await fs.appendFile(auditLogPath, `${line}\n`, "utf-8");
}

function safeResolve(baseDir: string, requestPath: string): string | null {
  const cleaned = requestPath.replace(/^\/+/, "");
  const resolved = path.resolve(baseDir, cleaned);
  const relative = path.relative(baseDir, resolved);

  if (relative.startsWith("..") || path.isAbsolute(relative)) {
    return null;
  }

  return resolved;
}

function reportPathToUrl(reportsDir: string, filePath: string): string {
  const relative = path.relative(reportsDir, filePath);
  const segments = relative
    .split(path.sep)
    .filter((segment) => segment.length > 0)
    .map((segment) => encodeURIComponent(segment));

  return `/reports/${segments.join("/")}`;
}

async function readJsonBody(request: http.IncomingMessage, limitBytes = 1024 * 1024): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;

  for await (const rawChunk of request) {
    const chunk = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk);
    size += chunk.length;
    if (size > limitBytes) {
      throw new Error("Request body too large");
    }
    chunks.push(chunk);
  }

  if (chunks.length === 0) {
    return {};
  }

  const textBody = Buffer.concat(chunks).toString("utf-8");
  return JSON.parse(textBody);
}

async function readFormBody(
  request: http.IncomingMessage,
  limitBytes = 256 * 1024
): Promise<Record<string, string>> {
  const chunks: Buffer[] = [];
  let size = 0;

  for await (const rawChunk of request) {
    const chunk = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk);
    size += chunk.length;
    if (size > limitBytes) {
      throw new Error("Request body too large");
    }
    chunks.push(chunk);
  }

  const body = Buffer.concat(chunks).toString("utf-8");
  const params = new URLSearchParams(body);
  const output: Record<string, string> = {};
  for (const [key, value] of params.entries()) {
    output[key] = value;
  }
  return output;
}

function toSeverityCounts(violations: ViolationRecord[]): SeverityCounts {
  const counts: SeverityCounts = {
    critical: 0,
    serious: 0,
    moderate: 0,
    minor: 0,
    unknown: 0
  };

  for (const violation of violations) {
    const impact = normalizeSeverity(violation.impact);
    if (impact === "critical" || impact === "serious" || impact === "moderate" || impact === "minor") {
      counts[impact] += 1;
      continue;
    }

    counts.unknown += 1;
  }

  return counts;
}

function toDashboardInput(body: unknown): DashboardScanInput {
  if (!body || typeof body !== "object") {
    throw new Error("Invalid request body");
  }

  const record = body as Record<string, unknown>;
  const rawSite = typeof record.site === "string" ? record.site.trim() : "";
  if (!rawSite) {
    throw new Error("Missing required field: site");
  }

  const rawSitemap = typeof record.sitemap === "string" ? record.sitemap.trim() : "";
  const maxPages = parsePositiveInt(typeof record.maxPages === "string" ? record.maxPages : undefined, 50);
  const concurrency = parsePositiveInt(
    typeof record.concurrency === "string" ? record.concurrency : undefined,
    3
  );
  const timeoutMs = parsePositiveInt(typeof record.timeoutMs === "string" ? record.timeoutMs : undefined, 30000);
  const ignoreRobots = parseBoolean(
    typeof record.ignoreRobots === "string" ? record.ignoreRobots : undefined,
    false
  );
  const journeyScan = parseBoolean(
    typeof record.journeyScan === "string" ? record.journeyScan : undefined,
    true
  );
  const maxStatesPerPage = parsePositiveInt(
    typeof record.maxStatesPerPage === "string" ? record.maxStatesPerPage : undefined,
    3
  );
  const deterministic = parseBoolean(
    typeof record.deterministic === "string" ? record.deterministic : undefined,
    true
  );

  const numericMaxPages =
    typeof record.maxPages === "number" && Number.isFinite(record.maxPages)
      ? Math.max(1, Math.floor(record.maxPages))
      : maxPages;
  const numericConcurrency =
    typeof record.concurrency === "number" && Number.isFinite(record.concurrency)
      ? Math.max(1, Math.floor(record.concurrency))
      : concurrency;
  const numericTimeout =
    typeof record.timeoutMs === "number" && Number.isFinite(record.timeoutMs)
      ? Math.max(1000, Math.floor(record.timeoutMs))
      : timeoutMs;
  const boolIgnoreRobots = typeof record.ignoreRobots === "boolean" ? record.ignoreRobots : ignoreRobots;
  const boolJourneyScan = typeof record.journeyScan === "boolean" ? record.journeyScan : journeyScan;
  const numericMaxStatesPerPage =
    typeof record.maxStatesPerPage === "number" && Number.isFinite(record.maxStatesPerPage)
      ? Math.max(1, Math.floor(record.maxStatesPerPage))
      : maxStatesPerPage;
  const boolDeterministic = typeof record.deterministic === "boolean" ? record.deterministic : deterministic;
  const waiversPath = typeof record.waiversPath === "string" && record.waiversPath.trim().length > 0
    ? record.waiversPath.trim()
    : undefined;

  return {
    site: rawSite,
    sitemap: rawSitemap || undefined,
    maxPages: numericMaxPages,
    concurrency: numericConcurrency,
    timeoutMs: numericTimeout,
    ignoreRobots: boolIgnoreRobots,
    journeyScan: boolJourneyScan,
    maxStatesPerPage: numericMaxStatesPerPage,
    deterministic: boolDeterministic,
    waiversPath
  };
}

function asScanOptions(input: DashboardScanInput, reportsDir: string): ScanOptions {
  return {
    site: input.site,
    sitemap: input.sitemap,
    maxPages: input.maxPages,
    concurrency: input.concurrency,
    timeoutMs: input.timeoutMs,
    outDir: reportsDir,
    ignoreRobots: input.ignoreRobots,
    journeyScan: input.journeyScan,
    maxStatesPerPage: input.maxStatesPerPage,
    deterministic: input.deterministic,
    waiversPath: input.waiversPath
  };
}

function loginHtml(auth: AuthConfig, hasError: boolean): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sign In | Accessibility Scan Center</title>
  <style>
    :root {
      --ink: #0f172a;
      --muted: #475569;
      --line: #d6e0ea;
      --card: #ffffff;
      --primary: #1b75bc;
      --primary-hover: #155f99;
      --brand-mid: #2c8ed1;
      --brand-deep: #0f4f81;
      --focus: #0b74da;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      color: var(--ink);
      font-family: "Segoe UI Variable Text", "SF Pro Text", "Avenir Next", "Nunito Sans", ui-sans-serif, sans-serif;
      background:
        radial-gradient(circle at 10% 0%, #d4e8f8 0%, transparent 34%),
        radial-gradient(circle at 95% 0%, #e7f1f9 0%, transparent 30%),
        linear-gradient(180deg, #f8fbff 0%, #eef3f8 100%);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 22px;
    }
    .login-card {
      width: min(460px, 100%);
      border-radius: 20px;
      border: 1px solid var(--line);
      background: var(--card);
      box-shadow: 0 18px 36px rgba(15, 23, 42, 0.14);
      overflow: hidden;
    }
    .login-hero {
      padding: 18px 18px 16px;
      background: linear-gradient(135deg, var(--primary) 0%, var(--brand-mid) 50%, var(--brand-deep) 100%);
      color: #f8fcff;
    }
    .login-logo {
      display: block;
      height: 34px;
      width: auto;
      object-fit: contain;
      margin-bottom: 10px;
    }
    .login-hero h1 {
      margin: 0;
      font-size: 1.2rem;
      letter-spacing: 0.01em;
    }
    .login-hero p {
      margin: 4px 0 0;
      opacity: 0.94;
      font-size: 0.9rem;
    }
    .login-body {
      padding: 18px;
    }
    form {
      display: grid;
      gap: 10px;
    }
    label {
      display: block;
      font-size: 0.8rem;
      font-weight: 700;
      color: var(--muted);
      margin-bottom: 6px;
    }
    input {
      width: 100%;
      border: 1px solid var(--line);
      border-radius: 12px;
      padding: 10px 12px;
      font: inherit;
      background: #f9fcff;
      color: var(--ink);
    }
    input:focus {
      border-color: #9cc6ec;
      outline: 2px solid rgba(11, 116, 218, 0.15);
      outline-offset: 1px;
    }
    button {
      border: 1px solid transparent;
      border-radius: 12px;
      padding: 10px 14px;
      font: inherit;
      font-weight: 700;
      color: #fff;
      background: linear-gradient(120deg, var(--primary), var(--brand-mid));
      cursor: pointer;
      transition: transform 0.14s ease, background 0.14s ease;
      margin-top: 4px;
    }
    button:hover {
      transform: translateY(-1px);
      background: linear-gradient(120deg, var(--primary-hover), #1f79be);
    }
    button:focus-visible {
      outline: 2px solid var(--focus);
      outline-offset: 2px;
    }
    .error {
      margin: 0 0 10px;
      border: 1px solid #f0c2c2;
      border-radius: 10px;
      background: #fff2f2;
      color: #b42318;
      padding: 9px 10px;
      font-size: 0.85rem;
      font-weight: 600;
    }
    .hint {
      margin: 10px 0 0;
      color: #35516d;
      font-size: 0.78rem;
    }
  </style>
</head>
<body>
  <main class="login-card" aria-label="Sign in">
    <section class="login-hero">
      <img class="login-logo" src="/public/allyra-logo-white.png" alt="Allyra logo">
      <h1>Accessibility Scan Center</h1>
      <p>Sign in to manage scans and reports.</p>
    </section>
    <section class="login-body">
      ${hasError ? '<p class="error">Invalid username or password.</p>' : ""}
      <form method="post" action="/login" autocomplete="on">
        <div>
          <label for="username">Username</label>
          <input id="username" name="username" required autocomplete="username" value="${escapeHtml(auth.username)}">
        </div>
        <div>
          <label for="password">Password</label>
          <input id="password" name="password" type="password" required autocomplete="current-password">
        </div>
        <button type="submit">Sign In</button>
      </form>
      <p class="hint">${escapeHtml(SITE_DISCLAIMER_TEXT)}</p>
    </section>
  </main>
</body>
</html>`;
}

function dashboardHtml(authEnabled: boolean): string {
  const footerYear = new Date().getFullYear();
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Accessibility Scan Center</title>
  <style>
    :root {
      --ink: #0f172a;
      --muted: #475569;
      --line: #d6e0ea;
      --line-soft: #e6edf4;
      --paper: #eef3f8;
      --card: #ffffff;
      --card-soft: #f8fbff;
      --primary: #1b75bc;
      --primary-hover: #155f99;
      --primary-soft: #e7f1f9;
      --brand-mid: #2c8ed1;
      --brand-deep: #0f4f81;
      --warn: #ef6c00;
      --danger: #d32f2f;
      --ok: #2e7d32;
      --queued: #3559c7;
      --focus: #0b74da;
      --elev-1: 0 1px 2px rgba(15, 23, 42, 0.06), 0 12px 28px rgba(15, 23, 42, 0.06);
      --elev-2: 0 2px 8px rgba(15, 23, 42, 0.08), 0 20px 40px rgba(15, 23, 42, 0.08);
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      color: var(--ink);
      font-family: "Segoe UI Variable Text", "SF Pro Text", "Avenir Next", "Nunito Sans", ui-sans-serif, sans-serif;
      background:
        radial-gradient(circle at 10% 0%, #d4e8f8 0%, transparent 35%),
        radial-gradient(circle at 95% 0%, #e7f1f9 0%, transparent 32%),
        linear-gradient(180deg, #f8fbff 0%, var(--paper) 100%);
      min-height: 100vh;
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
      max-width: 1180px;
      margin: 0 auto;
      padding: 10px 18px;
      display: grid;
      grid-template-columns: auto 1fr;
      gap: 14px;
      align-items: center;
    }
    .brand {
      display: inline-flex;
      align-items: center;
      gap: 10px;
      color: var(--ink);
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
    .nav-right {
      display: inline-flex;
      align-items: center;
      gap: 10px;
    }
    .nav-right {
      justify-content: flex-end;
    }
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
      appearance: none;
      cursor: pointer;
      padding: 0;
      font: inherit;
      transition: transform 0.15s ease, background 0.15s ease, border-color 0.15s ease;
    }
    button.icon-link {
      cursor: pointer;
      font: inherit;
    }
    .icon-link:hover {
      transform: translateY(-1px);
      background: #e8f2ff;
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
    .icon-link.notify {
      position: relative;
    }
    .icon-link.notify::after {
      content: "";
      position: absolute;
      top: 7px;
      right: 7px;
      width: 8px;
      height: 8px;
      border-radius: 999px;
      background: #e53935;
      border: 1.5px solid #fff;
      box-shadow: 0 0 0 1px rgba(229, 57, 53, 0.2);
    }
    .profile-link {
      overflow: hidden;
      border-color: #c8dcf0;
      background: #fff;
    }
    .profile-avatar {
      width: 100%;
      height: 100%;
      display: block;
      object-fit: cover;
    }
    .logout-form {
      margin: 0;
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
    main {
      max-width: 1180px;
      margin: 0 auto;
      padding: 24px 16px 48px;
    }
    .hero {
      background: linear-gradient(135deg, var(--primary) 0%, var(--brand-mid) 50%, var(--brand-deep) 100%);
      color: #f8fcff;
      border-radius: 20px;
      padding: 22px;
      margin-bottom: 16px;
      box-shadow: var(--elev-2);
    }
    .hero h1 {
      margin: 0 0 4px;
      font-size: clamp(1.35rem, 2.4vw, 1.9rem);
      letter-spacing: 0.02em;
    }
    .hero p {
      margin: 0;
      font-size: 0.95rem;
      opacity: 0.95;
    }
    .quick-tools {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 10px;
    }
    .quick-title {
      display: flex;
      align-items: baseline;
      gap: 10px;
      flex-wrap: wrap;
      margin-bottom: 4px;
    }
    .quick-heading {
      margin: 0;
      font-size: 1.06rem;
      color: #14314d;
    }
    .plan-pill {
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
    .plan-line {
      margin-top: 4px;
    }
    .quick-subtitle {
      margin: 0;
    }
    .latest-finished-inline {
      display: inline;
      margin-left: 8px;
      padding: 0;
      border: 0;
      border-radius: 0;
      background: transparent;
      color: inherit;
      font-size: inherit;
      font-weight: inherit;
      vertical-align: baseline;
    }
    .latest-site-inline {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.85rem;
      color: #0d3a66;
      background: #fff;
      border: 1px solid #c8dcf0;
      border-radius: 999px;
      padding: 4px 10px;
      max-width: 100%;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .change-site-btn {
      width: 30px;
      height: 30px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      border-radius: 999px;
      border: 1px solid #c8dcf0;
      background: #fff;
      color: #1b4f7a;
      cursor: pointer;
      padding: 0;
      margin-left: 6px;
      vertical-align: middle;
      transition: background 0.14s ease, border-color 0.14s ease, transform 0.14s ease;
    }
    .change-site-btn:hover {
      background: #f0f7ff;
      border-color: #9cc6ec;
      transform: translateY(-1px);
    }
    .change-site-btn:focus-visible {
      outline: 2px solid var(--focus);
      outline-offset: 2px;
    }
    .change-site-btn svg {
      width: 14px;
      height: 14px;
      fill: none;
      stroke: currentColor;
      stroke-width: 1.9;
      stroke-linecap: round;
      stroke-linejoin: round;
    }
    .actions-inline {
      display: inline-flex;
      gap: 8px;
      align-items: center;
      flex-wrap: wrap;
    }
    .open-scan-btn {
      border: 1px solid transparent;
      border-radius: 12px;
      padding: 9px 14px;
      font: inherit;
      font-weight: 700;
      color: #fff;
      background: linear-gradient(120deg, var(--primary), var(--brand-mid));
      cursor: pointer;
      min-width: 120px;
      box-shadow: 0 10px 20px rgba(27, 117, 188, 0.24);
      transition: transform 0.14s ease, box-shadow 0.14s ease, background 0.14s ease;
    }
    .open-scan-btn:hover {
      transform: translateY(-1px);
      background: linear-gradient(120deg, var(--primary-hover), #1f79be);
      box-shadow: 0 14px 24px rgba(27, 117, 188, 0.28);
    }
    .open-scan-btn:focus-visible {
      outline: 2px solid var(--focus);
      outline-offset: 2px;
    }
    .open-scan-btn.secondary {
      background: #fff;
      border: 1px solid var(--line);
      color: var(--ink);
      box-shadow: none;
    }
    .latest-cards {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 12px;
      margin-bottom: 10px;
    }
    .stat-card {
      border: 1px solid #d8e4ee;
      border-radius: 14px;
      padding: 12px;
      background: var(--card-soft);
      box-shadow: var(--elev-1);
    }
    .stat-label {
      margin: 0 0 6px;
      font-size: 0.71rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--muted);
    }
    .stat-value {
      margin: 0;
      font-size: 1.34rem;
      font-weight: 800;
      color: #163555;
      line-height: 1.2;
      word-break: break-word;
    }
    .stat-card.pages-card { border-color: #bfd8ee; }
    .stat-card.violations-card { border-color: #f0d6bd; }
    .stat-card.critical-card { border-color: #efc5c5; }
    .stat-card.serious-card { border-color: #e9d4bf; }
    .stat-card.pages-card .stat-value,
    .stat-card.violations-card .stat-value,
    .stat-card.critical-card .stat-value,
    .stat-card.serious-card .stat-value {
      font-size: 1.96rem;
      line-height: 1.05;
      letter-spacing: 0.01em;
    }
    .stat-card.pages-card .stat-value { color: #1b75bc; }
    .stat-card.violations-card .stat-value { color: #ef6c00; }
    .stat-card.critical-card .stat-value { color: #d32f2f; }
    .stat-card.serious-card .stat-value { color: #b45309; }
    .snapshot-strip {
      margin-bottom: 12px;
      padding: 2px 2px 6px;
    }
    .panel {
      background: var(--card);
      border: 1px solid var(--line-soft);
      border-radius: 20px;
      padding: 18px;
      margin-bottom: 14px;
      box-shadow: var(--elev-1);
    }
    h2 {
      margin: 0 0 12px;
      font-size: 1.08rem;
      color: #112641;
      letter-spacing: 0.01em;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 12px;
    }
    .grid .wide {
      grid-column: span 3;
    }
    label {
      display: block;
      font-size: 0.8rem;
      font-weight: 600;
      color: var(--muted);
      margin-bottom: 6px;
    }
    .scan-form input, .scan-form button {
      width: 100%;
      border: 1px solid var(--line);
      border-radius: 12px;
      padding: 10px 12px;
      font: inherit;
      background: #f9fcff;
      color: var(--ink);
    }
    .scan-form input:focus {
      border-color: #9cc6ec;
      outline: 2px solid rgba(11, 116, 218, 0.15);
      outline-offset: 1px;
    }
    .scan-form input[type="checkbox"] {
      width: 16px;
      height: 16px;
      margin: 0 8px 0 0;
      vertical-align: middle;
      accent-color: var(--primary);
    }
    .checkbox-row {
      display: flex;
      align-items: center;
      padding-top: 6px;
      color: var(--muted);
      font-size: 0.9rem;
    }
    .checkbox-label {
      margin: 0;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      color: #244567;
      font-weight: 600;
    }
    .actions {
      display: flex;
      gap: 8px;
      align-items: center;
      padding-top: 6px;
    }
    .actions button {
      width: auto;
      min-width: 140px;
      cursor: pointer;
      border: 1px solid transparent;
      background: linear-gradient(120deg, var(--primary), var(--brand-mid));
      color: #fff;
      font-weight: 700;
      box-shadow: 0 10px 20px rgba(27, 117, 188, 0.24);
    }
    .actions button.secondary {
      background: #fff;
      border: 1px solid var(--line);
      color: var(--ink);
      box-shadow: none;
    }
    .modal-backdrop {
      position: fixed;
      inset: 0;
      z-index: 100;
      display: flex;
      align-items: center;
      justify-content: center;
      background: radial-gradient(circle at 30% 20%, rgba(15, 98, 254, 0.22), rgba(2, 6, 23, 0.65));
      padding: 16px;
      opacity: 0;
      visibility: hidden;
      pointer-events: none;
      transition: opacity 220ms ease;
    }
    .modal-backdrop.open {
      opacity: 1;
      visibility: visible;
      pointer-events: auto;
    }
    .modal-card {
      width: min(760px, 100%);
      max-height: calc(100vh - 32px);
      overflow: auto;
      border-radius: 20px;
      border: 1px solid var(--line);
      background: #fff;
      box-shadow: 0 28px 56px rgba(17, 23, 58, 0.3);
      padding: 18px;
      transform: scale(0.92) translateY(12px);
      transform-origin: center center;
      opacity: 0;
      transition:
        transform 260ms cubic-bezier(0.2, 0.9, 0.25, 1),
        opacity 220ms ease;
    }
    .modal-backdrop.open .modal-card {
      transform: scale(1) translateY(0);
      opacity: 1;
    }
    @media (prefers-reduced-motion: reduce) {
      .modal-backdrop,
      .modal-card {
        transition: none;
      }
    }
    .modal-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 12px;
    }
    .modal-head h2 {
      margin: 0;
    }
    .modal-close {
      border: 1px solid var(--line);
      width: 36px;
      height: 36px;
      border-radius: 12px;
      background: #f4f9ff;
      font-size: 1.2rem;
      line-height: 1;
      cursor: pointer;
      color: var(--ink);
    }
    .hint {
      margin-top: 8px;
      font-size: 0.82rem;
      color: var(--muted);
    }
    .status-msg {
      margin-top: 8px;
      font-size: 0.9rem;
      color: var(--ink);
    }
    .modal-access-note {
      margin-top: 10px;
      font-size: 0.78rem;
      color: #35516d;
      padding: 8px 10px;
      border: 1px solid #d8e4ee;
      border-radius: 10px;
      background: #f8fbff;
    }
    .error-text {
      color: #b42318;
      font-weight: 600;
    }
    table {
      width: 100%;
      border-collapse: separate;
      border-spacing: 0;
      font-size: 0.9rem;
      border: 1px solid var(--line-soft);
      border-radius: 14px;
      overflow: hidden;
      background: #fff;
    }
    th, td {
      border-bottom: 1px solid var(--line-soft);
      text-align: left;
      padding: 9px 8px;
      vertical-align: top;
    }
    th {
      color: var(--muted);
      font-size: 0.72rem;
      text-transform: uppercase;
      letter-spacing: 0.07em;
      background: #f5f9ff;
    }
    tbody tr:hover {
      background: #f8fbff;
    }
    .pill {
      display: inline-block;
      border-radius: 999px;
      padding: 3px 9px;
      font-size: 0.69rem;
      font-weight: 800;
      color: #fff;
      text-transform: uppercase;
      letter-spacing: 0.07em;
    }
    .pill.queued { background: var(--queued); }
    .pill.running { background: var(--warn); }
    .pill.completed { background: var(--ok); }
    .pill.failed { background: var(--danger); }
    code {
      background: #e8f2fd;
      border: 1px solid #c8dcf0;
      border-radius: 8px;
      padding: 2px 6px;
      font-size: 0.8rem;
      word-break: break-all;
    }
    a {
      color: #0f62b5;
      font-weight: 600;
      text-decoration: none;
    }
    a:hover { text-decoration: underline; }
    .file-links {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      vertical-align: middle;
    }
    .file-link-icon {
      width: 30px;
      height: 30px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      border-radius: 10px;
      border: 1px solid var(--line);
      background: var(--card-soft);
      color: #1b4f7a;
      text-decoration: none;
      transition: transform 0.12s ease, border-color 0.12s ease, background 0.12s ease;
    }
    .file-link-icon:hover {
      transform: translateY(-1px);
      border-color: #9cc6ec;
      background: var(--primary-soft);
      text-decoration: none;
    }
    .file-link-icon:focus-visible {
      outline: 2px solid var(--focus);
      outline-offset: 2px;
    }
    .file-link-icon svg {
      width: 15px;
      height: 15px;
      fill: none;
      stroke: currentColor;
      stroke-width: 1.9;
      stroke-linecap: round;
      stroke-linejoin: round;
    }
    .severity-icons {
      display: inline-flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 6px;
    }
    .sev-chip {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      padding: 2px 7px;
      border-radius: 999px;
      border: 1px solid var(--line);
      font-size: 0.72rem;
      font-weight: 700;
      line-height: 1;
      background: #fff;
      color: #334155;
      white-space: nowrap;
    }
    .sev-chip svg {
      width: 12px;
      height: 12px;
      fill: none;
      stroke: currentColor;
      stroke-width: 1.8;
      stroke-linecap: round;
      stroke-linejoin: round;
    }
    .sev-chip.critical {
      color: #d32f2f;
      background: #ffe9e9;
      border-color: #efb6b6;
    }
    .sev-chip.serious {
      color: #b45309;
      background: #fff1e6;
      border-color: #f0c7a9;
    }
    .sev-chip.moderate {
      color: #2e7d32;
      background: #e9f7ea;
      border-color: #b6ddb8;
    }
    .sev-chip.minor {
      color: #1b75bc;
      background: #e7f1f9;
      border-color: #bdd8ee;
    }
    .sev-chip.unknown {
      color: #64748b;
      background: #f1f5f9;
      border-color: #d7dee7;
    }
    .mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.82rem;
    }
    .jobs-table {
      border: 0;
      background: transparent;
      border-spacing: 0 10px;
      border-collapse: separate;
    }
    .jobs-table thead th {
      background: transparent;
      border-bottom: 0;
      padding-top: 0;
      padding-bottom: 0;
      color: #60758b;
    }
    .jobs-table tbody tr:hover {
      background: transparent;
    }
    .jobs-table tbody td {
      background: #fff;
      border-top: 1px solid var(--line-soft);
      border-bottom: 1px solid var(--line-soft);
      padding: 11px 10px;
    }
    .jobs-table tbody td:first-child {
      border-left: 1px solid var(--line-soft);
      border-radius: 12px 0 0 12px;
    }
    .jobs-table tbody td:last-child {
      border-right: 1px solid var(--line-soft);
      border-radius: 0 12px 12px 0;
    }
    .jobs-table tbody tr:hover td {
      background: #f8fbff;
      border-color: #d6e5f4;
    }
    .job-site {
      display: inline-block;
      max-width: 320px;
      padding: 4px 10px;
      border-radius: 999px;
      border: 1px solid #c8dcf0;
      background: #fff;
      color: #0d3a66;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.8rem;
      line-height: 1.35;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .job-site-wrap {
      display: inline-flex;
      flex-direction: column;
      gap: 6px;
      max-width: 100%;
    }
    .job-site-stats {
      display: inline-flex;
      align-items: center;
      border-radius: 999px;
      border: 1px solid #d7e3ef;
      background: #f8fbff;
      color: #35516d;
      padding: 3px 8px;
      font-size: 0.74rem;
      font-weight: 700;
      width: fit-content;
    }
    .job-options {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }
    .job-chip {
      display: inline-flex;
      align-items: center;
      border-radius: 999px;
      border: 1px solid #d7e3ef;
      background: #f8fbff;
      color: #35516d;
      font-size: 0.72rem;
      font-weight: 700;
      letter-spacing: 0.02em;
      padding: 3px 8px;
      white-space: nowrap;
    }
    .job-result {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
      font-weight: 700;
      color: #244567;
    }
    .job-progress {
      color: #244567;
      font-weight: 700;
      font-size: 0.82rem;
    }
    .job-empty {
      color: #64748b;
      font-size: 0.82rem;
      font-weight: 600;
    }
    .site-footer {
      margin-top: 10px;
      width: 100%;
      border-top: 1px solid rgba(255, 255, 255, 0.24);
      background: linear-gradient(135deg, #0f4f81 0%, #1b75bc 45%, #2c8ed1 100%);
      color: #f8fcff;
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.12);
    }
    .site-footer-inner {
      width: 100%;
      padding: 16px 22px;
      display: flex;
      flex-wrap: wrap;
      align-items: flex-start;
      justify-content: space-between;
      gap: 12px 18px;
    }
    .site-footer-brand {
      display: inline-flex;
      align-items: center;
      gap: 10px;
      min-width: 260px;
      padding: 13px 0 8px;
    }
    .site-footer-logo {
      height: 26px;
      width: auto;
      display: block;
      object-fit: contain;
      flex: 0 0 auto;
    }
    .site-footer-title {
      margin: 0;
      color: #f8fcff;
      font-size: 0.9rem;
      font-weight: 700;
      letter-spacing: 0.02em;
    }
    .site-footer-meta {
      margin: 2px 0 0;
      color: rgba(248, 252, 255, 0.86);
      font-size: 0.75rem;
      line-height: 1.35;
    }
    .site-disclaimer {
      margin: 0;
      border: 1px solid rgba(255, 255, 255, 0.24);
      border-radius: 12px;
      background: rgba(11, 35, 63, 0.34);
      color: #f3f8ff;
      padding: 10px 12px;
      font-size: 0.77rem;
      line-height: 1.45;
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.08);
      max-width: 760px;
      flex: 1 1 420px;
    }
    @media (max-width: 960px) {
      .latest-cards { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .grid .wide { grid-column: span 2; }
    }
    @media (max-width: 640px) {
      .top-nav-inner {
        grid-template-columns: auto auto;
        gap: 8px;
      }
      .latest-cards { grid-template-columns: 1fr; }
      .grid { grid-template-columns: 1fr; }
      .grid .wide { grid-column: span 1; }
      .actions { flex-wrap: wrap; }
      .site-footer {
        margin-top: 0;
      }
      .site-footer-inner {
        padding: 14px 14px 16px;
      }
      .site-disclaimer {
        flex-basis: 100%;
      }
    }
  </style>
</head>
<body>
  <header class="top-nav">
    <div class="top-nav-inner">
      <a class="brand" href="/" aria-label="Home">
        <img class="brand-logo" src="/public/allyra-logo.png" alt="Allyra logo">
      </a>
      <div class="nav-right">
        <button class="icon-link ghost" type="button" title="Settings" aria-label="Settings">
          <svg class="icon" viewBox="0 0 24 24"><path d="M12 15a3 3 0 1 0 0-6a3 3 0 0 0 0 6Z"/><path d="M19.4 15a1.7 1.7 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.7 1.7 0 0 0-1.82-.33a1.7 1.7 0 0 0-1 1.54V21a2 2 0 0 1-4 0v-.09a1.7 1.7 0 0 0-1-1.54a1.7 1.7 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.7 1.7 0 0 0 .33-1.82a1.7 1.7 0 0 0-1.54-1H3a2 2 0 0 1 0-4h.09a1.7 1.7 0 0 0 1.54-1a1.7 1.7 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.7 1.7 0 0 0 1.82.33h.1a1.7 1.7 0 0 0 1-1.54V3a2 2 0 0 1 4 0v.09a1.7 1.7 0 0 0 1 1.54h.1a1.7 1.7 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.7 1.7 0 0 0-.33 1.82v.1a1.7 1.7 0 0 0 1.54 1H21a2 2 0 0 1 0 4h-.09a1.7 1.7 0 0 0-1.54 1z"/></svg>
        </button>
        <button class="icon-link ghost notify" type="button" title="Notifications" aria-label="Notifications">
          <svg class="icon" viewBox="0 0 24 24"><path d="M15 17H5.8a1.8 1.8 0 0 1-1.5-2.8l.5-.7a3.9 3.9 0 0 0 .7-2.2v-1.1a6.5 6.5 0 0 1 13 0v1.1a3.9 3.9 0 0 0 .7 2.2l.5.7A1.8 1.8 0 0 1 18.2 17H15"/><path d="M9.5 20a2.5 2.5 0 0 0 5 0"/></svg>
        </button>
        <button class="icon-link ghost profile-link" type="button" title="Profile" aria-label="Profile">
          <img class="profile-avatar" src="/public/profile-avatar.svg" alt="Profile image">
        </button>
        ${
          authEnabled
            ? `<form class="logout-form" method="post" action="/logout">
          <button class="icon-link ghost" type="submit" title="Sign Out" aria-label="Sign Out">
            <svg class="icon" viewBox="0 0 24 24"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/></svg>
          </button>
        </form>`
            : ""
        }
      </div>
    </div>
  </header>
  <main>
    <section class="hero">
      <h1>Accessibility Scan Center</h1>
      <p>Queue accessibility scans, monitor progress, and open generated reports.</p>
    </section>

    <section class="snapshot-strip">
      <div class="quick-tools">
        <div>
          <div class="quick-title">
            <h2 class="quick-heading">Latest Scan Snapshot</h2>
            <span id="plan-pill" class="plan-pill">starter</span>
            <span id="latest-site-inline" class="latest-site-inline">-</span>
            <button id="change-primary-site" class="change-site-btn" type="button" title="Scan Another Site" aria-label="Scan Another Site">
              <svg viewBox="0 0 24 24"><path d="m4 20 4.5-1 9.7-9.7a2.2 2.2 0 0 0 0-3.1l-.4-.4a2.2 2.2 0 0 0-3.1 0L5 15.5z"/><path d="m13.5 6.5 4 4"/></svg>
            </button>
          </div>
          <p class="hint quick-subtitle">
            <span id="latest-scan-subtitle">No completed scans yet.</span>
            <span id="latest-finished-inline" class="latest-finished-inline">-</span>
          </p>
          <p id="plan-line" class="hint plan-line">Scan any website. Billing is for scanner access, not site count.</p>
        </div>
        <div class="actions-inline">
          <button id="open-scan-modal" type="button" class="open-scan-btn">Rescan</button>
        </div>
      </div>
      <div class="latest-cards">
        <article class="stat-card pages-card">
          <p class="stat-label">Pages</p>
          <p id="latest-pages" class="stat-value">0</p>
        </article>
        <article class="stat-card violations-card">
          <p class="stat-label">Violations</p>
          <p id="latest-violations" class="stat-value">0</p>
        </article>
        <article class="stat-card critical-card">
          <p class="stat-label">Critical</p>
          <p id="latest-critical" class="stat-value">0</p>
        </article>
        <article class="stat-card serious-card">
          <p class="stat-label">Serious</p>
          <p id="latest-serious" class="stat-value">0</p>
        </article>
      </div>
      <p class="hint">If this dashboard runs in Docker and you need to scan a host-local app, use <code>http://host.docker.internal:PORT</code>.</p>
      <p id="status-msg" class="status-msg"></p>
    </section>

    <div id="scan-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="scan-modal-title">
      <div class="modal-card">
        <div class="modal-head">
          <h2 id="scan-modal-title">Run Rescan</h2>
          <button id="close-scan-modal" class="modal-close" type="button" aria-label="Close modal">&times;</button>
        </div>
        <form id="scan-form" class="grid scan-form">
          <div class="wide">
            <label for="site">Website URL</label>
            <input id="site" name="site" required placeholder="https://example.com">
          </div>
          <div class="wide">
            <label for="sitemap">Sitemap URL (optional)</label>
            <input id="sitemap" name="sitemap" placeholder="https://example.com/sitemap.xml">
          </div>
          <div class="wide">
            <label for="waiversPath">Waivers File (optional)</label>
            <input id="waiversPath" name="waiversPath" placeholder="./waivers.json">
          </div>
          <div>
            <label for="maxPages">Max Pages</label>
            <input id="maxPages" name="maxPages" type="number" min="1" value="50">
          </div>
          <div>
            <label for="concurrency">Concurrency</label>
            <input id="concurrency" name="concurrency" type="number" min="1" value="3">
          </div>
          <div>
            <label for="timeoutMs">Timeout (ms)</label>
            <input id="timeoutMs" name="timeoutMs" type="number" min="1000" step="500" value="30000">
          </div>
          <div>
            <label for="maxStatesPerPage">Max States / Page</label>
            <input id="maxStatesPerPage" name="maxStatesPerPage" type="number" min="1" max="8" value="3">
          </div>
          <div class="wide checkbox-row">
            <label class="checkbox-label">
              <input id="ignoreRobots" name="ignoreRobots" type="checkbox">
              Ignore robots.txt
            </label>
          </div>
          <div class="wide checkbox-row">
            <label class="checkbox-label">
              <input id="journeyScan" name="journeyScan" type="checkbox" checked>
              Enable journey-state scanning
            </label>
          </div>
          <div class="wide actions">
            <button type="submit">Start Rescan</button>
            <button id="cancel-scan-modal" class="secondary" type="button">Cancel</button>
          </div>
        </form>
        <p id="modal-access-note" class="modal-access-note">Plan: starter. Unlimited site scanning enabled.</p>
      </div>
    </div>

    <section id="jobs" class="panel">
      <h2>Jobs</h2>
      <table class="jobs-table">
        <thead>
          <tr>
            <th>Status</th>
            <th>Created</th>
            <th>Site</th>
            <th>Options</th>
            <th>Result</th>
          </tr>
        </thead>
        <tbody id="jobs-body"></tbody>
      </table>
    </section>

    <section id="reports" class="panel">
      <h2>Reports</h2>
      <table>
        <thead>
          <tr>
            <th>Finished</th>
            <th>Site</th>
            <th>Pages</th>
            <th>Violations</th>
            <th>Severity</th>
            <th>Links</th>
          </tr>
        </thead>
        <tbody id="reports-body"></tbody>
      </table>
    </section>
  </main>
  <footer class="site-footer" role="contentinfo">
    <div class="site-footer-inner">
      <div class="site-footer-brand">
        <img class="site-footer-logo" src="/public/allyra-logo-white.png" alt="Allyra logo">
        <div>
          <p class="site-footer-title">Accessibility Scan Center</p>
          <p class="site-footer-meta">&copy; ${footerYear} Allyra. All rights reserved.</p>
        </div>
      </div>
      <p class="site-disclaimer">${SITE_DISCLAIMER_TEXT}</p>
    </div>
  </footer>

  <script>
    const statusMsg = document.getElementById("status-msg");
    const jobsBody = document.getElementById("jobs-body");
    const reportsBody = document.getElementById("reports-body");
    const form = document.getElementById("scan-form");
    const openScanModalBtn = document.getElementById("open-scan-modal");
    const changePrimarySiteBtn = document.getElementById("change-primary-site");
    const closeScanModalBtn = document.getElementById("close-scan-modal");
    const cancelScanModalBtn = document.getElementById("cancel-scan-modal");
    const scanModal = document.getElementById("scan-modal");
    const siteField = document.getElementById("site");
    const latestSiteInline = document.getElementById("latest-site-inline");
    const latestFinishedInline = document.getElementById("latest-finished-inline");
    const latestPages = document.getElementById("latest-pages");
    const latestViolations = document.getElementById("latest-violations");
    const latestCritical = document.getElementById("latest-critical");
    const latestSerious = document.getElementById("latest-serious");
    const latestScanSubtitle = document.getElementById("latest-scan-subtitle");
    const planPill = document.getElementById("plan-pill");
    const planLine = document.getElementById("plan-line");
    const modalAccessNote = document.getElementById("modal-access-note");

    function toLocalTime(value) {
      if (!value) return "-";
      const date = new Date(value);
      if (Number.isNaN(date.getTime())) return value;
      return date.toLocaleString();
    }

    function openScanModal() {
      scanModal.classList.add("open");
      document.body.style.overflow = "hidden";
      if (siteField) siteField.focus();
    }

    function openScanAnotherSiteModal() {
      openScanModal();
      if (siteField) {
        siteField.value = "";
      }
      if (siteField) siteField.focus();
      setStatus("Enter the website URL you want to scan.", false);
    }

    function closeScanModal() {
      scanModal.classList.remove("open");
      document.body.style.overflow = "";
    }

    function escapeHtml(input) {
      return String(input)
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#39;");
    }

    function setStatus(message, isError) {
      statusMsg.textContent = message || "";
      statusMsg.style.color = isError ? "#b42318" : "#101828";
    }

    function statusPill(status) {
      return '<span class="pill ' + status + '">' + status + '</span>';
    }

    function toPdfUrl(reportUrl) {
      if (typeof reportUrl !== "string" || reportUrl.length === 0) {
        return "";
      }

      if (reportUrl.endsWith("/report.html")) {
        return reportUrl.slice(0, -"/report.html".length) + "/report.pdf";
      }

      if (reportUrl.endsWith(".html")) {
        return reportUrl.replace(/\\.html$/i, ".pdf");
      }

      return reportUrl.replace(/\\/+$/, "") + "/report.pdf";
    }

    function toCsvUrl(reportUrl) {
      if (typeof reportUrl !== "string" || reportUrl.length === 0) {
        return "";
      }

      if (reportUrl.endsWith("/report.html")) {
        return reportUrl.slice(0, -"/report.html".length) + "/locations.csv";
      }

      if (reportUrl.endsWith(".html")) {
        return reportUrl.replace(/\\.html$/i, ".csv");
      }

      return reportUrl.replace(/\\/+$/, "") + "/locations.csv";
    }

    function fileLinks(reportUrl, jsonUrl, labelPrefix) {
      const safeReport = escapeHtml(reportUrl);
      const safeJson = escapeHtml(jsonUrl);
      const safePdf = escapeHtml(toPdfUrl(reportUrl));
      const safeCsv = escapeHtml(toCsvUrl(reportUrl));
      const base = labelPrefix ? (labelPrefix + " ") : "";
      return '<span class="file-links">' +
        '<a class="file-link-icon" href="' + safeReport + '" target="_blank" rel="noreferrer" aria-label="' + base + 'Open report" title="Open report">' +
        '<svg viewBox="0 0 24 24"><path d="M7 3h7l5 5v13H7z"/><path d="M14 3v5h5"/><path d="M9 13h8"/><path d="M9 17h6"/></svg>' +
        '</a>' +
        '<a class="file-link-icon" href="' + safePdf + '" target="_blank" rel="noreferrer" aria-label="' + base + 'Download PDF" title="Download PDF">' +
        '<svg viewBox="0 0 24 24"><path d="M12 3v11"/><path d="m8 10 4 4 4-4"/><path d="M4 20h16"/></svg>' +
        '</a>' +
        '<a class="file-link-icon" href="' + safeCsv + '" target="_blank" rel="noreferrer" aria-label="' + base + 'Download location CSV" title="Download location CSV">' +
        '<svg viewBox="0 0 24 24"><path d="M8 4h8l4 4v12H8z"/><path d="M16 4v4h4"/><path d="M11 12h6"/><path d="M11 16h6"/><path d="M8 12h.01"/><path d="M8 16h.01"/></svg>' +
        '</a>' +
        '<a class="file-link-icon" href="' + safeJson + '" target="_blank" rel="noreferrer" aria-label="' + base + 'Open JSON" title="Open JSON">' +
        '<svg viewBox="0 0 24 24"><path d="M8 4 3 12l5 8"/><path d="M16 4l5 8-5 8"/><path d="M13 4 11 20"/></svg>' +
        '</a>' +
      '</span>';
    }

    function severityIcons(severity) {
      const values = severity || {};
      const chips = [
        {
          key: "critical",
          label: "Critical",
          count: Number(values.critical) || 0,
          icon: '<svg viewBox="0 0 24 24"><path d="M12 3 2.5 20h19z"/><path d="M12 9v5"/><path d="M12 17h.01"/></svg>'
        },
        {
          key: "serious",
          label: "Serious",
          count: Number(values.serious) || 0,
          icon: '<svg viewBox="0 0 24 24"><path d="m12 3 7 4v10l-7 4-7-4V7z"/><path d="M12 8v5"/><path d="M12 16h.01"/></svg>'
        },
        {
          key: "moderate",
          label: "Moderate",
          count: Number(values.moderate) || 0,
          icon: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="m8.5 12.5 2.2 2.2 4.8-4.8"/></svg>'
        },
        {
          key: "minor",
          label: "Minor",
          count: Number(values.minor) || 0,
          icon: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 10v5"/><path d="M12 7h.01"/></svg>'
        },
        {
          key: "unknown",
          label: "Unknown",
          count: Number(values.unknown) || 0,
          icon: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M9.6 9.4a2.4 2.4 0 0 1 4.2 1.5c0 1.4-1.8 2-1.8 3.3"/><path d="M12 17h.01"/></svg>'
        }
      ];
      const visible = chips.filter((chip) => chip.count > 0);
      const output = visible.length > 0 ? visible : [chips[4]];
      return '<div class="severity-icons">' + output
        .map((chip) =>
          '<span class="sev-chip ' + chip.key + '" title="' + chip.label + ': ' + chip.count + '">' +
            chip.icon +
            '<span>' + chip.count + '</span>' +
          '</span>'
        )
        .join("") + '</div>';
    }

    async function fetchJson(url, options) {
      const response = await fetch(url, options);
      if (response.status === 401) {
        window.location.href = "/login";
        throw new Error("Unauthorized");
      }
      const body = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(body.error || ("Request failed (" + response.status + ")"));
      }
      return body;
    }

    function renderJobs(jobs) {
      if (!jobs.length) {
        jobsBody.innerHTML = '<tr><td colspan="5">No jobs yet.</td></tr>';
        return;
      }

      jobsBody.innerHTML = jobs.map((job) => {
        const optionChips = [
          'max ' + job.input.maxPages + ' pages',
          'conc ' + job.input.concurrency,
          'timeout ' + Math.round(job.input.timeoutMs / 1000) + 's',
          job.input.ignoreRobots ? 'robots off' : 'robots on',
          job.input.journeyScan ? 'journey on' : 'journey off',
          'states ' + job.input.maxStatesPerPage
        ].map((label) => '<span class="job-chip">' + escapeHtml(label) + '</span>').join('');

        let result = "-";
        let siteStats = "";
        if (job.status === "completed" && job.result) {
          siteStats =
            '<span class="job-site-stats">' +
            job.result.pages + ' pages · ' + job.result.violations + ' issues' +
            '</span>';
          result = '<div class="job-result">' +
            fileLinks(job.result.reportUrl, job.result.jsonUrl, "Job result") +
            '</div>';
        } else if (job.status === "failed") {
          result = '<span class="error-text">' + escapeHtml(job.error || "Failed") + '</span>';
        } else if (job.status === "running") {
          result = '<span class="job-progress">Running...</span>';
        } else if (job.status === "queued") {
          result = '<span class="job-empty">Queued</span>';
        }

        return '<tr>' +
          '<td>' + statusPill(job.status) + '</td>' +
          '<td>' + escapeHtml(toLocalTime(job.createdAt)) + '</td>' +
          '<td><div class="job-site-wrap"><div class="job-site">' + escapeHtml(job.input.site) + '</div>' + siteStats + '</div></td>' +
          '<td><div class="job-options">' + optionChips + '</div></td>' +
          '<td>' + result + '</td>' +
          '</tr>';
      }).join("");
    }

    function renderReports(reports) {
      if (!reports.length) {
        reportsBody.innerHTML = '<tr><td colspan="6">No reports found.</td></tr>';
        return;
      }

      reportsBody.innerHTML = reports.map((report) => {
        const severity = report.severity;

        return '<tr>' +
          '<td>' + escapeHtml(toLocalTime(report.finishedAt)) + '</td>' +
          '<td><div class="mono">' + escapeHtml(report.site) + '</div></td>' +
          '<td>' + report.pages + '</td>' +
          '<td>' + report.violations + '</td>' +
          '<td>' + severityIcons(severity) + '</td>' +
          '<td>' + fileLinks(report.reportUrl, report.jsonUrl, "Report row") + '</td>' +
          '</tr>';
      }).join("");
    }

    function renderLatestScan(reports) {
      const latest = Array.isArray(reports) && reports.length > 0 ? reports[0] : null;
      if (!latest) {
        latestScanSubtitle.textContent = "No completed scans yet.";
        latestSiteInline.textContent = "-";
        latestFinishedInline.textContent = "-";
        latestPages.textContent = "0";
        latestViolations.textContent = "0";
        latestCritical.textContent = "0";
        latestSerious.textContent = "0";
        return;
      }

      latestScanSubtitle.textContent = "Most recently generated report.";
      latestSiteInline.textContent = latest.site || "-";
      latestFinishedInline.textContent = toLocalTime(latest.finishedAt);
      latestPages.textContent = String(latest.pages || 0);
      latestViolations.textContent = String(latest.violations || 0);
      latestCritical.textContent = String((latest.severity && latest.severity.critical) || 0);
      latestSerious.textContent = String((latest.severity && latest.severity.serious) || 0);
    }

    function renderAccess(accessPayload) {
      const access = accessPayload && accessPayload.access ? accessPayload.access : accessPayload;
      const plan = access && typeof access.plan === "string" ? access.plan : "starter";
      const message =
        access && typeof access.message === "string"
          ? access.message
          : "Scan any website. Billing is for scanner access, not site count.";

      if (planPill) {
        planPill.textContent = plan;
      }
      if (planLine) {
        planLine.textContent = message;
      }
      if (modalAccessNote) {
        modalAccessNote.textContent = "Plan: " + plan + ". Unlimited site scanning enabled.";
      }
    }

    async function refresh() {
      try {
        const [jobs, reports, access] = await Promise.all([
          fetchJson('/api/scans'),
          fetchJson('/api/reports'),
          fetchJson('/api/access')
        ]);
        renderJobs(jobs.jobs || []);
        const reportItems = reports.reports || [];
        renderReports(reportItems);
        renderLatestScan(reportItems);
        renderAccess(access);
      } catch (error) {
        setStatus(error.message || String(error), true);
      }
    }

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const payload = {
        site: document.getElementById("site").value.trim(),
        sitemap: document.getElementById("sitemap").value.trim() || undefined,
        maxPages: Number(document.getElementById("maxPages").value),
        concurrency: Number(document.getElementById("concurrency").value),
        timeoutMs: Number(document.getElementById("timeoutMs").value),
        ignoreRobots: document.getElementById("ignoreRobots").checked,
        journeyScan: document.getElementById("journeyScan").checked,
        maxStatesPerPage: Number(document.getElementById("maxStatesPerPage").value),
        waiversPath: document.getElementById("waiversPath").value.trim() || undefined,
        deterministic: true
      };

      try {
        const created = await fetchJson('/api/scans', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        setStatus('Queued scan job ' + created.job.id, false);
        if (created.access) {
          renderAccess(created.access);
        }
        form.reset();
        closeScanModal();
        await refresh();
      } catch (error) {
        setStatus(error.message || String(error), true);
      }
    });

    openScanModalBtn.addEventListener("click", openScanModal);
    changePrimarySiteBtn.addEventListener("click", openScanAnotherSiteModal);
    closeScanModalBtn.addEventListener("click", closeScanModal);
    cancelScanModalBtn.addEventListener("click", closeScanModal);
    scanModal.addEventListener("click", (event) => {
      if (event.target === scanModal) {
        closeScanModal();
      }
    });
    window.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && scanModal.classList.contains("open")) {
        closeScanModal();
      }
    });

    void refresh();
    window.setInterval(() => {
      void refresh();
    }, 4000);
  </script>
</body>
</html>`;
}

async function pathExists(filePath: string): Promise<boolean> {
  try {
    await fs.access(filePath);
    return true;
  } catch {
    return false;
  }
}

const PDF_RENDER_TIMEOUT_MS = parsePositiveInt(process.env.ADASCAN_PDF_TIMEOUT_MS, 180000);
const pdfGenerationInFlight = new Map<string, Promise<void>>();

function toLoopbackHost(host: string): string {
  return host === "0.0.0.0" ? "127.0.0.1" : host;
}

async function newestMtimeMs(paths: string[]): Promise<number> {
  let newest = 0;
  for (const filePath of paths) {
    try {
      const stats = await fs.stat(filePath);
      if (stats.isFile()) {
        newest = Math.max(newest, stats.mtimeMs);
      }
    } catch {
      // Ignore missing files while computing freshness.
    }
  }

  return newest;
}

async function renderPdfFromReportUrl(reportUrl: string, outputPath: string): Promise<void> {
  const browser = await chromium.launch({ headless: true });
  try {
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const page = await context.newPage();

    const response = await page.goto(reportUrl, {
      waitUntil: "domcontentloaded",
      timeout: PDF_RENDER_TIMEOUT_MS
    });
    await page.waitForLoadState("networkidle", { timeout: 15000 }).catch(() => {});

    if (response && response.status() >= 400) {
      throw new Error(`Report URL returned HTTP ${response.status()} during PDF render`);
    }

    const pageTitle = await page.title().catch(() => "");
    if (pageTitle.trim().toLowerCase() === "sign in | accessibility scan center") {
      throw new Error("PDF render resolved to login page instead of report page");
    }

    await page.emulateMedia({ media: "print" });
    await page.evaluate(async () => {
      const doc = globalThis.document as { fonts?: { ready?: Promise<unknown> } } | undefined;
      if (doc?.fonts?.ready) {
        await doc.fonts.ready;
      }
    });

    await page.pdf({
      path: outputPath,
      preferCSSPageSize: true,
      format: "A4",
      printBackground: true,
      tagged: false,
      margin: {
        top: "12mm",
        right: "10mm",
        bottom: "12mm",
        left: "10mm"
      }
    });

    await context.close();
  } finally {
    await browser.close();
  }
}

async function ensureReportPdfFile(
  pdfPath: string,
  reportUrl: string,
  sourcePaths: string[],
  forceRegenerate = false
): Promise<void> {
  const existing = pdfGenerationInFlight.get(pdfPath);
  if (existing) {
    await existing;
    return;
  }

  const generation = (async () => {
    if (!forceRegenerate) {
      const latestSourceMtime = await newestMtimeMs(sourcePaths);
      try {
        const existingPdf = await fs.stat(pdfPath);
        if (existingPdf.isFile() && existingPdf.mtimeMs >= latestSourceMtime) {
          return;
        }
      } catch {
        // PDF missing or stale. Re-generate.
      }
    }

    const tempPath = `${pdfPath}.tmp-${Date.now()}`;
    try {
      await renderPdfFromReportUrl(reportUrl, tempPath);
      await fs.rename(tempPath, pdfPath);
    } finally {
      await fs.unlink(tempPath).catch(() => {});
    }
  })();

  pdfGenerationInFlight.set(pdfPath, generation);
  try {
    await generation;
  } finally {
    pdfGenerationInFlight.delete(pdfPath);
  }
}

function normalizePagesForRender(input: unknown): PageScanResult[] {
  if (!Array.isArray(input)) {
    return [];
  }

  return input.map((page, index) => {
    const record = page as Record<string, unknown>;
    return {
      url: typeof record.url === "string" ? record.url : `unknown-page-${index + 1}`,
      title: typeof record.title === "string" ? record.title : null,
      statusCode: typeof record.statusCode === "number" ? record.statusCode : null,
      loadMs: typeof record.loadMs === "number" ? record.loadMs : 0,
      error: typeof record.error === "string" ? record.error : null,
      statesScanned: typeof record.statesScanned === "number" ? record.statesScanned : 0,
      stateViolations: typeof record.stateViolations === "number" ? record.stateViolations : 0
    };
  });
}

function normalizeViolationsForRender(input: unknown): ViolationRecord[] {
  if (!Array.isArray(input)) {
    return [];
  }

  return input.map((violation) => {
    const record = violation as Record<string, unknown>;
    const rawNodes = Array.isArray(record.nodes) ? record.nodes : [];
    const nodes = rawNodes.map((node) => {
      const nodeRecord = node as Record<string, unknown>;
      const target = Array.isArray(nodeRecord.target)
        ? nodeRecord.target.filter((value): value is string => typeof value === "string")
        : [];
      return {
        target,
        html: typeof nodeRecord.html === "string" ? nodeRecord.html : "",
        failureSummary: typeof nodeRecord.failureSummary === "string" ? nodeRecord.failureSummary : "",
        impact: normalizeSeverity(nodeRecord.impact)
      };
    });
    const impact = normalizeSeverity(record.impact) ?? highestSeverity(nodes.map((node) => node.impact));

    return {
      url: typeof record.url === "string" ? record.url : "",
      stateLabel: typeof record.stateLabel === "string" ? record.stateLabel : undefined,
      ruleId: typeof record.ruleId === "string" ? record.ruleId : "unknown-rule",
      impact,
      help: typeof record.help === "string" ? record.help : "",
      description: typeof record.description === "string" ? record.description : "",
      helpUrl: typeof record.helpUrl === "string" ? record.helpUrl : "",
      tags: Array.isArray(record.tags) ? record.tags.filter((tag): tag is string => typeof tag === "string") : [],
      nodes
    };
  });
}

function asRenderableResults(payload: unknown): ScanResultsFile | null {
  if (!payload || typeof payload !== "object") {
    return null;
  }

  const root = payload as Record<string, unknown>;
  const metadataRaw = root.metadata;
  if (!metadataRaw || typeof metadataRaw !== "object") {
    return null;
  }

  const metadata = metadataRaw as Record<string, unknown>;
  const pages = normalizePagesForRender(root.pages);
  const violations = normalizeViolationsForRender(root.violations);
  const insights = buildInsights(pages, violations);
  const groupedIssues = Array.isArray(root.groupedIssues) ? root.groupedIssues : insights.groupedIssues;
  const score = typeof root.score === "number" ? root.score : insights.score;
  const fixOnce = Array.isArray(root.fixOnce) ? root.fixOnce : insights.fixOnce;
  const fixFirst = Array.isArray(root.fixFirst) ? root.fixFirst : insights.fixFirst;
  const toolVersions =
    metadata.toolVersions && typeof metadata.toolVersions === "object"
      ? (metadata.toolVersions as Record<string, string>)
      : {};

  return {
    metadata: {
      site: typeof metadata.site === "string" ? metadata.site : "",
      origin: typeof metadata.origin === "string" ? metadata.origin : "",
      sitemapTried: typeof metadata.sitemapTried === "string" ? metadata.sitemapTried : "",
      discoveryMode: metadata.discoveryMode === "sitemap" ? "sitemap" : "crawl",
      standard: "WCAG 2.2 AA",
      startedAt: typeof metadata.startedAt === "string" ? metadata.startedAt : "",
      finishedAt: typeof metadata.finishedAt === "string" ? metadata.finishedAt : "",
      maxPages: typeof metadata.maxPages === "number" ? metadata.maxPages : pages.length,
      concurrency: typeof metadata.concurrency === "number" ? metadata.concurrency : 1,
      effectiveConcurrency:
        typeof metadata.effectiveConcurrency === "number" ? metadata.effectiveConcurrency : undefined,
      timeoutMs: typeof metadata.timeoutMs === "number" ? metadata.timeoutMs : 30000,
      ignoreRobots: metadata.ignoreRobots === true,
      deterministic: metadata.deterministic !== false,
      findingsFingerprint:
        typeof metadata.findingsFingerprint === "string" ? metadata.findingsFingerprint : undefined,
      journeyScan: metadata.journeyScan === true,
      maxStatesPerPage: typeof metadata.maxStatesPerPage === "number" ? metadata.maxStatesPerPage : undefined,
      automatedCoverageEstimate:
        typeof metadata.automatedCoverageEstimate === "number" ? metadata.automatedCoverageEstimate : undefined,
      confidencePotentialWithManual:
        typeof metadata.confidencePotentialWithManual === "number"
          ? metadata.confidencePotentialWithManual
          : undefined,
      toolVersions
    },
    pages,
    violations,
    groupedIssues: groupedIssues as ScanResultsFile["groupedIssues"],
    score,
    fixOnce: fixOnce as ScanResultsFile["fixOnce"],
    fixFirst: fixFirst as ScanResultsFile["fixFirst"],
    journeySummary:
      root.journeySummary && typeof root.journeySummary === "object"
        ? (root.journeySummary as ScanResultsFile["journeySummary"])
        : undefined,
    waiverSummary:
      root.waiverSummary && typeof root.waiverSummary === "object"
        ? (root.waiverSummary as ScanResultsFile["waiverSummary"])
        : undefined,
    coverageSummary:
      root.coverageSummary && typeof root.coverageSummary === "object"
        ? (root.coverageSummary as ScanResultsFile["coverageSummary"])
        : undefined,
    scanDelta:
      root.scanDelta && typeof root.scanDelta === "object"
        ? (root.scanDelta as ScanResultsFile["scanDelta"])
        : undefined,
    manualChecklist:
      Array.isArray(root.manualChecklist) ? (root.manualChecklist as ScanResultsFile["manualChecklist"]) : undefined
  };
}

function buildAccessPolicy(plan: string): AccessPolicy {
  return {
    plan,
    siteScanning: "unlimited",
    billingModel: "scanner-access",
    message: "Scan any website. Billing is for scanner access, not site count."
  };
}

async function loadReports(reportsDir: string): Promise<ReportSummary[]> {
  const output: ReportSummary[] = [];

  let domainDirs: string[] = [];
  try {
    const entries = await fs.readdir(reportsDir, { withFileTypes: true });
    domainDirs = entries.filter((entry) => entry.isDirectory()).map((entry) => entry.name);
  } catch {
    return output;
  }

  for (const domain of domainDirs) {
    const domainDir = path.join(reportsDir, domain);
    let runDirs: string[] = [];
    try {
      const entries = await fs.readdir(domainDir, { withFileTypes: true });
      runDirs = entries.filter((entry) => entry.isDirectory()).map((entry) => entry.name);
    } catch {
      continue;
    }

    for (const runId of runDirs) {
      const runDir = path.join(domainDir, runId);
      const jsonPath = path.join(runDir, "results.json");
      const htmlPath = path.join(runDir, "report.html");

      if (!(await pathExists(jsonPath)) || !(await pathExists(htmlPath))) {
        continue;
      }

      let site = "";
      let startedAt: string | null = null;
      let finishedAt: string | null = null;
      let pages = 0;
      let violations = 0;
      let severity: SeverityCounts = {
        critical: 0,
        serious: 0,
        moderate: 0,
        minor: 0,
        unknown: 0
      };

      try {
        const parsed = JSON.parse(await fs.readFile(jsonPath, "utf-8")) as {
          metadata?: { site?: string; startedAt?: string; finishedAt?: string };
          pages?: unknown[];
          violations?: ViolationRecord[];
        };
        site = parsed.metadata?.site ?? "";
        startedAt = parsed.metadata?.startedAt ?? null;
        finishedAt = parsed.metadata?.finishedAt ?? null;
        pages = Array.isArray(parsed.pages) ? parsed.pages.length : 0;
        violations = Array.isArray(parsed.violations) ? parsed.violations.length : 0;
        severity = toSeverityCounts(Array.isArray(parsed.violations) ? parsed.violations : []);
      } catch {
        // Keep defaults for corrupt results.
      }

      output.push({
        domain,
        runId,
        site,
        startedAt,
        finishedAt,
        pages,
        violations,
        severity,
        reportUrl: reportPathToUrl(reportsDir, htmlPath),
        jsonUrl: reportPathToUrl(reportsDir, jsonPath)
      });
    }
  }

  output.sort((a, b) => {
    const aTs = a.finishedAt ?? `${a.domain}/${a.runId}`;
    const bTs = b.finishedAt ?? `${b.domain}/${b.runId}`;
    return bTs.localeCompare(aTs);
  });

  return output.slice(0, 200);
}

function serializeJob(job: ScanJob): ScanJob {
  return {
    id: job.id,
    status: job.status,
    createdAt: job.createdAt,
    startedAt: job.startedAt,
    finishedAt: job.finishedAt,
    input: job.input,
    result: job.result,
    error: job.error
  };
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const host = args.host ?? "0.0.0.0";
  const port = Number.parseInt(args.port ?? "4173", 10);
  const reportsDir = path.resolve(args.dir ?? "./reports");
  const publicDir = path.resolve("./public");
  const maxParallelScans = parsePositiveInt(args.scanWorkers, 1);
  const plan = normalizePlanName(args.plan ?? process.env.ADASCAN_PLAN);
  const auth = buildAuthConfig(args);

  await fs.mkdir(reportsDir, { recursive: true });
  const systemDir = path.join(reportsDir, "_system");
  await fs.mkdir(systemDir, { recursive: true });
  const auditLogPath = path.join(systemDir, "audit-log.ndjson");

  const jobs = new Map<string, ScanJob>();
  const queue: string[] = [];
  let runningCount = 0;

  const runQueuedJobs = (): void => {
    while (runningCount < maxParallelScans && queue.length > 0) {
      const nextJobId = queue.shift();
      if (!nextJobId) {
        continue;
      }

      const job = jobs.get(nextJobId);
      if (!job || job.status !== "queued") {
        continue;
      }

      runningCount += 1;
      job.status = "running";
      job.startedAt = toIso();
      void appendAuditEvent(auditLogPath, "job-running", {
        jobId: job.id,
        site: job.input.site,
        startedAt: job.startedAt
      }).catch(() => {});

      void (async () => {
        try {
          const scanOptions = asScanOptions(job.input, reportsDir);
          const { results } = await runScan(scanOptions);
          const outputs = await writeScanArtifacts(results, reportsDir);

          job.status = "completed";
          job.result = {
            site: results.metadata.site,
            pages: results.pages.length,
            violations: results.violations.length,
            discoveryMode: results.metadata.discoveryMode,
            reportUrl: reportPathToUrl(reportsDir, outputs.htmlPath),
            jsonUrl: reportPathToUrl(reportsDir, outputs.jsonPath)
          };
          void appendAuditEvent(auditLogPath, "job-completed", {
            jobId: job.id,
            site: results.metadata.site,
            pages: results.pages.length,
            violations: results.violations.length,
            finishedAt: toIso()
          }).catch(() => {});
        } catch (error) {
          job.status = "failed";
          job.error = formatError(error);
          void appendAuditEvent(auditLogPath, "job-failed", {
            jobId: job.id,
            site: job.input.site,
            error: job.error,
            finishedAt: toIso()
          }).catch(() => {});
        } finally {
          job.finishedAt = toIso();
          runningCount -= 1;
          runQueuedJobs();
        }
      })();
    }
  };

  const server = http.createServer((request, response) => {
    void (async () => {
      const method = request.method ?? "GET";
      const url = new URL(request.url ?? "/", "http://localhost");
      const pathname = decodeURIComponent(url.pathname);

      if (method === "GET" && pathname === "/healthz") {
        json(response, 200, {
          status: "ok",
          now: toIso(),
          running: runningCount,
          queued: queue.length
        });
        return;
      }

      if (method === "GET" && pathname === "/readyz") {
        const ready = await isReportsDirReady(reportsDir);
        json(response, ready ? 200 : 503, {
          status: ready ? "ready" : "not-ready",
          now: toIso(),
          reportsDir,
          scanWorkers: maxParallelScans
        });
        return;
      }

      if (method === "GET" && pathname.startsWith("/public/")) {
        const relativePath = pathname.slice("/public/".length);
        const absolutePath = safeResolve(publicDir, relativePath);
        if (!absolutePath) {
          text(response, 403, "Forbidden");
          return;
        }

        let stats;
        try {
          stats = await fs.stat(absolutePath);
        } catch {
          text(response, 404, "Not found");
          return;
        }

        if (!stats.isFile()) {
          text(response, 404, "Not found");
          return;
        }

        response.writeHead(200, { "Content-Type": contentTypeFor(absolutePath) });
        createReadStream(absolutePath).pipe(response);
        return;
      }

      if (auth.enabled && method === "GET" && pathname === "/login") {
        if (isAuthenticated(request, auth)) {
          redirect(response, "/");
          return;
        }

        const hasError = url.searchParams.get("error") === "1";
        response.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
        response.end(loginHtml(auth, hasError));
        return;
      }

      if (auth.enabled && method === "POST" && pathname === "/login") {
        try {
          const form = await readFormBody(request);
          const username = (form.username ?? "").trim();
          const password = (form.password ?? "").trim();
          const valid = username === auth.username && password === auth.password;

          if (!valid) {
            void appendAuditEvent(auditLogPath, "auth-login-failed", {
              usernameProvided: username || null,
              ip: request.socket.remoteAddress ?? null
            }).catch(() => {});
            redirect(response, "/login?error=1", 303);
            return;
          }

          const token = buildSessionToken(auth, username);
          setSessionCookie(response, auth, token);
          void appendAuditEvent(auditLogPath, "auth-login-success", {
            username,
            ip: request.socket.remoteAddress ?? null
          }).catch(() => {});
          redirect(response, "/", 303);
        } catch {
          redirect(response, "/login?error=1", 303);
        }
        return;
      }

      if ((method === "POST" || method === "GET") && pathname === "/logout") {
        if (auth.enabled) {
          clearSessionCookie(response, auth);
          void appendAuditEvent(auditLogPath, "auth-logout", {
            username: getSessionUsername(request, auth),
            ip: request.socket.remoteAddress ?? null
          }).catch(() => {});
          redirect(response, "/login", 303);
          return;
        }

        redirect(response, "/", 303);
        return;
      }

      if (auth.enabled && !isAuthenticated(request, auth)) {
        if (isPublicReportRoute(method, pathname)) {
          // Reports stay client-shareable even when dashboard auth is enabled.
        } else if (shouldReturnJsonForUnauthorized(request, pathname)) {
          json(response, 401, { error: "Unauthorized" });
        } else {
          redirect(response, "/login", 303);
        }
        if (!isPublicReportRoute(method, pathname)) {
          return;
        }
      }

      if (!auth.enabled && method === "GET" && pathname === "/login") {
        redirect(response, "/");
        return;
      }

      if (method === "GET" && pathname === "/") {
        response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        response.end(dashboardHtml(auth.enabled));
        return;
      }

      if (method === "GET" && pathname === "/api/session") {
        json(response, 200, {
          authenticated: auth.enabled ? isAuthenticated(request, auth) : true,
          username: getSessionUsername(request, auth)
        });
        return;
      }

      if (method === "GET" && pathname === "/api/scans") {
        const orderedJobs = Array.from(jobs.values())
          .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
          .map(serializeJob);
        json(response, 200, { jobs: orderedJobs, running: runningCount, queued: queue.length });
        return;
      }

      if (method === "GET" && pathname === "/api/access") {
        json(response, 200, {
          access: buildAccessPolicy(plan)
        });
        return;
      }

      if (method === "POST" && pathname === "/api/scans") {
        try {
          const body = await readJsonBody(request);
          const input = toDashboardInput(body);
          const normalizedSite = normalizeUrl(input.site);
          if (!normalizedSite) {
            throw new Error("Invalid site URL");
          }
          input.site = normalizedSite;

          const job: ScanJob = {
            id: randomUUID(),
            status: "queued",
            createdAt: toIso(),
            startedAt: null,
            finishedAt: null,
            input,
            result: null,
            error: null
          };

          jobs.set(job.id, job);
          queue.push(job.id);
          void appendAuditEvent(auditLogPath, "job-queued", {
            jobId: job.id,
            site: input.site,
            createdAt: job.createdAt,
            options: {
              maxPages: input.maxPages,
              concurrency: input.concurrency,
              timeoutMs: input.timeoutMs,
              ignoreRobots: input.ignoreRobots,
              journeyScan: input.journeyScan,
              maxStatesPerPage: input.maxStatesPerPage,
              waiversPath: input.waiversPath ?? null
            }
          }).catch(() => {});
          runQueuedJobs();
          json(response, 201, {
            job: serializeJob(job),
            access: buildAccessPolicy(plan)
          });
        } catch (error) {
          json(response, 400, { error: formatError(error) });
        }
        return;
      }

      if (method === "GET" && pathname === "/api/reports") {
        const reports = await loadReports(reportsDir);
        json(response, 200, { reports });
        return;
      }

      if (method === "GET" && pathname.startsWith("/reports/")) {
        const relativePath = pathname.slice("/reports/".length);
        const absolutePath = safeResolve(reportsDir, relativePath);
        if (!absolutePath) {
          text(response, 403, "Forbidden");
          return;
        }

        if (path.basename(absolutePath) === "report.pdf") {
          const runDir = path.dirname(absolutePath);
          const reportHtmlPath = path.join(runDir, "report.html");
          const resultsJsonPath = path.join(runDir, "results.json");

          if (!(await pathExists(reportHtmlPath)) && !(await pathExists(resultsJsonPath))) {
            text(response, 404, "Not found");
            return;
          }

          // Render PDFs from the run directory route so they always use the latest
          // server-side report template, even for older report.html files.
          const reportUrl = reportPathToUrl(reportsDir, runDir);
          const renderHost = toLoopbackHost(host);
          const reportHttpUrl = `http://${renderHost}:${port}${reportUrl}?view=pdf`;
          const reportTemplateSourcePath = path.resolve("./src/report.ts");
          const reportTemplateBuildPath = path.resolve("./dist/report.js");
          const dashboardTemplateSourcePath = path.resolve("./src/dashboard.ts");
          const dashboardTemplateBuildPath = path.resolve("./dist/dashboard.js");

          const forceRegeneratePdf = url.searchParams.get("refresh") === "1";

          try {
            await ensureReportPdfFile(absolutePath, reportHttpUrl, [
              reportHtmlPath,
              resultsJsonPath,
              path.join(publicDir, "allyra-logo.png"),
              path.join(publicDir, "allyra-logo-white.png"),
              reportTemplateSourcePath,
              reportTemplateBuildPath,
              dashboardTemplateSourcePath,
              dashboardTemplateBuildPath
            ], forceRegeneratePdf);
          } catch (error) {
            json(response, 500, { error: `Failed to generate PDF: ${formatError(error)}` });
            return;
          }

          response.writeHead(200, {
            "Content-Type": "application/pdf",
            "Cache-Control": "no-store"
          });
          createReadStream(absolutePath).pipe(response);
          return;
        }

        if (path.basename(absolutePath) === "locations.csv") {
          const runDir = path.dirname(absolutePath);
          const resultsJsonPath = path.join(runDir, "results.json");
          if (!(await pathExists(resultsJsonPath))) {
            text(response, 404, "Not found");
            return;
          }

          try {
            const parsed = JSON.parse(await fs.readFile(resultsJsonPath, "utf-8")) as unknown;
            const renderable = asRenderableResults(parsed);
            if (!renderable) {
              text(response, 500, "Could not render location CSV");
              return;
            }

            const csv = renderLocationCsv(renderable);
            const forceRefresh = url.searchParams.get("refresh") === "1";
            if (forceRefresh || !(await pathExists(absolutePath))) {
              await fs.writeFile(absolutePath, csv, "utf-8").catch(() => {});
            }

            response.writeHead(200, {
              "Content-Type": "text/csv; charset=utf-8",
              "Cache-Control": "no-store"
            });
            response.end(csv);
            return;
          } catch {
            text(response, 500, "Could not generate location CSV");
            return;
          }
        }

        let stats;
        try {
          stats = await fs.stat(absolutePath);
        } catch {
          text(response, 404, "Not found");
          return;
        }

        if (stats.isDirectory()) {
          const jsonPath = path.join(absolutePath, "results.json");
          if (await pathExists(jsonPath)) {
            try {
              const parsed = JSON.parse(await fs.readFile(jsonPath, "utf-8")) as unknown;
              const renderable = asRenderableResults(parsed);
              if (renderable) {
                const pdfMode = url.searchParams.get("view") === "pdf";
                response.writeHead(200, {
                  "Content-Type": "text/html; charset=utf-8",
                  "Cache-Control": "no-store"
                });
                response.end(renderReportHtml(renderable, { pdfMode }));
                return;
              }
            } catch {
              // Fallback to static report file if live rendering fails.
            }
          }

          const indexPath = path.join(absolutePath, "report.html");
          if (!(await pathExists(indexPath))) {
            text(response, 404, "Not found");
            return;
          }

          response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
          createReadStream(indexPath).pipe(response);
          return;
        }

        if (!stats.isFile()) {
          text(response, 404, "Not found");
          return;
        }

        if (path.basename(absolutePath) === "report.html") {
          const jsonPath = path.join(path.dirname(absolutePath), "results.json");
          if (await pathExists(jsonPath)) {
            try {
              const parsed = JSON.parse(await fs.readFile(jsonPath, "utf-8")) as unknown;
              const renderable = asRenderableResults(parsed);
              if (renderable) {
                response.writeHead(200, {
                  "Content-Type": "text/html; charset=utf-8",
                  "Cache-Control": "no-store"
                });
                response.end(renderReportHtml(renderable));
                return;
              }
            } catch {
              // Fallback to static report file if live rendering fails.
            }
          }
        }

        response.writeHead(200, { "Content-Type": contentTypeFor(absolutePath) });
        createReadStream(absolutePath).pipe(response);
        return;
      }

      text(response, 404, "Not found");
    })().catch((error) => {
      json(response, 500, { error: formatError(error) });
    });
  });

  server.listen(port, host, () => {
    console.log(`Dashboard running on http://${host === "0.0.0.0" ? "localhost" : host}:${port}/`);
    console.log(`Reports directory: ${reportsDir}`);
    console.log(`Parallel scan workers: ${maxParallelScans}`);
    console.log(`Access plan: ${plan} (unlimited site scanning)`);
    if (auth.enabled) {
      console.log(`Login auth: enabled (user: ${auth.username}, realm: ${auth.realm})`);
      console.log(`Login path: /login`);
    } else {
      console.log("Login auth: disabled");
    }
    console.log(`Health endpoints: /healthz, /readyz`);
    console.log(`Audit log: ${auditLogPath}`);
  });
}
main().catch((error) => {
  console.error("Failed to start dashboard:", formatError(error));
  process.exit(1);
});
