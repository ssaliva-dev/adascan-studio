import { describe, expect, it } from "vitest";

import { defaultSitemapUrl, isSameOrigin, normalizeUrl } from "../src/url-utils";

describe("normalizeUrl", () => {
  it("normalizes host casing, strips hash, and trims trailing slash on paths", () => {
    const normalized = normalizeUrl("HTTPS://Example.com/Path/#section");
    expect(normalized).toBe("https://example.com/Path");
  });

  it("preserves root slash and removes default ports", () => {
    expect(normalizeUrl("http://example.com:80/")).toBe("http://example.com/");
    expect(normalizeUrl("https://example.com:443/")).toBe("https://example.com/");
  });
});

describe("isSameOrigin", () => {
  it("returns true for same origin", () => {
    expect(isSameOrigin("https://example.com/a", "https://example.com")).toBe(true);
  });

  it("returns false for different origins", () => {
    expect(isSameOrigin("https://sub.example.com/a", "https://example.com")).toBe(false);
  });
});

describe("defaultSitemapUrl", () => {
  it("uses <site>/sitemap.xml behavior", () => {
    expect(defaultSitemapUrl("https://example.com/docs")).toBe("https://example.com/docs/sitemap.xml");
  });
});

