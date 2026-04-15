import { describe, expect, it } from "vitest";

import { parseSitemapXml } from "../src/sitemap";

describe("parseSitemapXml", () => {
  it("parses urlset entries", () => {
    const xml = `<?xml version="1.0" encoding="UTF-8"?>
      <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
        <url><loc>https://example.com/</loc></url>
        <url><loc>https://example.com/about</loc></url>
      </urlset>`;

    const parsed = parseSitemapXml(xml);
    expect(parsed.urls).toEqual(["https://example.com/", "https://example.com/about"]);
    expect(parsed.childSitemaps).toEqual([]);
  });

  it("parses sitemap index entries", () => {
    const xml = `<?xml version="1.0" encoding="UTF-8"?>
      <sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
        <sitemap><loc>https://example.com/sitemap-pages.xml</loc></sitemap>
        <sitemap><loc>https://example.com/sitemap-posts.xml</loc></sitemap>
      </sitemapindex>`;

    const parsed = parseSitemapXml(xml);
    expect(parsed.urls).toEqual([]);
    expect(parsed.childSitemaps).toEqual([
      "https://example.com/sitemap-pages.xml",
      "https://example.com/sitemap-posts.xml"
    ]);
  });
});

