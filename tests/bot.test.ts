import { describe, expect, test } from "bun:test";
import { loadConfig, type FeedSpec } from "../src/config";
import { openSeenStore } from "../src/db";
import { buildDiscordEmbed, DiscordWebhookClient } from "../src/discord";
import { evaluateFilter, evaluateUrgency } from "../src/filter";
import { pollFeed, runOnce } from "../src/index";
import {
  extractCves,
  parseBugzillaJson,
  parseCisaKevJson,
  parseGhsaJson,
  parseRssOrAtom,
  truncateSummary,
} from "../src/parser";

describe("parser", () => {
  test("parses RSS 2.0, strips HTML, truncates to 300 chars, extracts CVEs", () => {
    const longText = `<p>Critical <b>RCE</b> in OpenSSL (CVE-2026-12345 and cve-2026-99999). ${"x".repeat(400)}</p>`;
    const xml = `<?xml version="1.0"?>
      <rss version="2.0"><channel>
        <item>
          <guid>cisa-001</guid>
          <title>CISA Advisory for CVE-2026-12345</title>
          <link>https://www.cisa.gov/news/1</link>
          <description><![CDATA[${longText}]]></description>
          <pubDate>Tue, 08 Dec 2026 12:00:00 GMT</pubDate>
          <category>Advisory</category>
        </item>
      </channel></rss>`;
    const items = parseRssOrAtom(xml);
    expect(items).toHaveLength(1);
    const it = items[0]!;
    expect(it.key).toBe("cisa-001");
    expect(it.summary.length).toBeLessThanOrEqual(300);
    expect(it.summary).not.toContain("<p>");
    expect(it.summary).not.toContain("<b>");
    expect(it.cves).toEqual(["CVE-2026-12345", "CVE-2026-99999"]);
  });

  test("parses Atom 1.0 feeds", () => {
    const xml = `<?xml version="1.0"?>
      <feed xmlns="http://www.w3.org/2005/Atom">
        <entry>
          <id>tag:crt.sh:123</id>
          <title>New cert for example.com</title>
          <link rel="alternate" href="https://crt.sh/?id=123"/>
          <updated>2026-12-08T10:00:00Z</updated>
          <summary>Issued by Let's Encrypt</summary>
        </entry>
      </feed>`;
    const items = parseRssOrAtom(xml);
    expect(items).toHaveLength(1);
    expect(items[0]!.url).toBe("https://crt.sh/?id=123");
    expect(items[0]!.key).toBe("tag:crt.sh:123");
  });

  test("parses CISA KEV, Bugzilla, and GHSA JSON payloads", () => {
    const kev = parseCisaKevJson(
      JSON.stringify({
        vulnerabilities: [
          {
            cveID: "CVE-2026-0001",
            vendorProject: "Acme",
            product: "Edge",
            vulnerabilityName: "Auth Bypass",
            dateAdded: "2026-12-08",
            shortDescription: "Actively exploited bypass.",
            requiredAction: "Patch immediately.",
          },
        ],
      }),
    );
    expect(kev[0]!.cves).toEqual(["CVE-2026-0001"]);
    expect(kev[0]!.severity).toBe("CRITICAL");

    const bz = parseBugzillaJson(
      JSON.stringify({
        bugs: [{ id: 2097162, summary: "CA audit incident", component: "CA Certificate Compliance", status: "ASSIGNED" }],
      }),
    );
    expect(bz[0]!.url).toBe("https://bugzilla.mozilla.org/show_bug.cgi?id=2097162");

    const ghsa = parseGhsaJson(
      JSON.stringify([
        {
          ghsa_id: "GHSA-aaaa-bbbb-cccc",
          cve_id: "CVE-2026-7777",
          html_url: "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
          summary: "Panic in tokio runtime",
          severity: "moderate",
          vulnerabilities: [{ package: { ecosystem: "rust", name: "tokio" } }],
        },
      ]),
    );
    expect(ghsa[0]!.cves).toEqual(["CVE-2026-7777"]);
    expect(ghsa[0]!.categories).toContain("tokio");
  });

  test("extractCves and truncateSummary helpers", () => {
    expect(extractCves("see cve-2025-1111 and CVE-2025-1111")).toEqual(["CVE-2025-1111"]);
    expect(truncateSummary("a".repeat(350), 300).length).toBe(300);
  });
});

describe("filter engine", () => {
  const cfg = {
    watchlistKeywords: ["tokio", "bun", "openssl"],
    ignoreKeywords: ["wordpress", "drupal"],
  };

  test("allows HIGH/CRITICAL on GHSA feeds", () => {
    const res = evaluateFilter(
      "ghsa-severity-or-watchlist",
      { title: "Buffer overflow", summary: "desc", categories: ["HIGH"], severity: "HIGH" },
      cfg,
    );
    expect(res.allow).toBe(true);
  });

  test("blocks MODERATE/LOW on GHSA unless watchlist matches", () => {
    const blocked = evaluateFilter(
      "ghsa-severity-or-watchlist",
      { title: "Minor ReDoS in left-pad", summary: "low risk", categories: ["LOW"], severity: "LOW" },
      cfg,
    );
    expect(blocked.allow).toBe(false);

    const allowed = evaluateFilter(
      "ghsa-severity-or-watchlist",
      { title: "Moderate panic in tokio", summary: "dos", categories: ["MODERATE", "tokio"], severity: "MODERATE" },
      cfg,
    );
    expect(allowed.allow).toBe(true);
    expect(allowed.reason).toBe("watchlist:tokio");
  });

  test("IGNORE_KEYWORDS drops matching items even on all-mode feeds", () => {
    const dropped = evaluateFilter(
      "all",
      { title: "WordPress plugin XSS", summary: "desc", categories: [] },
      cfg,
    );
    expect(dropped.allow).toBe(false);
    expect(dropped.reason).toBe("ignored:wordpress");
  });
});

describe("discord webhook + SQLite seen semantics", () => {
  test("retries on HTTP 429 using Retry-After and marks seen ONLY after 204", async () => {
    const sleeps: number[] = [];
    let calls = 0;
    const mockFetch = (async () => {
      calls++;
      if (calls === 1) {
        return new Response(JSON.stringify({ retry_after: 1.5 }), {
          status: 429,
          headers: { "retry-after": "1.5" },
        });
      }
      return new Response(null, { status: 204 });
    }) as unknown as typeof fetch;

    const client = new DiscordWebhookClient({
      fetchImpl: mockFetch,
      sleepImpl: async (ms) => {
        sleeps.push(ms);
      },
      spacingMs: 0,
    });
    const ok = await client.sendEmbed(
      "https://discord.com/api/webhooks/1/test",
      buildDiscordEmbed(
        { feedName: "CISA", title: "Test", url: "https://cisa.gov", summary: "hi", cves: ["CVE-2026-0001"] },
        0xed4245,
      ),
    );
    expect(ok).toBe(true);
    expect(calls).toBe(2);
    expect(sleeps[0]).toBeGreaterThanOrEqual(1500);
  });

  test("failed Discord delivery does NOT mark item seen; filtered item DOES mark seen", async () => {
    const store = openSeenStore(":memory:");
    const cfg = loadConfig({ WEBHOOK_ECOSYSTEM: "https://discord.com/api/webhooks/1/eco" });
    const feed: FeedSpec = {
      id: "ghsa-test",
      name: "GHSA Test",
      url: "https://api.github.com/advisories?ecosystem=rust",
      format: "ghsa-json",
      channel: "ecosystem",
      intervalMinutes: 60,
      filterMode: "ghsa-severity-or-watchlist",
    };
    const payload = JSON.stringify([
      { ghsa_id: "GHSA-low-1", summary: "low noise", severity: "low", html_url: "https://example.com/1" },
      { ghsa_id: "GHSA-crit-2", summary: "critical bug", severity: "critical", html_url: "https://example.com/2" },
    ]);
    const feedFetch = (async () => new Response(payload, { status: 200 })) as unknown as typeof fetch;

    // First attempt: Discord returns 500 -> GHSA-low-1 marked filtered, GHSA-crit-2 NOT marked seen
    const failDiscord = new DiscordWebhookClient({
      fetchImpl: (async () => new Response("err", { status: 500 })) as unknown as typeof fetch,
      sleepImpl: async () => {},
      spacingMs: 0,
      maxRetries: 0,
    });
    const s1 = await pollFeed(feed, cfg, store, failDiscord, { fetchImpl: feedFetch });
    expect(s1.filtered).toBe(1);
    expect(s1.failedDelivery).toBe(1);
    expect(store.isSeen("ghsa-test", "GHSA-low-1")).toBe(true);
    expect(store.isSeen("ghsa-test", "GHSA-crit-2")).toBe(false);

    // Second attempt: Discord returns 204 -> GHSA-low-1 skipped, GHSA-crit-2 delivered & marked seen
    const okDiscord = new DiscordWebhookClient({
      fetchImpl: (async () => new Response(null, { status: 204 })) as unknown as typeof fetch,
      sleepImpl: async () => {},
      spacingMs: 0,
    });
    const s2 = await pollFeed(feed, cfg, store, okDiscord, { fetchImpl: feedFetch });
    expect(s2.skippedSeen).toBe(1);
    expect(s2.posted).toBe(1);
    expect(store.isSeen("ghsa-test", "GHSA-crit-2")).toBe(true);
    store.close();
  });

  test("single-channel WEBHOOK_FEED routes all feeds and escalates only urgent items to WEBHOOK_URGENT", async () => {
    const store = openSeenStore(":memory:");
    const feedUrl = "https://discord.com/api/webhooks/1/feed";
    const urgentUrl = "https://discord.com/api/webhooks/2/security";
    const cfg = loadConfig({ WEBHOOK_FEED: feedUrl, WEBHOOK_URGENT: urgentUrl });

    const sent: { url: string; title: string; color: number }[] = [];
    const mockDiscord = new DiscordWebhookClient({
      fetchImpl: (async (url: string | URL | Request, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body)) as { embeds: { title: string; color: number }[] };
        sent.push({ url: String(url), title: body.embeds[0]!.title, color: body.embeds[0]!.color });
        return new Response(null, { status: 204 });
      }) as unknown as typeof fetch,
      sleepImpl: async () => {},
      spacingMs: 0,
    });

    const ghsaFeed: FeedSpec = {
      id: "ghsa-rust",
      name: "GHSA — Rust Ecosystem",
      url: "https://api.github.com/advisories?ecosystem=rust",
      format: "ghsa-json",
      channel: "ecosystem",
      intervalMinutes: 60,
      filterMode: "ghsa-severity-or-watchlist",
    };
    const ghsaPayload = JSON.stringify([
      { ghsa_id: "GHSA-high-1", summary: "High denial of service", severity: "high", html_url: "https://example.com/h" },
      { ghsa_id: "GHSA-crit-2", summary: "Critical auth bypass", severity: "critical", html_url: "https://example.com/c" },
    ]);
    const s = await pollFeed(ghsaFeed, cfg, store, mockDiscord, {
      fetchImpl: (async () => new Response(ghsaPayload, { status: 200 })) as unknown as typeof fetch,
    });
    expect(s.posted).toBe(2);
    expect(s.escalated).toBe(1);
    expect(sent.filter((x) => x.url === feedUrl)).toHaveLength(2);
    const urgentPosts = sent.filter((x) => x.url === urgentUrl);
    expect(urgentPosts).toHaveLength(1);
    expect(urgentPosts[0]!.title).toStartWith("[URGENT]");

    // Verify urgency classifier directly for KEV + keyword triggers
    expect(evaluateUrgency({ title: "Routine update", summary: "", categories: [] }, { alwaysUrgent: true, urgentKeywords: [] }).urgent).toBe(true);
    expect(evaluateUrgency({ title: "Active zero-day in edge proxy", summary: "", categories: [] }, { urgentKeywords: ["zero-day"] }).reason).toBe("keyword:zero-day");
    expect(evaluateUrgency({ title: "Quarterly TLS audit", summary: "clean", categories: [] }, { urgentKeywords: ["zero-day"] }).urgent).toBe(false);
    store.close();
  });

  test("partial failure on urgent escalation retries ONLY urgent without double-posting primary", async () => {
    const store = openSeenStore(":memory:");
    const feedUrl = "https://discord.com/api/webhooks/1/feed";
    const urgentUrl = "https://discord.com/api/webhooks/2/security";
    const cfg = loadConfig({ WEBHOOK_FEED: feedUrl, WEBHOOK_URGENT: urgentUrl });

    const kevFeed: FeedSpec = {
      id: "cisa-kev",
      name: "CISA KEV",
      url: "https://example.com/kev.json",
      format: "cisa-kev-json",
      channel: "cisa",
      intervalMinutes: 15,
      filterMode: "all",
      alwaysUrgent: true,
    };
    const kevPayload = JSON.stringify({
      vulnerabilities: [
        { cveID: "CVE-2026-4242", vendorProject: "Acme", product: "GW", vulnerabilityName: "RCE", dateAdded: "2026-12-08", shortDescription: "Exploited." },
      ],
    });
    const fetchKev = (async () => new Response(kevPayload, { status: 200 })) as unknown as typeof fetch;

    const calls: string[] = [];
    let urgentShouldFail = true;
    const mockDiscord = new DiscordWebhookClient({
      fetchImpl: (async (url: string | URL | Request) => {
        const u = String(url);
        calls.push(u);
        if (u === urgentUrl && urgentShouldFail) return new Response("err", { status: 500 });
        return new Response(null, { status: 204 });
      }) as unknown as typeof fetch,
      sleepImpl: async () => {},
      spacingMs: 0,
      maxRetries: 0,
    });

    const first = await pollFeed(kevFeed, cfg, store, mockDiscord, { fetchImpl: fetchKev });
    expect(first.posted).toBe(1);
    expect(first.escalated).toBe(0);
    expect(first.failedDelivery).toBe(1);
    expect(store.isSeen("cisa-kev", "CVE-2026-4242")).toBe(false);

    urgentShouldFail = false;
    const second = await pollFeed(kevFeed, cfg, store, mockDiscord, { fetchImpl: fetchKev });
    expect(second.posted).toBe(0);
    expect(second.escalated).toBe(1);
    expect(store.isSeen("cisa-kev", "CVE-2026-4242")).toBe(true);
    // Primary was called ONCE total; urgent was called twice (fail then succeed)
    expect(calls.filter((u) => u === feedUrl)).toHaveLength(1);
    expect(calls.filter((u) => u === urgentUrl)).toHaveLength(2);
    store.close();
  });

  test("same URL for WEBHOOK_FEED and WEBHOOK_URGENT posts once with urgent badge", async () => {
    const store = openSeenStore(":memory:");
    const sameUrl = "https://discord.com/api/webhooks/1/same";
    const cfg = loadConfig({ WEBHOOK_FEED: sameUrl, WEBHOOK_URGENT: sameUrl });
    const titles: string[] = [];
    const mockDiscord = new DiscordWebhookClient({
      fetchImpl: (async (_url: string | URL | Request, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body)) as { embeds: { title: string }[] };
        titles.push(body.embeds[0]!.title);
        return new Response(null, { status: 204 });
      }) as unknown as typeof fetch,
      sleepImpl: async () => {},
      spacingMs: 0,
    });
    const kevFeed: FeedSpec = {
      id: "cisa-kev",
      name: "CISA KEV",
      url: "https://example.com/kev.json",
      format: "cisa-kev-json",
      channel: "cisa",
      intervalMinutes: 15,
      filterMode: "all",
      alwaysUrgent: true,
    };
    const kevPayload = JSON.stringify({
      vulnerabilities: [{ cveID: "CVE-2026-5555", vendorProject: "Acme", product: "Edge", vulnerabilityName: "Zero-day" }],
    });
    const res = await pollFeed(kevFeed, cfg, store, mockDiscord, {
      fetchImpl: (async () => new Response(kevPayload, { status: 200 })) as unknown as typeof fetch,
    });
    expect(res.posted).toBe(1);
    expect(res.escalated).toBe(0);
    expect(titles).toHaveLength(1);
    expect(titles[0]).toStartWith("[URGENT]");
    store.close();
  });

  test("runOnce with seedIfEmpty seeds silently on empty DB, then posts only new items on next run", async () => {
    const store = openSeenStore(":memory:");
    const feedUrl = "https://discord.com/api/webhooks/1/feed";
    const baseCfg = loadConfig({ WEBHOOK_FEED: feedUrl });
    const cfg = {
      ...baseCfg,
      feeds: [
        {
          id: "cisa-test",
          name: "CISA Test",
          url: "https://example.com/feed.json",
          format: "cisa-kev-json" as const,
          channel: "cisa" as const,
          intervalMinutes: 15,
          filterMode: "all" as const,
        },
      ],
    };

    const posted: string[] = [];
    const mockDiscord = new DiscordWebhookClient({
      fetchImpl: (async (_url: string | URL | Request, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body)) as { embeds: { title: string }[] };
        posted.push(body.embeds[0]!.title);
        return new Response(null, { status: 204 });
      }) as unknown as typeof fetch,
      sleepImpl: async () => {},
      spacingMs: 0,
    });

    const firstPayload = JSON.stringify({
      vulnerabilities: [{ cveID: "CVE-2026-1001", vendorProject: "Acme", product: "A", vulnerabilityName: "Old" }],
    });
    const r1 = await runOnce(cfg, store, mockDiscord, {
      seedIfEmpty: true,
      fetchImpl: (async () => new Response(firstPayload, { status: 200 })) as unknown as typeof fetch,
    });
    expect(r1.mode).toBe("seeded");
    expect(r1.seeded).toBe(1);
    expect(r1.posted).toBe(0);
    expect(posted).toHaveLength(0);

    const secondPayload = JSON.stringify({
      vulnerabilities: [
        { cveID: "CVE-2026-1001", vendorProject: "Acme", product: "A", vulnerabilityName: "Old" },
        { cveID: "CVE-2026-1002", vendorProject: "Acme", product: "B", vulnerabilityName: "Brand New" },
      ],
    });
    const r2 = await runOnce(cfg, store, mockDiscord, {
      seedIfEmpty: true,
      fetchImpl: (async () => new Response(secondPayload, { status: 200 })) as unknown as typeof fetch,
    });
    expect(r2.mode).toBe("polled");
    expect(r2.posted).toBe(1);
    expect(posted).toHaveLength(1);
    expect(posted[0]).toContain("CVE-2026-1002");

    // Empty env vars (e.g. unset GitHub Actions vars.*) preserve default watchlist & urgent keywords
    const emptyVarCfg = loadConfig({ WATCHLIST_KEYWORDS: "", URGENT_KEYWORDS: "   " });
    expect(emptyVarCfg.filter.watchlistKeywords.length).toBeGreaterThan(0);
    expect(emptyVarCfg.filter.urgentKeywords.length).toBeGreaterThan(0);
    store.close();
  });
});
