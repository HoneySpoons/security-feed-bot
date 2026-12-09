import { XMLParser } from "fast-xml-parser";
import type { FeedFormat, FeedSpec } from "./config";

export interface NormalizedFeedItem {
  key: string;
  title: string;
  url: string;
  summary: string;
  publishedAt?: string;
  categories: string[];
  cves: string[];
  severity?: string;
}

const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;

const xmlParser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: "@_",
  textNodeName: "#text",
  trimValues: true,
  parseTagValue: false,
});

export function stripHtml(raw: string): string {
  return raw
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&nbsp;/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

export function truncateSummary(text: string, maxLen = 300): string {
  const clean = stripHtml(text);
  if (clean.length <= maxLen) return clean;
  return `${clean.slice(0, maxLen - 1).trimEnd()}…`;
}

export function extractCves(...texts: readonly string[]): string[] {
  const found = new Set<string>();
  for (const t of texts) {
    const matches = t.match(CVE_RE);
    if (matches) {
      for (const m of matches) found.add(m.toUpperCase());
    }
  }
  return [...found].sort();
}

function asArray<T>(v: T | T[] | undefined | null): T[] {
  if (v === undefined || v === null) return [];
  return Array.isArray(v) ? v : [v];
}

function textOf(v: unknown): string {
  if (typeof v === "string") return v;
  if (typeof v === "number") return String(v);
  if (v && typeof v === "object" && "#text" in v) {
    const t = (v as { "#text"?: unknown })["#text"];
    return typeof t === "string" ? t : "";
  }
  return "";
}

function parseIsoDate(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const d = new Date(raw);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

export function parseRssOrAtom(xmlText: string): NormalizedFeedItem[] {
  const doc = xmlParser.parse(xmlText) as Record<string, unknown>;
  const out: NormalizedFeedItem[] = [];

  // RSS 2.0: rss.channel.item
  const rss = doc.rss as { channel?: { item?: unknown } } | undefined;
  if (rss?.channel) {
    for (const raw of asArray(rss.channel.item as Record<string, unknown> | Record<string, unknown>[])) {
      const title = stripHtml(textOf(raw.title)) || "(untitled)";
      const url = textOf(raw.link).trim();
      const guid = textOf(raw.guid).trim();
      const rawDesc = textOf(raw.description) || textOf(raw["content:encoded"]) || "";
      const categories = asArray(raw.category).map((c) => stripHtml(textOf(c))).filter(Boolean);
      const summary = truncateSummary(rawDesc, 300);
      const key = guid || url || title;
      if (!key) continue;
      out.push({
        key,
        title,
        url,
        summary,
        publishedAt: parseIsoDate(textOf(raw.pubDate) || textOf(raw["dc:date"])),
        categories,
        cves: extractCves(title, rawDesc, categories.join(" ")),
      });
    }
    return out;
  }

  // Atom 1.0: feed.entry
  const feed = doc.feed as { entry?: unknown } | undefined;
  if (feed) {
    for (const raw of asArray(feed.entry as Record<string, unknown> | Record<string, unknown>[])) {
      const title = stripHtml(textOf(raw.title)) || "(untitled)";
      const links = asArray(raw.link as Record<string, unknown> | Record<string, unknown>[] | string | string[]);
      let url = "";
      for (const l of links) {
        if (typeof l === "string") {
          url = l;
          break;
        }
        if (l && typeof l === "object") {
          const rec = l as Record<string, unknown>;
          const href = typeof rec["@_href"] === "string" ? rec["@_href"] : "";
          const rel = typeof rec["@_rel"] === "string" ? rec["@_rel"] : "alternate";
          if (href && (rel === "alternate" || !url)) url = href;
        }
      }
      const id = textOf(raw.id).trim();
      const rawBody = textOf(raw.summary) || textOf(raw.content) || "";
      const categories = asArray(raw.category as Record<string, unknown> | Record<string, unknown>[] | string | string[])
        .map((c) => {
          if (typeof c === "string") return c;
          const rec = c as Record<string, unknown>;
          return String(rec["@_term"] ?? rec["@_label"] ?? textOf(c));
        })
        .map(stripHtml)
        .filter(Boolean);
      const summary = truncateSummary(rawBody, 300);
      const key = id || url || title;
      if (!key) continue;
      out.push({
        key,
        title,
        url,
        summary,
        publishedAt: parseIsoDate(textOf(raw.updated) || textOf(raw.published)),
        categories,
        cves: extractCves(title, rawBody, categories.join(" ")),
      });
    }
  }

  return out;
}

export function parseCisaKevJson(jsonText: string, limit = 30): NormalizedFeedItem[] {
  const data = JSON.parse(jsonText) as {
    vulnerabilities?: Array<{
      cveID?: string;
      vendorProject?: string;
      product?: string;
      vulnerabilityName?: string;
      dateAdded?: string;
      shortDescription?: string;
      requiredAction?: string;
      knownRansomwareCampaignUse?: string;
    }>;
  };
  const vulns = [...(data.vulnerabilities ?? [])];
  vulns.sort((a, b) => (b.dateAdded ?? "").localeCompare(a.dateAdded ?? ""));
  return vulns.slice(0, limit).map((v) => {
    const cve = (v.cveID ?? "").toUpperCase();
    const title = `${cve}: ${v.vendorProject ?? ""} ${v.product ?? ""} — ${v.vulnerabilityName ?? ""}`.trim();
    const desc = [
      v.shortDescription ?? "",
      v.requiredAction ? `Action: ${v.requiredAction}` : "",
      v.knownRansomwareCampaignUse === "Known" ? "Ransomware: Known" : "",
    ]
      .filter(Boolean)
      .join(" ");
    return {
      key: cve || title,
      title,
      url: cve
        ? `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${encodeURIComponent(cve)}`
        : "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
      summary: truncateSummary(desc, 300),
      publishedAt: parseIsoDate(v.dateAdded),
      categories: ["KEV", v.vendorProject ?? ""].filter(Boolean),
      cves: extractCves(cve, title, desc),
      severity: "CRITICAL",
    };
  });
}

export function parseBugzillaJson(jsonText: string): NormalizedFeedItem[] {
  const data = JSON.parse(jsonText) as {
    bugs?: Array<{
      id?: number;
      summary?: string;
      status?: string;
      component?: string;
      last_change_time?: string;
      creation_time?: string;
    }>;
  };
  return (data.bugs ?? []).map((b) => {
    const id = String(b.id ?? "");
    const title = `Bug ${id}: ${b.summary ?? "(no summary)"}`;
    const desc = `${b.component ?? "CA Program"} · Status: ${b.status ?? "OPEN"}`;
    return {
      key: `bugzilla-${id}`,
      title,
      url: `https://bugzilla.mozilla.org/show_bug.cgi?id=${id}`,
      summary: truncateSummary(desc, 300),
      publishedAt: parseIsoDate(b.last_change_time ?? b.creation_time),
      categories: [b.component ?? "CA Program", b.status ?? ""].filter(Boolean),
      cves: extractCves(title, desc),
    };
  });
}

export function parseGhsaJson(jsonText: string): NormalizedFeedItem[] {
  const rows = JSON.parse(jsonText) as Array<{
    ghsa_id?: string;
    cve_id?: string | null;
    html_url?: string;
    summary?: string;
    description?: string;
    severity?: string;
    published_at?: string;
    vulnerabilities?: Array<{
      package?: { ecosystem?: string; name?: string };
    }>;
  }>;
  return (Array.isArray(rows) ? rows : []).map((r) => {
    const pkgs = (r.vulnerabilities ?? [])
      .map((v) => v.package?.name)
      .filter((p): p is string => Boolean(p));
    const uniquePkgs = [...new Set(pkgs)];
    const sev = (r.severity ?? "unknown").toUpperCase();
    const prefix = uniquePkgs.length > 0 ? `[${sev}] ${uniquePkgs.slice(0, 3).join(", ")}: ` : `[${sev}] `;
    const title = `${prefix}${r.summary ?? r.ghsa_id ?? "(untitled)"}`;
    const rawDesc = r.description || r.summary || "";
    return {
      key: r.ghsa_id || r.html_url || title,
      title,
      url: r.html_url ?? "",
      summary: truncateSummary(rawDesc, 300),
      publishedAt: parseIsoDate(r.published_at),
      categories: [sev, ...uniquePkgs],
      cves: extractCves(r.cve_id ?? "", title, rawDesc),
      severity: sev,
    };
  });
}

export function parseFeedPayload(format: FeedFormat, body: string): NormalizedFeedItem[] {
  switch (format) {
    case "rss-atom":
      return parseRssOrAtom(body);
    case "cisa-kev-json":
      return parseCisaKevJson(body);
    case "bugzilla-json":
      return parseBugzillaJson(body);
    case "ghsa-json":
      return parseGhsaJson(body);
  }
}

export async function fetchFeed(
  feed: FeedSpec,
  fetchImpl: typeof fetch = fetch,
): Promise<NormalizedFeedItem[]> {
  const headers: Record<string, string> = {
    "user-agent": "security-feed-bot/0.1 (+https://github.com/HoneySpoons)",
    accept:
      feed.format === "rss-atom"
        ? "application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.5"
        : "application/json",
  };
  const res = await fetchImpl(feed.url, {
    headers,
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${feed.url}`);
  }
  const body = await res.text();
  return parseFeedPayload(feed.format, body);
}
