import type { FilterConfig, FilterMode } from "./filter";

export type ChannelKey = "cisa" | "tls" | "infra" | "ecosystem";

export type FeedFormat = "rss-atom" | "cisa-kev-json" | "bugzilla-json" | "ghsa-json";

export interface ChannelSpec {
  key: ChannelKey;
  name: string;
  envVar: string;
  color: number;
}

export interface FeedSpec {
  id: string;
  name: string;
  url: string;
  format: FeedFormat;
  channel: ChannelKey;
  intervalMinutes: number;
  filterMode: FilterMode;
  alwaysUrgent?: boolean;
}

export const URGENT_COLOR = 0xed4245;

export const CHANNELS: Record<ChannelKey, ChannelSpec> = {
  cisa: {
    key: "cisa",
    name: "#cisa-kev-alerts",
    envVar: "WEBHOOK_CISA",
    color: 0xed4245,
  },
  tls: {
    key: "tls",
    name: "#ca-and-tls-trust",
    envVar: "WEBHOOK_TLS",
    color: 0xfee75c,
  },
  infra: {
    key: "infra",
    name: "#edge-and-infra",
    envVar: "WEBHOOK_INFRA",
    color: 0x3498db,
  },
  ecosystem: {
    key: "ecosystem",
    name: "#ecosystem-cves",
    envVar: "WEBHOOK_ECOSYSTEM",
    color: 0x5865f2,
  },
};

export const DEFAULT_WATCHLIST_KEYWORDS = [
  "cloudflared",
  "quiche",
  "tokio",
  "axum",
  "bun",
  "sqlite",
  "openssl",
  "openssh",
  "rustls",
  "webrtc",
  "mediasoup",
] as const;

export const DEFAULT_URGENT_KEYWORDS = [
  "zero-day",
  "0-day",
  "actively exploited",
  "emergency directive",
  "unauthenticated rce",
  "remote code execution",
  "ca compromise",
  "certificate revocation",
] as const;

export const BASE_FEEDS: readonly FeedSpec[] = [
  {
    id: "cisa-advisories",
    name: "CISA Cybersecurity Advisories",
    url: "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    format: "rss-atom",
    channel: "cisa",
    intervalMinutes: 15,
    filterMode: "all",
  },
  {
    id: "cisa-kev",
    name: "CISA Known Exploited Vulnerabilities (KEV)",
    url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    format: "cisa-kev-json",
    channel: "cisa",
    intervalMinutes: 15,
    filterMode: "all",
    alwaysUrgent: true,
  },
  {
    id: "cloudflare-security",
    name: "Cloudflare Security Blog",
    url: "https://blog.cloudflare.com/tag/security/rss/",
    format: "rss-atom",
    channel: "infra",
    intervalMinutes: 30,
    filterMode: "all",
  },
  {
    id: "zdi-published",
    name: "Zero Day Initiative (Published)",
    url: "https://www.zerodayinitiative.com/rss/published/",
    format: "rss-atom",
    channel: "infra",
    intervalMinutes: 30,
    filterMode: "all",
  },
  {
    id: "mozilla-ca-bugzilla",
    name: "Mozilla CA Program (Bugzilla)",
    url: "https://bugzilla.mozilla.org/rest/bug?product=CA%20Program&limit=25&order=changeddate%20DESC&include_fields=id,summary,status,component,last_change_time,creation_time",
    format: "bugzilla-json",
    channel: "tls",
    intervalMinutes: 60,
    filterMode: "all",
  },
  {
    id: "ghsa-rust",
    name: "GHSA — Rust Ecosystem",
    url: "https://api.github.com/advisories?ecosystem=rust&per_page=30",
    format: "ghsa-json",
    channel: "ecosystem",
    intervalMinutes: 60,
    filterMode: "ghsa-severity-or-watchlist",
  },
  {
    id: "ghsa-npm",
    name: "GHSA — npm / JS Ecosystem",
    url: "https://api.github.com/advisories?ecosystem=npm&per_page=30",
    format: "ghsa-json",
    channel: "ecosystem",
    intervalMinutes: 60,
    filterMode: "ghsa-severity-or-watchlist",
  },
];

export interface WebhookConfig extends Partial<Record<ChannelKey, string>> {
  /** Default single-channel feed webhook (used when a category-specific webhook is unset). */
  feed?: string;
  /** Optional escalation channel (e.g. #security) for actively exploited / CRITICAL / zero-day alerts. */
  urgent?: string;
}

export interface AppConfig {
  dbPath: string;
  webhooks: WebhookConfig;
  filter: FilterConfig;
  feeds: FeedSpec[];
}

function parseCsvList(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s.length > 0);
}

function cleanWebhook(raw: string | undefined): string | undefined {
  const v = raw?.trim();
  if (!v || v.includes("REPLACE_ME")) return undefined;
  return v;
}

export function resolvePrimaryWebhook(feed: FeedSpec, cfg: AppConfig): string | undefined {
  return cfg.webhooks[feed.channel] ?? cfg.webhooks.feed;
}

export function loadConfig(env: Record<string, string | undefined> = process.env): AppConfig {
  const watchlistRaw = env.WATCHLIST_KEYWORDS;
  const watchlistKeywords =
    watchlistRaw !== undefined ? parseCsvList(watchlistRaw) : [...DEFAULT_WATCHLIST_KEYWORDS];
  const ignoreKeywords = parseCsvList(env.IGNORE_KEYWORDS);
  const urgentRaw = env.URGENT_KEYWORDS;
  const urgentKeywords =
    urgentRaw !== undefined ? parseCsvList(urgentRaw) : [...DEFAULT_URGENT_KEYWORDS];

  const webhooks: WebhookConfig = {
    feed: cleanWebhook(env.WEBHOOK_FEED),
    urgent: cleanWebhook(env.WEBHOOK_URGENT),
    cisa: cleanWebhook(env.WEBHOOK_CISA),
    tls: cleanWebhook(env.WEBHOOK_TLS),
    infra: cleanWebhook(env.WEBHOOK_INFRA),
    ecosystem: cleanWebhook(env.WEBHOOK_ECOSYSTEM),
  };

  const feeds: FeedSpec[] = [...BASE_FEEDS];
  const crtDomains = parseCsvList(env.CRT_SH_DOMAINS);
  for (const domain of crtDomains) {
    feeds.push({
      id: `crtsh-${domain}`,
      name: `crt.sh CT Monitor (${domain})`,
      url: `https://crt.sh/atom?q=${encodeURIComponent(domain)}`,
      format: "rss-atom",
      channel: "tls",
      intervalMinutes: 60,
      filterMode: "all",
    });
  }

  return {
    dbPath: env.DB_PATH?.trim() || "./data/seen_items.db",
    webhooks,
    filter: { watchlistKeywords, ignoreKeywords, urgentKeywords },
    feeds,
  };
}
