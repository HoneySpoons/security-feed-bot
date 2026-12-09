export interface DiscordEmbedField {
  name: string;
  value: string;
  inline?: boolean;
}

export interface DiscordEmbed {
  title: string;
  url?: string;
  description?: string;
  color: number;
  fields?: DiscordEmbedField[];
  footer?: { text: string };
  timestamp?: string;
}

export interface AlertItem {
  feedName: string;
  title: string;
  url: string;
  summary: string;
  publishedAt?: string;
  cves: readonly string[];
  severity?: string;
  matchedReason?: string;
  urgentReason?: string;
}

function formatUrgentReason(reason: string): string {
  if (reason === "cisa-kev:actively-exploited") return "Actively Exploited (CISA KEV)";
  if (reason === "severity:critical") return "CRITICAL Severity";
  if (reason.startsWith("keyword:")) return `Keyword: \`${reason.slice("keyword:".length)}\``;
  return reason;
}

export function buildDiscordEmbed(item: AlertItem, color: number): DiscordEmbed {
  const fields: DiscordEmbedField[] = [];
  if (item.urgentReason) {
    fields.push({
      name: "Escalation",
      value: formatUrgentReason(item.urgentReason),
      inline: true,
    });
  }
  if (item.cves.length > 0) {
    fields.push({
      name: item.cves.length === 1 ? "CVE" : "CVEs",
      value: item.cves.slice(0, 10).map((c) => `\`${c}\``).join(" · "),
      inline: true,
    });
  }
  if (item.severity) {
    fields.push({
      name: "Severity",
      value: item.severity.toUpperCase(),
      inline: true,
    });
  }
  if (item.matchedReason && item.matchedReason.startsWith("watchlist:")) {
    fields.push({
      name: "Watchlist Hit",
      value: `\`${item.matchedReason.slice("watchlist:".length)}\``,
      inline: true,
    });
  }

  const rawTitle = item.urgentReason ? `[URGENT] ${item.title}` : item.title;
  const embed: DiscordEmbed = {
    title: rawTitle.slice(0, 250),
    url: item.url || undefined,
    description: item.summary ? item.summary.slice(0, 300) : undefined,
    color,
    footer: { text: item.feedName },
    timestamp: item.publishedAt,
  };
  if (fields.length > 0) embed.fields = fields;
  return embed;
}

export interface DiscordSenderOptions {
  fetchImpl?: typeof fetch;
  sleepImpl?: (ms: number) => Promise<void>;
  spacingMs?: number;
  maxRetries?: number;
}

const defaultSleep = (ms: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Sends Discord webhook embeds with mandatory pacing (default 1,000 ms between calls)
 * and HTTP 429 Retry-After backoff. Never throws on transient delivery failure; returns
 * true ONLY on 200/204 so callers only mark an item seen after confirmed delivery.
 */
export class DiscordWebhookClient {
  private readonly fetchImpl: typeof fetch;
  private readonly sleepImpl: (ms: number) => Promise<void>;
  private readonly spacingMs: number;
  private readonly maxRetries: number;
  private lastSentAt = 0;

  constructor(opts: DiscordSenderOptions = {}) {
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.sleepImpl = opts.sleepImpl ?? defaultSleep;
    this.spacingMs = opts.spacingMs ?? 1000;
    this.maxRetries = opts.maxRetries ?? 3;
  }

  async sendEmbed(webhookUrl: string, embed: DiscordEmbed): Promise<boolean> {
    const now = Date.now();
    const waitMs = this.lastSentAt + this.spacingMs - now;
    if (waitMs > 0) {
      await this.sleepImpl(waitMs);
    }

    const payload = JSON.stringify({ embeds: [embed] });

    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      this.lastSentAt = Date.now();
      let res: Response;
      try {
        res = await this.fetchImpl(webhookUrl, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: payload,
          signal: AbortSignal.timeout(15_000),
        });
      } catch (err) {
        console.error(`[discord] network error sending embed (${embed.title}):`, err);
        return false;
      }

      if (res.status === 200 || res.status === 204) {
        return true;
      }

      if (res.status === 429 && attempt < this.maxRetries) {
        const retryAfterRaw = res.headers.get("retry-after");
        let backoffMs = 2000;
        if (retryAfterRaw) {
          const parsed = Number(retryAfterRaw);
          if (Number.isFinite(parsed) && parsed > 0) {
            // Discord returns Retry-After in seconds (sometimes fractional)
            backoffMs = parsed > 100 ? Math.ceil(parsed) : Math.ceil(parsed * 1000) + 150;
          }
        } else {
          try {
            const body = (await res.json()) as { retry_after?: number };
            if (typeof body.retry_after === "number" && body.retry_after > 0) {
              backoffMs = Math.ceil(body.retry_after * 1000) + 150;
            }
          } catch {
            /* keep default backoff */
          }
        }
        console.warn(`[discord] 429 rate limited; backing off ${backoffMs}ms (attempt ${attempt + 1})`);
        await this.sleepImpl(backoffMs);
        continue;
      }

      const errText = await res.text().catch(() => "");
      console.error(`[discord] webhook returned HTTP ${res.status}: ${errText.slice(0, 200)}`);
      return false;
    }

    return false;
  }
}
