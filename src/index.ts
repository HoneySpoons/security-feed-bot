import {
  CHANNELS,
  loadConfig,
  resolvePrimaryWebhook,
  URGENT_COLOR,
  type AppConfig,
  type FeedSpec,
} from "./config";
import { openSeenStore, type SeenStore } from "./db";
import { buildDiscordEmbed, DiscordWebhookClient } from "./discord";
import { evaluateFilter, evaluateUrgency } from "./filter";
import { fetchFeed } from "./parser";

export interface PollStats {
  feedId: string;
  fetched: number;
  posted: number;
  escalated: number;
  filtered: number;
  seeded: number;
  skippedSeen: number;
  failedDelivery: number;
  error?: string;
}

export async function pollFeed(
  feed: FeedSpec,
  cfg: AppConfig,
  store: SeenStore,
  discord: DiscordWebhookClient,
  opts: { seedOnly?: boolean; fetchImpl?: typeof fetch } = {},
): Promise<PollStats> {
  const stats: PollStats = {
    feedId: feed.id,
    fetched: 0,
    posted: 0,
    escalated: 0,
    filtered: 0,
    seeded: 0,
    skippedSeen: 0,
    failedDelivery: 0,
  };

  let items;
  try {
    items = await fetchFeed(feed, opts.fetchImpl);
  } catch (err) {
    stats.error = err instanceof Error ? err.message : String(err);
    console.error(`[feed:${feed.id}] fetch/parse failed: ${stats.error}`);
    return stats;
  }

  stats.fetched = items.length;
  const channel = CHANNELS[feed.channel];
  const primaryWebhook = resolvePrimaryWebhook(feed, cfg);
  const urgentWebhook = cfg.webhooks.urgent;
  const primaryCheckpointId = `${feed.id}:primary`;

  // Process oldest-first so Discord posts read chronologically
  const ordered = [...items].reverse();

  for (const item of ordered) {
    if (store.isSeen(feed.id, item.key)) {
      stats.skippedSeen++;
      continue;
    }

    if (opts.seedOnly) {
      store.markSeen(feed.id, item.key, { title: item.title, url: item.url, status: "seeded" });
      stats.seeded++;
      continue;
    }

    const decision = evaluateFilter(feed.filterMode, item, cfg.filter);
    if (!decision.allow) {
      store.markSeen(feed.id, item.key, { title: item.title, url: item.url, status: "filtered" });
      stats.filtered++;
      continue;
    }

    const urgency = evaluateUrgency(item, {
      alwaysUrgent: feed.alwaysUrgent,
      urgentKeywords: cfg.filter.urgentKeywords,
    });
    const needsUrgent =
      urgency.urgent && Boolean(urgentWebhook) && urgentWebhook !== primaryWebhook;

    if (!primaryWebhook && !needsUrgent) {
      console.warn(
        `[feed:${feed.id}] neither ${channel.envVar} nor WEBHOOK_FEED is configured; skipping "${item.title}"`,
      );
      stats.failedDelivery++;
      continue;
    }

    let primaryDone = !primaryWebhook || store.isSeen(primaryCheckpointId, item.key);
    if (!primaryDone && primaryWebhook) {
      const embed = buildDiscordEmbed(
        {
          feedName: feed.name,
          title: item.title,
          url: item.url,
          summary: item.summary,
          publishedAt: item.publishedAt,
          cves: item.cves,
          severity: item.severity,
          matchedReason: decision.reason,
          // If WEBHOOK_URGENT equals primaryWebhook, surface the urgent badge directly on the single post
          urgentReason:
            urgency.urgent && urgentWebhook === primaryWebhook ? urgency.reason : undefined,
        },
        urgency.urgent && urgentWebhook === primaryWebhook ? URGENT_COLOR : channel.color,
      );
      const delivered = await discord.sendEmbed(primaryWebhook, embed);
      if (delivered) {
        primaryDone = true;
        stats.posted++;
      } else {
        stats.failedDelivery++;
        continue;
      }
    }

    if (needsUrgent && urgentWebhook) {
      const urgentEmbed = buildDiscordEmbed(
        {
          feedName: feed.name,
          title: item.title,
          url: item.url,
          summary: item.summary,
          publishedAt: item.publishedAt,
          cves: item.cves,
          severity: item.severity,
          matchedReason: decision.reason,
          urgentReason: urgency.reason,
        },
        URGENT_COLOR,
      );
      const escalated = await discord.sendEmbed(urgentWebhook, urgentEmbed);
      if (!escalated) {
        // Remember primary succeeded so retry sends ONLY the urgent escalation without double-posting
        if (primaryWebhook) {
          store.markSeen(primaryCheckpointId, item.key, {
            title: item.title,
            url: item.url,
            status: "posted",
          });
        }
        stats.failedDelivery++;
        continue;
      }
      stats.escalated++;
    }

    store.markSeen(feed.id, item.key, {
      title: item.title,
      url: item.url,
      status: "posted",
    });
  }

  return stats;
}

export async function runOnce(
  cfg: AppConfig,
  store: SeenStore,
  discord: DiscordWebhookClient,
  opts: { seedIfEmpty?: boolean; fetchImpl?: typeof fetch } = {},
): Promise<{ mode: "seeded" | "polled"; posted: number; escalated: number; seeded: number; errors: number }> {
  if (opts.seedIfEmpty && store.countSeen() === 0) {
    console.log(`[once] database is empty (${cfg.dbPath}); seeding silently to prevent backlog flood...`);
    let seeded = 0;
    let errors = 0;
    for (const feed of cfg.feeds) {
      const s = await pollFeed(feed, cfg, store, discord, { seedOnly: true, fetchImpl: opts.fetchImpl });
      if (s.error) {
        errors++;
      } else {
        seeded += s.seeded;
      }
    }
    console.log(`[once] initial seed done: seeded=${seeded} total_in_db=${store.countSeen()} feed_errors=${errors}`);
    return { mode: "seeded", posted: 0, escalated: 0, seeded, errors };
  }

  let posted = 0;
  let escalated = 0;
  let filtered = 0;
  let failed = 0;
  let errors = 0;
  for (const feed of cfg.feeds) {
    const s = await pollFeed(feed, cfg, store, discord, { fetchImpl: opts.fetchImpl });
    if (s.error) {
      errors++;
      continue;
    }
    posted += s.posted;
    escalated += s.escalated;
    filtered += s.filtered;
    failed += s.failedDelivery;
    if (s.posted > 0 || s.escalated > 0 || s.filtered > 0 || s.failedDelivery > 0) {
      console.log(
        `[once:${feed.id}] fetched=${s.fetched} posted=${s.posted} escalated=${s.escalated} filtered=${s.filtered} failed=${s.failedDelivery}`,
      );
    }
  }
  console.log(
    `[once] done: feeds=${cfg.feeds.length} posted=${posted} escalated=${escalated} filtered=${filtered} failed=${failed} feed_errors=${errors} total_in_db=${store.countSeen()}`,
  );
  return { mode: "polled", posted, escalated, seeded: 0, errors };
}

async function runSeed(cfg: AppConfig, store: SeenStore, discord: DiscordWebhookClient): Promise<void> {
  console.log(`[seed] seeding ${cfg.feeds.length} feeds into ${cfg.dbPath}...`);
  let totalSeeded = 0;
  let errors = 0;
  for (const feed of cfg.feeds) {
    const s = await pollFeed(feed, cfg, store, discord, { seedOnly: true });
    if (s.error) {
      errors++;
      console.error(`  [ERR] ${feed.id}: ${s.error}`);
    } else {
      totalSeeded += s.seeded;
      console.log(
        `  [OK]  ${feed.id}: fetched=${s.fetched} seeded=${s.seeded} already_seen=${s.skippedSeen}`,
      );
    }
  }
  console.log(`[seed] done: newly_seeded=${totalSeeded} total_in_db=${store.countSeen()} feed_errors=${errors}`);
}

async function runTestWebhooks(cfg: AppConfig, discord: DiscordWebhookClient): Promise<number> {
  const targets: { label: string; envVar: string; url: string | undefined; color: number; desc: string }[] = [
    {
      label: "Primary Security Feed",
      envVar: "WEBHOOK_FEED",
      url: cfg.webhooks.feed,
      color: 0x3498db,
      desc: "Default feed channel connected. All configured security feeds without a channel override will post here.",
    },
    {
      label: "Urgent Security Escalation",
      envVar: "WEBHOOK_URGENT",
      url: cfg.webhooks.urgent,
      color: URGENT_COLOR,
      desc: "Urgent escalation channel connected. Actively exploited (CISA KEV), CRITICAL advisories, and zero-day alerts will be cross-posted here.",
    },
    ...Object.values(CHANNELS).map((ch) => ({
      label: ch.name,
      envVar: ch.envVar,
      url: cfg.webhooks[ch.key],
      color: ch.color,
      desc: `Category override connected for ${ch.name}.`,
    })),
  ];

  let ok = 0;
  let failed = 0;
  let skipped = 0;
  for (const target of targets) {
    if (!target.url) {
      console.log(`  [SKIP] ${target.label} (${target.envVar} not configured)`);
      skipped++;
      continue;
    }
    const sent = await discord.sendEmbed(target.url, {
      title: `Webhook verified: ${target.label}`,
      description: target.desc,
      color: target.color,
      footer: { text: "security-feed-bot · --test-webhook" },
      timestamp: new Date().toISOString(),
    });
    if (sent) {
      console.log(`  [OK]   ${target.label} (${target.envVar})`);
      ok++;
    } else {
      console.error(`  [FAIL] ${target.label} (${target.envVar})`);
      failed++;
    }
  }
  console.log(`[test-webhook] ok=${ok} failed=${failed} skipped=${skipped}`);
  if (ok === 0 && failed === 0) {
    console.warn("[test-webhook] no webhooks configured — set WEBHOOK_FEED (and optional WEBHOOK_URGENT) in .env");
  }
  return failed > 0 ? 1 : 0;
}

async function runDaemon(cfg: AppConfig, store: SeenStore, discord: DiscordWebhookClient): Promise<void> {
  const mode = cfg.webhooks.feed
    ? cfg.webhooks.urgent
      ? "single-channel + urgent escalation"
      : "single-channel"
    : "per-category channels";
  console.log(
    `[daemon] starting security-feed-bot (${cfg.feeds.length} feeds, mode=${mode}, db=${cfg.dbPath}, watchlist=${cfg.filter.watchlistKeywords.length} terms)`,
  );

  const timers: ReturnType<typeof setInterval>[] = [];
  const inFlight = new Set<string>();

  const tick = async (feed: FeedSpec) => {
    if (inFlight.has(feed.id)) return;
    inFlight.add(feed.id);
    try {
      const s = await pollFeed(feed, cfg, store, discord);
      if (!s.error && (s.posted > 0 || s.escalated > 0 || s.filtered > 0 || s.failedDelivery > 0)) {
        console.log(
          `[poll:${feed.id}] fetched=${s.fetched} posted=${s.posted} escalated=${s.escalated} filtered=${s.filtered} failed=${s.failedDelivery}`,
        );
      }
    } finally {
      inFlight.delete(feed.id);
    }
  };

  for (const feed of cfg.feeds) {
    void tick(feed);
    const timer = setInterval(() => void tick(feed), feed.intervalMinutes * 60_000);
    timers.push(timer);
  }

  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[daemon] received ${signal}; shutting down cleanly...`);
    for (const t of timers) clearInterval(t);
    store.close();
    process.exit(0);
  };

  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
}

async function main(): Promise<void> {
  const args = new Set(process.argv.slice(2));
  const cfg = loadConfig();
  const discord = new DiscordWebhookClient();

  if (args.has("--test-webhook")) {
    const code = await runTestWebhooks(cfg, discord);
    process.exit(code);
  }

  const store = openSeenStore(cfg.dbPath);

  if (args.has("--seed")) {
    try {
      await runSeed(cfg, store, discord);
    } finally {
      store.close();
    }
    return;
  }

  if (args.has("--once")) {
    try {
      await runOnce(cfg, store, discord, { seedIfEmpty: args.has("--seed-if-empty") });
    } finally {
      store.close();
    }
    return;
  }

  await runDaemon(cfg, store, discord);
}

if (import.meta.main) {
  main().catch((err) => {
    console.error("[fatal]", err);
    process.exit(1);
  });
}
