export type FilterMode = "all" | "ghsa-severity-or-watchlist";

export interface FilterConfig {
  watchlistKeywords: readonly string[];
  ignoreKeywords: readonly string[];
  urgentKeywords: readonly string[];
}

export interface FilterInput {
  title: string;
  summary: string;
  categories: readonly string[];
  severity?: string;
}

export interface FilterDecision {
  allow: boolean;
  reason: string;
  matchedKeyword?: string;
}

export interface UrgencyDecision {
  urgent: boolean;
  reason?: string;
}

const HIGH_SEVERITY_RE = /\b(critical|high)\b/i;

export function evaluateFilter(
  mode: FilterMode,
  item: FilterInput,
  cfg: Pick<FilterConfig, "watchlistKeywords" | "ignoreKeywords">,
): FilterDecision {
  const haystack = [item.title, item.summary, ...item.categories, item.severity ?? ""]
    .join(" ")
    .toLowerCase();

  for (const kw of cfg.ignoreKeywords) {
    if (kw && haystack.includes(kw)) {
      return { allow: false, reason: `ignored:${kw}`, matchedKeyword: kw };
    }
  }

  if (mode === "all") {
    return { allow: true, reason: "mode:all" };
  }

  // Watchlist always overrides severity threshold on GHSA feeds
  for (const kw of cfg.watchlistKeywords) {
    if (kw && haystack.includes(kw)) {
      return { allow: true, reason: `watchlist:${kw}`, matchedKeyword: kw };
    }
  }

  const severityText = [item.severity ?? "", item.title, item.summary, ...item.categories].join(" ");
  if (HIGH_SEVERITY_RE.test(severityText)) {
    return { allow: true, reason: "severity:high-or-critical" };
  }

  return { allow: false, reason: "below-severity-threshold" };
}

export function evaluateUrgency(
  item: FilterInput,
  opts: { alwaysUrgent?: boolean; urgentKeywords: readonly string[] },
): UrgencyDecision {
  if (opts.alwaysUrgent) {
    return { urgent: true, reason: "cisa-kev:actively-exploited" };
  }

  if (item.severity?.trim().toUpperCase() === "CRITICAL") {
    return { urgent: true, reason: "severity:critical" };
  }

  const haystack = [item.title, item.summary, ...item.categories].join(" ").toLowerCase();
  for (const kw of opts.urgentKeywords) {
    if (kw && haystack.includes(kw)) {
      return { urgent: true, reason: `keyword:${kw}` };
    }
  }

  return { urgent: false };
}
