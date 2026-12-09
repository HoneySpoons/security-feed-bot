# security-feed-bot

Lightweight, deterministic TypeScript (Bun) background worker that polls high-signal security feeds, filters ecosystem noise, deduplicates in SQLite (`bun:sqlite`), and routes color-coded embeds with extracted `CVE-YYYY-NNNNN` fields to Discord webhooks.

## Routing Modes

### Recommended: Single Feed + Urgent Escalation
Route all feeds into one quiet feed channel (`WEBHOOK_FEED`, e.g. `#security-feed`) while keeping color-coded category bars, and automatically cross-post urgent alerts to your main security channel (`WEBHOOK_URGENT`, e.g. `#security`):

- **Escalated to `WEBHOOK_URGENT` (with `[URGENT]` badge):**
  - Every **CISA KEV** entry (confirmed actively exploited in the wild)
  - Any **CRITICAL** GHSA advisory
  - Any item matching `URGENT_KEYWORDS` (`zero-day`, `0-day`, `actively exploited`, `emergency directive`, `unauthenticated rce`, `remote code execution`, `ca compromise`, `certificate revocation`)

### Optional: Per-Category Channels
Set any of `WEBHOOK_CISA`, `WEBHOOK_TLS`, `WEBHOOK_INFRA`, or `WEBHOOK_ECOSYSTEM` to route that category to its own dedicated channel instead of `WEBHOOK_FEED`.

## Sources

| Category | Embed Color | Optional Override | Sources | Filter |
|---|---|---|---|---|
| CISA & KEV | Red (`#ED4245`) | `WEBHOOK_CISA` | CISA Advisories RSS + CISA KEV Catalog JSON (15 min) | All items (`cisa-kev` always escalates) |
| CA & TLS Trust | Amber (`#FEE75C`) | `WEBHOOK_TLS` | Mozilla CA Program Bugzilla (+ optional `CRT_SH_DOMAINS`, 60 min) | All items |
| Edge & Infra | Blue (`#3498DB`) | `WEBHOOK_INFRA` | Cloudflare Security Blog RSS + Zero Day Initiative Published RSS (30 min) | All items |
| Ecosystem CVEs | Blurple (`#5865F2`) | `WEBHOOK_ECOSYSTEM` | GitHub Security Advisories — Rust & npm (60 min) | `CRITICAL`/`HIGH` or `WATCHLIST_KEYWORDS` |

## Setup

```bash
cp .env.example .env
# Paste WEBHOOK_FEED (and optional WEBHOOK_URGENT) into .env
mkdir -p data
```

## Podman Compose Commands (rootless)

Uses `compose.podman.yaml` (`userns_mode: keep-id`) so container UID `1000` can write SQLite WAL files to `./data` on rootless Podman:

```bash
# 1. Seed SQLite with current items without spamming Discord
podman compose -f compose.yaml -f compose.podman.yaml run --rm security-feed-bot bun run src/index.ts --seed

# 2. Send one test embed to each configured Discord webhook
podman compose -f compose.yaml -f compose.podman.yaml run --rm security-feed-bot bun run src/index.ts --test-webhook

# 3. Start the background daemon
podman compose -f compose.yaml -f compose.podman.yaml up -d
```

## Docker Compose Commands

```bash
# 1. Seed SQLite with current items without spamming Discord
docker compose run --rm security-feed-bot bun run src/index.ts --seed

# 2. Send one test embed to each configured Discord webhook
docker compose run --rm security-feed-bot bun run src/index.ts --test-webhook

# 3. Start the background daemon
docker compose up -d
```

*(Note: on SELinux-enforcing hosts, change `./data:/app/data` to `./data:/app/data:Z` in `compose.yaml`.)*

## Local Bun Commands

```bash
bun install
bun test
bun run typecheck
bun run seed
bun run test-webhook
bun run start
```

## Security Posture
- Single runtime dependency (`fast-xml-parser`); uses Bun built-in `fetch` and `bun:sqlite`.
- Runs as non-root UID `1000` inside a `read_only: true` Alpine container (`no-new-privileges:true`).
- Uses channel-scoped Discord webhooks (zero bot token, zero OAuth permissions, cannot read server messages).
- Marks items seen in SQLite only after confirmed HTTP `200`/`204` delivery, with 1,000 ms pacing and HTTP `429 Retry-After` backoff.

## License
MIT — see [LICENSE](./LICENSE).
