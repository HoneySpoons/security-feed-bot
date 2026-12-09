import { Database } from "bun:sqlite";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";

export type SeenStatus = "posted" | "filtered" | "seeded";

export interface SeenStore {
  isSeen(feedId: string, itemKey: string): boolean;
  markSeen(feedId: string, itemKey: string, meta: { title: string; url: string; status: SeenStatus }): void;
  countSeen(feedId?: string): number;
  close(): void;
}

export function openSeenStore(dbPath: string): SeenStore {
  if (dbPath !== ":memory:") {
    mkdirSync(dirname(dbPath), { recursive: true });
  }
  const db = new Database(dbPath, { create: true });
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    CREATE TABLE IF NOT EXISTS seen_items (
      feed_id   TEXT NOT NULL,
      item_key  TEXT NOT NULL,
      title     TEXT NOT NULL,
      url       TEXT NOT NULL,
      status    TEXT NOT NULL CHECK (status IN ('posted', 'filtered', 'seeded')),
      seen_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
      PRIMARY KEY (feed_id, item_key)
    );
    CREATE INDEX IF NOT EXISTS idx_seen_items_seen_at ON seen_items (seen_at);
  `);

  const stmtCheck = db.query<{ one: number }, [string, string]>(
    "SELECT 1 AS one FROM seen_items WHERE feed_id = ?1 AND item_key = ?2 LIMIT 1",
  );
  const stmtInsert = db.query<void, [string, string, string, string, SeenStatus]>(
    `INSERT OR IGNORE INTO seen_items (feed_id, item_key, title, url, status)
     VALUES (?1, ?2, ?3, ?4, ?5)`,
  );
  const stmtCountAll = db.query<{ n: number }, []>("SELECT COUNT(*) AS n FROM seen_items");
  const stmtCountFeed = db.query<{ n: number }, [string]>(
    "SELECT COUNT(*) AS n FROM seen_items WHERE feed_id = ?1",
  );

  return {
    isSeen(feedId, itemKey) {
      return stmtCheck.get(feedId, itemKey) !== null;
    },
    markSeen(feedId, itemKey, meta) {
      stmtInsert.run(feedId, itemKey, meta.title, meta.url, meta.status);
    },
    countSeen(feedId) {
      const row = feedId ? stmtCountFeed.get(feedId) : stmtCountAll.get();
      return row?.n ?? 0;
    },
    close() {
      if (dbPath !== ":memory:") {
        try {
          db.exec("PRAGMA wal_checkpoint(TRUNCATE);");
        } catch {
          /* ignore checkpoint error on readonly/closing handle */
        }
      }
      db.close();
    },
  };
}
