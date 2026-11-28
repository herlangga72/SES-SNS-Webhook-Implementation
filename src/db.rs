use crate::ses::TraceRecord;
use libsql::{params, Builder, Connection};
use tracing::{debug, info, warn};

#[derive(Clone)]
pub struct TraceDb {
    conn: Connection,
}

impl TraceDb {
    pub async fn open(path: &str) -> Result<Self, libsql::Error> {
        let db = Builder::new_local(path).build().await?;
        let conn = db.connect()?;

        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA busy_timeout = 5000;
            PRAGMA temp_store = MEMORY;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS ses_traces (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                sns_message_id  TEXT NOT NULL UNIQUE,
                message_id      TEXT NOT NULL,
                event_type      TEXT NOT NULL,
                source          TEXT,
                from_name       TEXT NOT NULL DEFAULT '',
                account_id      TEXT NOT NULL DEFAULT '',
                subject         TEXT NOT NULL DEFAULT '',
                user_agent      TEXT NOT NULL DEFAULT '',
                ip_address      TEXT NOT NULL DEFAULT '',
                destination     TEXT NOT NULL,
                tags            TEXT NOT NULL,
                should_suppress INTEGER NOT NULL DEFAULT 0,
                event_timestamp TEXT NOT NULL,
                detail          TEXT NOT NULL,
                raw_payload     TEXT NOT NULL DEFAULT '',
                drained         INTEGER NOT NULL DEFAULT 0,
                created_at      TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE INDEX IF NOT EXISTS idx_ses_traces_message_id ON ses_traces(message_id);
            CREATE INDEX IF NOT EXISTS idx_ses_traces_event_type ON ses_traces(event_type);

            CREATE TABLE IF NOT EXISTS suppressed_emails (
                email       TEXT PRIMARY KEY,
                reason      TEXT NOT NULL,
                message_id  TEXT NOT NULL,
                created_at  TEXT NOT NULL DEFAULT (datetime('now'))
            );
            ",
        )
        .await?;

        // Migrate existing tables (e.g., from a previous Go app) that lack newer columns.
        let mut existing_cols = Vec::new();
        let mut rows = conn.query("PRAGMA table_info(ses_traces)", ()).await?;
        while let Some(row) = rows.next().await? {
            if let Ok(name) = row.get::<String>(1) {
                existing_cols.push(name);
            }
        }
        for (col, ddl) in [
            ("from_name", "ALTER TABLE ses_traces ADD COLUMN from_name TEXT NOT NULL DEFAULT ''"),
            ("account_id", "ALTER TABLE ses_traces ADD COLUMN account_id TEXT NOT NULL DEFAULT ''"),
            ("subject", "ALTER TABLE ses_traces ADD COLUMN subject TEXT NOT NULL DEFAULT ''"),
            ("user_agent", "ALTER TABLE ses_traces ADD COLUMN user_agent TEXT NOT NULL DEFAULT ''"),
            ("ip_address", "ALTER TABLE ses_traces ADD COLUMN ip_address TEXT NOT NULL DEFAULT ''"),
            ("raw_payload", "ALTER TABLE ses_traces ADD COLUMN raw_payload TEXT NOT NULL DEFAULT ''"),
            ("drained", "ALTER TABLE ses_traces ADD COLUMN drained INTEGER NOT NULL DEFAULT 0"),
        ] {
            if !existing_cols.iter().any(|c| c == col) {
                info!(column = col, "migrating existing ses_traces table");
                conn.execute(ddl, ()).await?;
            }
        }
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ses_traces_drained ON ses_traces(drained)",
            (),
        )
        .await?;

        Ok(Self { conn })
    }

    pub async fn insert_trace(&self, sns_message_id: &str, record: TraceRecord) -> Result<(), libsql::Error> {
        let dest_json = serde_json::to_string(&record.destination).unwrap_or_else(|_| "[]".into());
        let tags_json = serde_json::to_string(&record.tags).unwrap_or_else(|_| "{}".into());
        let detail_json = serde_json::to_string(&record.detail).unwrap_or_else(|_| "null".into());

        self.conn
            .execute(
                "INSERT OR IGNORE INTO ses_traces
                 (sns_message_id, message_id, event_type, source, from_name, account_id, subject, user_agent, ip_address, destination, tags, should_suppress, event_timestamp, detail, raw_payload)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                params![
                    sns_message_id,
                    record.message_id.as_str(),
                    record.event_type.as_str(),
                    record.source,
                    record.from_name,
                    record.account_id,
                    record.subject,
                    record.user_agent,
                    record.ip_address,
                    dest_json,
                    tags_json,
                    record.should_suppress as i64,
                    record.timestamp,
                    detail_json,
                    record.raw_payload,
                ],
            )
            .await?;

        if record.should_suppress {
            for email in record.destination {
                warn!(%email, reason = %record.event_type, message_id = %record.message_id, "suppressing email");
                self.conn
                    .execute(
                        "INSERT OR IGNORE INTO suppressed_emails (email, reason, message_id)
                         VALUES (?1, ?2, ?3)",
                        params![email, record.event_type.as_str(), record.message_id.as_str()],
                    )
                    .await?;
            }
        }

        debug!(%sns_message_id, message_id = %record.message_id, "stored trace in libsql");
        Ok(())
    }

    pub fn spawn_writer(&self) -> tokio::sync::mpsc::Sender<(String, TraceRecord)> {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(String, TraceRecord)>(10_000);
        let db = self.clone();
        tokio::spawn(async move {
            let mut batch: Vec<(String, TraceRecord)> = Vec::with_capacity(100);
            let mut interval = tokio::time::interval(std::time::Duration::from_millis(50));
            loop {
                tokio::select! {
                    maybe_item = rx.recv() => {
                        match maybe_item {
                            Some(item) => {
                                batch.push(item);
                                if batch.len() >= 100 {
                                    db.flush_batch(&mut batch).await;
                                }
                            }
                            None => {
                                if !batch.is_empty() {
                                    db.flush_batch(&mut batch).await;
                                }
                                break;
                            }
                        }
                    }
                    _ = interval.tick() => {
                        if !batch.is_empty() {
                            db.flush_batch(&mut batch).await;
                        }
                    }
                }
            }
        });
        tx
    }

    async fn flush_batch(&self, batch: &mut Vec<(String, TraceRecord)>) {
        if batch.is_empty() {
            return;
        }
        let count = batch.len();
        match self.conn.transaction().await {
            Ok(tx) => {
                for (sns_id, record) in batch.drain(..) {
                    let dest_json = serde_json::to_string(&record.destination).unwrap_or_else(|_| "[]".into());
                    let tags_json = serde_json::to_string(&record.tags).unwrap_or_else(|_| "{}".into());
                    let _ = tx
                        .execute(
                            "INSERT OR IGNORE INTO ses_traces
                             (sns_message_id, message_id, event_type, source, from_name, account_id, subject, user_agent, ip_address, destination, tags, should_suppress, event_timestamp, detail, raw_payload)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                            params![
                                sns_id,
                                record.message_id.as_str(),
                                record.event_type.as_str(),
                                record.source,
                                record.from_name,
                                record.account_id,
                                record.subject,
                                record.user_agent,
                                record.ip_address,
                                dest_json,
                                tags_json,
                                record.should_suppress as i64,
                                record.timestamp,
                                "null",
                                record.raw_payload,
                            ],
                        )
                        .await;
                    if record.should_suppress {
                        for email in record.destination {
                            warn!(%email, reason = %record.event_type, message_id = %record.message_id, "suppressing email");
                            let _ = tx
                                .execute(
                                    "INSERT OR IGNORE INTO suppressed_emails (email, reason, message_id)
                                     VALUES (?1, ?2, ?3)",
                                    params![email, record.event_type.as_str(), record.message_id.as_str()],
                                )
                                .await;
                        }
                    }
                }
                if let Err(e) = tx.commit().await {
                    tracing::error!(error = %e, count, "failed to commit trace batch");
                } else {
                    debug!(count, "flushed trace batch to libsql");
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "failed to start libsql batch transaction");
                batch.clear();
            }
        }
    }

    pub async fn get_traces_by_message_id(&self, message_id: &str) -> Result<Vec<serde_json::Value>, libsql::Error> {
        let mut rows = self
            .conn
            .query(
                "SELECT sns_message_id, message_id, event_type, source, destination, tags, should_suppress, event_timestamp, detail, created_at
                 FROM ses_traces
                 WHERE message_id = ?1
                 ORDER BY id ASC",
                params![message_id],
            )
            .await?;

        let mut out = Vec::new();
        while let Some(row) = rows.next().await? {
            let dest_str: String = row.get(4)?;
            let tags_str: String = row.get(5)?;
            let detail_str: String = row.get(8)?;
            out.push(serde_json::json!({
                "sns_message_id": row.get::<String>(0)?,
                "message_id": row.get::<String>(1)?,
                "event_type": row.get::<String>(2)?,
                "source": row.get::<Option<String>>(3)?,
                "destination": serde_json::from_str::<serde_json::Value>(&dest_str).unwrap_or(serde_json::Value::Array(vec![])),
                "tags": serde_json::from_str::<serde_json::Value>(&tags_str).unwrap_or(serde_json::json!({})),
                "should_suppress": row.get::<i64>(6)? != 0,
                "event_timestamp": row.get::<String>(7)?,
                "detail": serde_json::from_str::<serde_json::Value>(&detail_str).unwrap_or(serde_json::Value::Null),
                "created_at": row.get::<String>(9)?,
            }));
        }
        Ok(out)
    }

    pub async fn fetch_undrained_traces(&self, limit: usize) -> Result<Vec<(i64, serde_json::Value)>, libsql::Error> {
        let mut rows = self
            .conn
            .query(
                "SELECT id, event_timestamp, event_type, COALESCE(source, ''), from_name, destination, account_id, subject, message_id, user_agent, ip_address, raw_payload
                 FROM ses_traces
                 WHERE drained = 0
                 ORDER BY id ASC
                 LIMIT ?1",
                params![limit as i64],
            )
            .await?;

        let mut out = Vec::new();
        while let Some(row) = rows.next().await? {
            let id: i64 = row.get(0)?;
            let raw_ts: String = row.get(1)?;
            let ch_ts = format_clickhouse_datetime(&raw_ts);
            let dest_str: String = row.get(5)?;
            let dest_arr: Vec<String> = serde_json::from_str(&dest_str).unwrap_or_default();

            let val = serde_json::json!({
                "timestamp": ch_ts,
                "event_type": row.get::<String>(2)?,
                "from_email": row.get::<String>(3)?,
                "from_name": row.get::<String>(4)?,
                "destination": dest_arr,
                "account_id": row.get::<String>(6)?,
                "subject": row.get::<String>(7)?,
                "message_id": row.get::<String>(8)?,
                "user_agent": row.get::<String>(9)?,
                "ip_address": row.get::<String>(10)?,
                "raw_payload": row.get::<String>(11)?,
            });
            out.push((id, val));
        }
        Ok(out)
    }

    pub async fn mark_drained(&self, ids: &[i64]) -> Result<(), libsql::Error> {
        if ids.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction().await?;
        for id in ids {
            tx.execute("DELETE FROM ses_traces WHERE id = ?1", params![*id])
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

fn format_clickhouse_datetime(iso: &str) -> String {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(iso) {
        let wib = dt + chrono::Duration::hours(7);
        return wib.format("%Y-%m-%d %H:%M:%S").to_string();
    }
    let s = iso.replace('T', " ");
    let s = s.trim_end_matches('Z');
    s.split('.').next().unwrap_or(s).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ses::SesEvent;

    #[tokio::test]
    async fn test_insert_fetch_and_mark_drained() {
        let db = TraceDb::open(":memory:").await.unwrap();
        let raw = r#"{
            "eventType": "Bounce",
            "mail": {
                "timestamp": "2026-11-28T08:00:00Z",
                "messageId": "msg-123",
                "source": "noreply@example.com",
                "destination": ["bad@example.com"],
                "tags": {"trace_id": ["t-1"]}
            },
            "bounce": {
                "bounceType": "Permanent",
                "bounceSubType": "General",
                "timestamp": "2026-11-28T08:00:01Z",
                "bouncedRecipients": [{"emailAddress": "bad@example.com"}]
            }
        }"#;

        let ev: SesEvent = serde_json::from_str(raw).unwrap();
        let record = ev.into_trace_record(raw.to_string());
        assert!(record.should_suppress);

        db.insert_trace("sns-1", record).await.unwrap();

        let traces = db.get_traces_by_message_id("msg-123").await.unwrap();
        assert_eq!(traces.len(), 1);
        assert_eq!(traces[0]["event_type"], "Bounce");

        let undrained = db.fetch_undrained_traces(10).await.unwrap();
        assert_eq!(undrained.len(), 1);
        let ids: Vec<i64> = undrained.iter().map(|(id, _)| *id).collect();
        db.mark_drained(&ids).await.unwrap();

        let undrained_after = db.fetch_undrained_traces(10).await.unwrap();
        assert!(undrained_after.is_empty());
    }
}
