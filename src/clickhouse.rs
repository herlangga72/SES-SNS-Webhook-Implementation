use crate::db::TraceDb;
use std::time::Duration;
use tracing::{debug, error, info};

#[derive(Clone)]
pub struct ClickHouseConfig {
    pub url: String,
    pub database: String,
    pub table: String,
    pub user: Option<String>,
    pub password: Option<String>,
    pub interval_secs: u64,
    pub batch_size: usize,
}

impl ClickHouseConfig {
    pub fn load() -> Self {
        let url = std::env::var("CLICKHOUSE_URL")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "http://192.168.10.254:8123".into());
        let database = std::env::var("CLICKHOUSE_DATABASE").unwrap_or_else(|_| "ses".into());
        let table = std::env::var("CLICKHOUSE_TABLE").unwrap_or_else(|_| "emails".into());
        let user = std::env::var("CLICKHOUSE_USER")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| Some("default".into()));
        let password = std::env::var("CLICKHOUSE_PASSWORD")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| Some("bhpums2024".into()));
        let interval_secs = std::env::var("DRAIN_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(60);
        let batch_size = std::env::var("DRAIN_BATCH_SIZE")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(1000);

        Self {
            url,
            database,
            table,
            user,
            password,
            interval_secs,
            batch_size,
        }
    }
}

pub fn spawn_drainer(db: TraceDb, http: reqwest::Client, cfg: ClickHouseConfig) {
    std::thread::Builder::new()
        .name("clickhouse-drainer".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("failed to build drainer runtime");
            rt.block_on(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(cfg.interval_secs));
                info!(
                    url = %cfg.url,
                    database = %cfg.database,
                    table = %cfg.table,
                    interval_secs = cfg.interval_secs,
                    "ClickHouse drainer started on dedicated thread"
                );

                loop {
                    ticker.tick().await;
                    if let Err(e) = drain_once(&db, &http, &cfg).await {
                        error!(error = %e, "ClickHouse drain cycle failed");
                    }
                }
            });
        })
        .expect("failed to spawn clickhouse-drainer thread");
}

pub async fn drain_once(
    db: &TraceDb,
    http: &reqwest::Client,
    cfg: &ClickHouseConfig,
) -> Result<usize, String> {
    let rows = db
        .fetch_undrained_traces(cfg.batch_size)
        .await
        .map_err(|e| format!("libsql fetch error: {e}"))?;

    if rows.is_empty() {
        debug!("no undrained traces to send to ClickHouse");
        return Ok(0);
    }

    debug!(count = rows.len(), "sending trace batch to ClickHouse");

    let mut ids = Vec::with_capacity(rows.len());
    let mut ndjson = String::new();
    for (id, val) in rows {
        ids.push(id);
        ndjson.push_str(&val.to_string());
        ndjson.push('\n');
    }

    let query = format!(
        "INSERT INTO {}.{} FORMAT JSONEachRow",
        cfg.database, cfg.table
    );
    let endpoint = format!("{}/", cfg.url.trim_end_matches('/'));

    let mut req = http.post(&endpoint).query(&[("query", &query)]).body(ndjson);
    if let Some(user) = &cfg.user {
        req = req.basic_auth(user, cfg.password.as_deref());
    }

    let resp = req.send().await.map_err(|e| format!("http error: {e}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(format!("ClickHouse returned {status}: {text}"));
    }

    let count = ids.len();
    db.mark_drained(&ids)
        .await
        .map_err(|e| format!("libsql mark_drained error: {e}"))?;

    info!(count, "drained traces to ClickHouse");
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clickhouse_config_defaults() {
        let cfg = ClickHouseConfig::load();
        assert_eq!(cfg.database, "ses");
        assert_eq!(cfg.table, "emails");
        assert_eq!(cfg.interval_secs, 60);
        assert_eq!(cfg.batch_size, 1000);
    }

    #[tokio::test]
    async fn test_drain_once_empty_db() {
        let db = TraceDb::open(":memory:").await.unwrap();
        let http = reqwest::Client::new();
        let cfg = ClickHouseConfig::load();
        let count = drain_once(&db, &http, &cfg).await.unwrap();
        assert_eq!(count, 0);
    }
}
