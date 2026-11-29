use anyhow::Result;
use chrono::{DateTime, Utc};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};
use std::str::FromStr;
use std::collections::HashMap;
use vs_core::{CveInfo, Finding, Scan, ScanStatus, Severity};

pub async fn connect(url: &str) -> Result<SqlitePool> {
    let opts = SqliteConnectOptions::from_str(url)?
        .create_if_missing(true)
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new().max_connections(5).connect_with(opts).await?;
    sqlx::raw_sql(include_str!("../../../migrations/001_init.sql"))
        .execute(&pool)
        .await?;
    upgrade_schema(&pool).await?;
    Ok(pool)
}

/// Columns added after the first release. `CREATE TABLE IF NOT EXISTS` never alters an existing
/// table, so databases created by older versions get the missing columns added here.
const ADDED_COLUMNS: &[(&str, &str, &str)] = &[
    ("scans", "deep", "INTEGER NOT NULL DEFAULT 0"),
    ("scans", "ssh_user", "TEXT"),
    ("scans", "ssh_port", "INTEGER"),
    ("scans", "ssh_auth", "TEXT"),
    ("findings", "fix_available", "INTEGER"),
    ("findings", "vendor_priority", "TEXT"),
    ("scan_events", "phase", "TEXT"),
];

async fn upgrade_schema(pool: &SqlitePool) -> Result<()> {
    for (table, column, ddl) in ADDED_COLUMNS {
        // Table and column names are the constants above, never user input.
        let cols = sqlx::query(sqlx::AssertSqlSafe(format!("PRAGMA table_info({table})"))).fetch_all(pool).await?;
        if !cols.iter().any(|c| c.get::<String, _>("name") == *column) {
            tracing::info!("upgrading database: adding {table}.{column}");
            sqlx::query(sqlx::AssertSqlSafe(format!("ALTER TABLE {table} ADD COLUMN {column} {ddl}"))).execute(pool).await?;
        }
    }
    Ok(())
}

fn parse_ts(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).map(|d| d.with_timezone(&Utc)).unwrap_or_default()
}

fn row_to_scan(r: &sqlx::sqlite::SqliteRow) -> Scan {
    Scan {
        id: r.get("id"),
        target: r.get("target"),
        status: ScanStatus::parse(r.get::<String, _>("status").as_str()),
        created_at: parse_ts(&r.get::<String, _>("created_at")),
        finished_at: r.get::<Option<String>, _>("finished_at").map(|s| parse_ts(&s)),
        error: r.get("error"),
        deep: r.get::<i64, _>("deep") != 0,
        ssh_user: r.get("ssh_user"),
        ssh_port: r.get::<Option<i64>, _>("ssh_port").and_then(|p| u16::try_from(p).ok()),
        ssh_auth: r.get("ssh_auth"),
    }
}

pub async fn audit(pool: &SqlitePool, action: &str, detail: &str) {
    let res = sqlx::query("INSERT INTO audit_log (ts, action, detail) VALUES (?, ?, ?)")
        .bind(Utc::now().to_rfc3339())
        .bind(action)
        .bind(detail)
        .execute(pool)
        .await;
    if let Err(e) = res {
        tracing::error!("audit log write failed: {e}");
    }
}

/// Non-secret login info of a deep scan (the private key is kept in memory only).
pub struct DeepInfo<'a> {
    pub user: &'a str,
    pub port: u16,
    pub auth: &'a str,
}

pub async fn create_scan(pool: &SqlitePool, id: &str, target: &str, deep: Option<DeepInfo<'_>>) -> Result<()> {
    sqlx::query("INSERT INTO scans (id, target, status, created_at, deep, ssh_user, ssh_port, ssh_auth) VALUES (?, ?, 'queued', ?, ?, ?, ?, ?)")
        .bind(id)
        .bind(target)
        .bind(Utc::now().to_rfc3339())
        .bind(i64::from(deep.is_some()))
        .bind(deep.as_ref().map(|d| d.user))
        .bind(deep.as_ref().map(|d| i64::from(d.port)))
        .bind(deep.as_ref().map(|d| d.auth))
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn list_scans(pool: &SqlitePool) -> Result<Vec<Scan>> {
    let rows = sqlx::query("SELECT * FROM scans ORDER BY created_at DESC LIMIT 200")
        .fetch_all(pool)
        .await?;
    Ok(rows.iter().map(row_to_scan).collect())
}

pub async fn get_scan(pool: &SqlitePool, id: &str) -> Result<Option<Scan>> {
    let row = sqlx::query("SELECT * FROM scans WHERE id = ?").bind(id).fetch_optional(pool).await?;
    Ok(row.as_ref().map(row_to_scan))
}

pub async fn get_findings(pool: &SqlitePool, scan_id: &str) -> Result<Vec<Finding>> {
    let rows = sqlx::query("SELECT * FROM findings WHERE scan_id = ?").bind(scan_id).fetch_all(pool).await?;
    Ok(rows
        .iter()
        .map(|r| Finding {
            fingerprint: r.get("fingerprint"),
            host: r.get("host"),
            port: r.get::<Option<i64>, _>("port").and_then(|p| u16::try_from(p).ok()),
            protocol: r.get("protocol"),
            service: r.get("service"),
            title: r.get("title"),
            severity: Severity::parse(r.get::<String, _>("severity").as_str()),
            cve: serde_json::from_str(&r.get::<String, _>("cve")).unwrap_or_default(),
            cvss: r.get::<Option<f64>, _>("cvss").map(|c| c as f32),
            epss: r.get::<Option<f64>, _>("epss").map(|c| c as f32),
            kev: r.get::<i64, _>("kev") != 0,
            priority: r.get::<f64, _>("priority") as f32,
            evidence: r.get("evidence"),
            tool: r.get("tool"),
            fix_available: r.get::<Option<i64>, _>("fix_available").map(|v| v != 0),
            vendor_priority: r.get("vendor_priority"),
        })
        .collect())
}

/// Atomically claim the oldest queued scan.
pub async fn claim_next(pool: &SqlitePool) -> Result<Option<Scan>> {
    let row = sqlx::query(
        "UPDATE scans SET status = 'running' \
         WHERE id = (SELECT id FROM scans WHERE status = 'queued' ORDER BY created_at LIMIT 1) \
         RETURNING *",
    )
    .fetch_optional(pool)
    .await?;
    Ok(row.as_ref().map(row_to_scan))
}

/// Mark a scan done. `notes` (e.g. a scanner or enrichment warning) is kept in `error`.
pub async fn finish_scan(pool: &SqlitePool, id: &str, findings: &[Finding], notes: Option<&str>) -> Result<()> {
    let mut tx = pool.begin().await?;
    for f in findings {
        sqlx::query(
            "INSERT OR IGNORE INTO findings \
             (scan_id, fingerprint, host, port, protocol, service, title, severity, cve, cvss, epss, kev, priority, evidence, tool, fix_available, vendor_priority) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(&f.fingerprint)
        .bind(&f.host)
        .bind(f.port.map(i64::from))
        .bind(&f.protocol)
        .bind(&f.service)
        .bind(&f.title)
        .bind(f.severity.as_str())
        .bind(serde_json::to_string(&f.cve)?)
        .bind(f.cvss.map(f64::from))
        .bind(f.epss.map(f64::from))
        .bind(i64::from(f.kev))
        .bind(f64::from(f.priority))
        .bind(&f.evidence)
        .bind(&f.tool)
        .bind(f.fix_available.map(i64::from))
        .bind(&f.vendor_priority)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("UPDATE scans SET status = 'done', finished_at = ?, error = ? WHERE id = ?")
        .bind(Utc::now().to_rfc3339())
        .bind(notes)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn fail_scan(pool: &SqlitePool, id: &str, error: &str) -> Result<()> {
    sqlx::query("UPDATE scans SET status = 'failed', finished_at = ?, error = ? WHERE id = ?")
        .bind(Utc::now().to_rfc3339())
        .bind(error)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Scans left in `running` by a previous process can never complete; neither can queued deep
/// scans, because their SSH credentials were held in memory only.
pub async fn fail_interrupted(pool: &SqlitePool) -> Result<u64> {
    let r = sqlx::query(
        "UPDATE scans SET status = 'failed', finished_at = ?, \
         error = CASE status WHEN 'running' THEN 'interrupted by server restart' \
                 ELSE 'server restarted before the deep scan started; SSH credentials are kept in memory only, submit it again' END \
         WHERE status = 'running' OR (status = 'queued' AND deep = 1)",
    )
    .bind(Utc::now().to_rfc3339())
    .execute(pool)
    .await?;
    Ok(r.rows_affected())
}

/// Called while the server shuts down: scans that were running are over (their tools were killed), and queued deep
/// scans cannot start later because their SSH credentials were in memory only. Returns the ids affected; each gets
/// an error line in its progress log. Queued normal scans stay queued and run after the restart.
pub async fn fail_for_shutdown(pool: &SqlitePool) -> Result<Vec<String>> {
    let rows = sqlx::query(
        "UPDATE scans SET status = 'failed', finished_at = ?, \
         error = CASE status WHEN 'running' THEN 'interrupted: the server shut down while this scan was running' \
                 ELSE 'the server shut down before this deep scan started; SSH credentials are kept in memory only, submit it again' END \
         WHERE status = 'running' OR (status = 'queued' AND deep = 1) RETURNING id, error",
    )
    .bind(Utc::now().to_rfc3339())
    .fetch_all(pool)
    .await?;
    let mut ids = Vec::new();
    for r in rows {
        let (id, err): (String, String) = (r.try_get("id")?, r.try_get("error")?);
        add_event(pool, &id, "error", None, &err).await;
        ids.push(id);
    }
    Ok(ids)
}

/// Cached CVE info younger than `max_age_hours`.
pub async fn cache_get(pool: &SqlitePool, cves: &[String], max_age_hours: i64) -> Result<HashMap<String, CveInfo>> {
    let cutoff = (Utc::now() - chrono::Duration::hours(max_age_hours)).to_rfc3339();
    let mut out = HashMap::new();
    for cve in cves {
        let row = sqlx::query("SELECT cvss, epss, kev FROM cve_cache WHERE cve = ? AND fetched_at >= ?")
            .bind(cve)
            .bind(&cutoff)
            .fetch_optional(pool)
            .await?;
        if let Some(r) = row {
            out.insert(
                cve.clone(),
                CveInfo {
                    cvss: r.get::<Option<f64>, _>("cvss").map(|c| c as f32),
                    epss: r.get::<Option<f64>, _>("epss").map(|c| c as f32),
                    kev: r.get::<i64, _>("kev") != 0,
                },
            );
        }
    }
    Ok(out)
}

pub async fn cache_put(pool: &SqlitePool, entries: &HashMap<String, CveInfo>) -> Result<()> {
    let now = Utc::now().to_rfc3339();
    for (cve, i) in entries {
        sqlx::query("INSERT OR REPLACE INTO cve_cache (cve, cvss, epss, kev, fetched_at) VALUES (?, ?, ?, ?, ?)")
            .bind(cve)
            .bind(i.cvss.map(f64::from))
            .bind(i.epss.map(f64::from))
            .bind(i64::from(i.kev))
            .bind(&now)
            .execute(pool)
            .await?;
    }
    Ok(())
}

/// `scan_id -> [critical, high, medium, low, info]` finding counts for all scans.
pub async fn severity_counts(pool: &SqlitePool) -> Result<HashMap<String, [i64; 5]>> {
    let rows = sqlx::query("SELECT scan_id, severity, COUNT(*) AS n FROM findings GROUP BY scan_id, severity")
        .fetch_all(pool)
        .await?;
    let mut m: HashMap<String, [i64; 5]> = HashMap::new();
    for r in rows {
        let slot = match r.get::<String, _>("severity").as_str() {
            "critical" => 0,
            "high" => 1,
            "medium" => 2,
            "low" => 3,
            _ => 4,
        };
        m.entry(r.get("scan_id")).or_default()[slot] = r.get("n");
    }
    Ok(m)
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Event {
    pub id: i64,
    pub ts: String,
    pub level: String,
    pub phase: Option<String>,
    pub message: String,
}

pub async fn add_event(pool: &SqlitePool, scan_id: &str, level: &str, phase: Option<&str>, message: &str) {
    let res = sqlx::query("INSERT INTO scan_events (scan_id, ts, level, phase, message) VALUES (?, ?, ?, ?, ?)")
        .bind(scan_id)
        .bind(Utc::now().to_rfc3339())
        .bind(level)
        .bind(phase)
        .bind(message)
        .execute(pool)
        .await;
    if let Err(e) = res {
        tracing::warn!("scan event write failed: {e}");
    }
}

/// Events of a scan with id greater than `after`, oldest first.
pub async fn get_events(pool: &SqlitePool, scan_id: &str, after: i64) -> Result<Vec<Event>> {
    let rows = sqlx::query("SELECT id, ts, level, phase, message FROM scan_events WHERE scan_id = ? AND id > ? ORDER BY id LIMIT 1000")
        .bind(scan_id)
        .bind(after)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .map(|r| Event { id: r.get("id"), ts: r.get("ts"), level: r.get("level"), phase: r.get("phase"), message: r.get("message") })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shutdown_fails_running_and_queued_deep_scans_only() {
        let path = std::env::temp_dir().join(format!("vs-db-{}.db", uuid::Uuid::new_v4().simple()));
        let pool = connect(&format!("sqlite://{}?mode=rwc", path.display())).await.unwrap();
        create_scan(&pool, "a-running", "10.0.0.1", None).await.unwrap();
        create_scan(&pool, "b-queued", "10.0.0.2", None).await.unwrap();
        create_scan(&pool, "c-deep", "10.0.0.3", Some(DeepInfo { user: "u", port: 22, auth: "key" })).await.unwrap();
        sqlx::query("UPDATE scans SET status = 'running' WHERE id = 'a-running'").execute(&pool).await.unwrap();

        let mut ids = fail_for_shutdown(&pool).await.unwrap();
        ids.sort();
        assert_eq!(ids, ["a-running", "c-deep"]);
        for (id, status) in [("a-running", ScanStatus::Failed), ("b-queued", ScanStatus::Queued), ("c-deep", ScanStatus::Failed)] {
            let s = get_scan(&pool, id).await.unwrap().unwrap();
            assert_eq!(s.status, status, "{id}");
        }
        let a = get_scan(&pool, "a-running").await.unwrap().unwrap();
        assert!(a.error.unwrap_or_default().contains("shut down"));
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scan_events WHERE scan_id = 'a-running' AND level = 'error'").fetch_one(&pool).await.unwrap();
        assert_eq!(n, 1);
        assert!(fail_for_shutdown(&pool).await.unwrap().is_empty()); // idempotent
        let _ = std::fs::remove_file(path);
    }
}
