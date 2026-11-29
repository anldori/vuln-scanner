//! testssl.sh plugin (https://testssl.sh): in-depth TLS audit of the TLS ports found by earlier plugins -
//! protocols, known vulnerabilities (Heartbleed, ROBOT, POODLE, SWEET32...), certificate checks. Parses the
//! `--jsonfile` report (a flat array of `{id, severity, finding, cve?}`).

use crate::common::tls_ports;
use crate::exec::run_capture;
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use serde_json::Value;
use vs_core::{Finding, ScanOptions, Scanner, Severity, Target};

/// testssl takes 30-120 s per port, so audit fewer ports than sslscan.
const MAX_PORTS: usize = 8;
const PORT_TIMEOUT: u64 = 300;

pub struct TestSsl {
    /// Path of `testssl.sh` (a bash script).
    pub binary: String,
}

impl Default for TestSsl {
    fn default() -> Self {
        Self { binary: "testssl.sh".into() }
    }
}

impl TestSsl {
    /// Protocols (`-p`), vulnerabilities (`-U`) and server defaults / certificate (`-S`); `endpoint` is the last
    /// positional argument (`host:port`, already validated by the caller).
    pub fn build_args(&self, json_path: &str, endpoint: &str) -> Vec<String> {
        ["--jsonfile", json_path, "--quiet", "--color", "0", "--warnings", "off", "--connect-timeout", "10", "--openssl-timeout", "10", "-p", "-U", "-S", endpoint]
            .iter()
            .map(|s| s.to_string())
            .collect()
    }
}

#[async_trait]
impl Scanner for TestSsl {
    fn name(&self) -> &'static str {
        "testssl"
    }

    async fn run(&self, target: &Target, opts: &ScanOptions) -> Result<Vec<Finding>> {
        let ports = tls_ports(target, &opts.found, MAX_PORTS);
        if ports.is_empty() {
            opts.log("testssl: no TLS ports found, nothing to audit");
            return Ok(vec![]);
        }
        let dir = tempfile::tempdir().context("temp dir")?;
        let mut findings = Vec::new();
        let (mut ok, mut last_err) = (0, None);
        for (i, (f, port, endpoint)) in ports.iter().enumerate() {
            opts.log(&format!("testssl: auditing {endpoint} (takes up to a few minutes)"));
            // testssl refuses to overwrite an existing report file, so every port gets a fresh path.
            let json = dir.path().join(format!("out{i}.json"));
            let args = self.build_args(&json.to_string_lossy(), endpoint);
            let res = async {
                run_capture(&self.binary, &args, PORT_TIMEOUT.min(opts.timeout_secs)).await?;
                std::fs::read_to_string(&json).map_err(|e| anyhow!("testssl produced no report: {e}"))
            }
            .await;
            match res {
                Ok(text) => {
                    ok += 1;
                    findings.extend(findings_for(&f.host, *port, f.service.as_deref(), &parse_json(&text)));
                }
                Err(e) => {
                    opts.log(&format!("testssl: {endpoint}: {e:#}"));
                    last_err = Some(e);
                }
            }
        }
        match (ok, last_err) {
            (0, Some(e)) => Err(anyhow!("every TLS audit failed, last: {e:#}")),
            _ => Ok(findings),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub id: String,
    pub severity: String,
    pub finding: String,
    pub cve: Vec<String>,
}

/// Tolerant: anything that is not an array of objects yields no entries.
pub fn parse_json(text: &str) -> Vec<Entry> {
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(text) else { return vec![] };
    items
        .iter()
        .filter_map(|v| {
            Some(Entry {
                id: v["id"].as_str()?.to_string(),
                severity: v["severity"].as_str()?.to_ascii_uppercase(),
                finding: v["finding"].as_str().unwrap_or("").to_string(),
                cve: v["cve"]
                    .as_str()
                    .map(|c| c.split(|ch: char| ch.is_whitespace() || ch == ',').filter(|t| t.starts_with("CVE-")).map(str::to_ascii_uppercase).collect())
                    .unwrap_or_default(),
            })
        })
        .collect()
}

/// Entries that only restate another one or are not about this port.
const SKIP_IDS: &[&str] = &["engine_problem", "DNS_CAArecord", "cert_notAfter", "cert_notBefore", "scanTime"];

fn title_of(id: &str) -> String {
    match id {
        "SSLv2" => "SSLv2 enabled".into(),
        "SSLv3" => "SSLv3 enabled".into(),
        "TLS1" => "Deprecated TLS 1.0 enabled".into(),
        "TLS1_1" => "Deprecated TLS 1.1 enabled".into(),
        "heartbleed" => "OpenSSL Heartbleed".into(),
        "cert_chain_of_trust" => "TLS certificate is not trusted".into(),
        "cert_expirationStatus" => "TLS certificate expired or expiring".into(),
        "cert_subjectAltName" => "TLS certificate has no subjectAltName".into(),
        "cert_trust" => "TLS certificate trust problem".into(),
        "cert_revocation" => "TLS certificate has no revocation info".into(),
        "cert_signatureAlgorithm" => "TLS certificate uses a weak signature".into(),
        "cert_keySize" => "TLS certificate key too short".into(),
        other => format!("TLS: {other}"),
    }
}

/// One finding per problem entry (severity LOW and above) for `host:port`.
pub fn findings_for(host: &str, port: u16, service: Option<&str>, entries: &[Entry]) -> Vec<Finding> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for e in entries {
        let mut sev = match e.severity.as_str() {
            "LOW" => Severity::Low,
            "MEDIUM" => Severity::Medium,
            "HIGH" => Severity::High,
            "CRITICAL" => Severity::Critical,
            _ => continue, // OK, INFO, WARN, DEBUG...
        };
        if SKIP_IDS.contains(&e.id.as_str()) || !seen.insert(e.id.clone()) {
            continue;
        }
        if e.id == "cert_revocation" {
            sev = sev.min(Severity::Low); // missing CRL/OCSP URIs are common and low impact
        }
        let evidence: String = e.finding.chars().filter(|c| !c.is_control()).take(200).collect();
        out.push(Finding {
            fingerprint: Finding::make_fingerprint(host, Some(port), Some("tcp"), &format!("testssl-{}", e.id)),
            host: host.to_string(),
            port: Some(port),
            protocol: Some("tcp".into()),
            service: service.map(String::from),
            title: title_of(&e.id),
            severity: sev,
            cve: e.cve.clone(),
            cvss: None,
            epss: None,
            kev: false,
            priority: 0.0,
            evidence,
            tool: "testssl".into(),
            fix_available: None,
            vendor_priority: None,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real output of testssl.sh 3.2 against a local `openssl s_server` with a self-signed certificate.
    const SAMPLE: &str = include_str!("../tests/fixtures/testssl_sample.json");

    #[test]
    fn real_report_maps_to_findings() {
        let f = findings_for("127.0.0.1", 14443, Some("https"), &parse_json(SAMPLE));
        let t: Vec<&str> = f.iter().map(|f| f.title.as_str()).collect();
        assert!(t.contains(&"TLS certificate is not trusted"), "{t:?}");
        let c = f.iter().find(|f| f.title == "TLS certificate is not trusted").unwrap();
        assert_eq!(c.severity, Severity::Critical);
        assert!(c.evidence.contains("self signed"));
        let l = f.iter().find(|f| f.title == "TLS: LUCKY13").unwrap();
        assert_eq!((l.severity, l.cve.as_slice()), (Severity::Low, ["CVE-2013-0169".to_string()].as_slice()));
        // Noise and OK/INFO/WARN entries do not become findings; revocation is capped at Low.
        for noise in ["TLS: DNS_CAArecord", "TLS: cert_notAfter", "TLS: engine_problem", "TLS: heartbleed"] {
            assert!(!t.contains(&noise), "{noise}");
        }
        assert_eq!(f.iter().find(|f| f.title.contains("revocation")).unwrap().severity, Severity::Low);
        let mut fps: Vec<_> = f.iter().map(|f| &f.fingerprint).collect();
        fps.sort();
        fps.dedup();
        assert_eq!(fps.len(), f.len());
    }

    #[test]
    fn vulnerable_server_and_garbage() {
        let j = r#"[{"id":"heartbleed","ip":"h/1.2.3.4","port":"443","severity":"CRITICAL","cve":"CVE-2014-0160","finding":"VULNERABLE"},
                    {"id":"SSLv3","ip":"h/1.2.3.4","port":"443","severity":"HIGH","finding":"offered (deprecated)"},
                    {"id":"SSLv3","ip":"h/1.2.3.4","port":"443","severity":"HIGH","finding":"dup"},
                    {"id":"TLS1_2","ip":"h/1.2.3.4","port":"443","severity":"OK","finding":"offered (OK)"}]"#;
        let f = findings_for("1.2.3.4", 443, None, &parse_json(j));
        assert_eq!(f.len(), 2);
        assert_eq!((f[0].title.as_str(), f[0].severity, f[0].cve.as_slice()), ("OpenSSL Heartbleed", Severity::Critical, ["CVE-2014-0160".to_string()].as_slice()));
        assert!(parse_json("not json").is_empty() && parse_json("{\"a\":1}").is_empty());
    }

    #[test]
    fn endpoint_is_last_arg_and_report_is_a_fresh_path() {
        let a = TestSsl::default().build_args("/tmp/x/out0.json", "10.0.0.5:443");
        assert_eq!(a.last().map(String::as_str), Some("10.0.0.5:443"));
        let i = a.iter().position(|x| x == "--jsonfile").unwrap();
        assert_eq!(a[i + 1], "/tmp/x/out0.json");
    }
}
