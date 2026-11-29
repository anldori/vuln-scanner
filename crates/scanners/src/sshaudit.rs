//! ssh-audit plugin (https://github.com/jtesta/ssh-audit): audits the SSH servers found by the port scanners -
//! known CVEs of the server software and insecure algorithms. Parses `ssh-audit -j`.
//!
//! ssh-audit exits non-zero when it finds problems, so a non-zero status is not an error here.

use crate::common::ssh_ports;
use crate::exec::run_capture_any_status;
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use serde_json::Value;
use vs_core::{Finding, ScanOptions, Scanner, Severity, Target};

const MAX_PORTS: usize = 16;
const PORT_TIMEOUT: u64 = 60;

pub struct SshAudit {
    /// Path of `ssh-audit.py` (a Python 3 script).
    pub binary: String,
}

impl Default for SshAudit {
    fn default() -> Self {
        Self { binary: "ssh-audit".into() }
    }
}

impl SshAudit {
    /// `host` is the last positional argument (validated by the caller, never starts with `-`).
    pub fn build_args(&self, host: &str, port: u16) -> Vec<String> {
        ["-j", "-n", "-t", "10", "-p", &port.to_string(), host].iter().map(|s| s.to_string()).collect()
    }
}

#[async_trait]
impl Scanner for SshAudit {
    fn name(&self) -> &'static str {
        "ssh-audit"
    }

    async fn run(&self, target: &Target, opts: &ScanOptions) -> Result<Vec<Finding>> {
        let ports = ssh_ports(target, &opts.found, MAX_PORTS);
        if ports.is_empty() {
            opts.log("ssh-audit: no SSH ports found, nothing to audit");
            return Ok(vec![]);
        }
        let mut findings = Vec::new();
        let (mut ok, mut last_err) = (0, None);
        for (f, port, host) in &ports {
            opts.log(&format!("ssh-audit: auditing {host}:{port}"));
            let res = run_capture_any_status(&self.binary, &self.build_args(host, *port), PORT_TIMEOUT.min(opts.timeout_secs)).await;
            match res.and_then(|out| parse_json(&out).ok_or_else(|| anyhow!("no JSON report (not an SSH server, or the connection failed)"))) {
                Ok(r) => {
                    ok += 1;
                    findings.extend(findings_for(&f.host, *port, &r));
                }
                Err(e) => {
                    opts.log(&format!("ssh-audit: {host}:{port}: {e:#}"));
                    last_err = Some(e);
                }
            }
        }
        match (ok, last_err) {
            (0, Some(e)) => Err(anyhow!("every SSH audit failed, last: {e:#}")),
            _ => Ok(findings),
        }
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct Report {
    pub software: String,
    /// `(CVE id, CVSS, description)`.
    pub cves: Vec<(String, Option<f32>, String)>,
    /// `(category, algorithm, first reason)` for every algorithm ssh-audit rates `fail`.
    pub weak: Vec<(String, String, String)>,
}

fn num(v: &Value) -> Option<f32> {
    v.as_f64().map(|f| f as f32).or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

/// `None` unless `text` holds a JSON object that looks like an ssh-audit report.
pub fn parse_json(text: &str) -> Option<Report> {
    let v: Value = serde_json::from_str(text.trim()).ok()?;
    if !v.is_object() || v.get("banner").is_none() && v.get("kex").is_none() {
        return None;
    }
    let mut r = Report { software: v["banner"]["software"].as_str().unwrap_or("").to_string(), ..Default::default() };
    for c in v["cves"].as_array().into_iter().flatten() {
        let Some(id) = c["name"].as_str().filter(|n| n.len() > 4 && n[..4].eq_ignore_ascii_case("CVE-")) else { continue };
        let cvss = ["cvssv3", "cvssv2", "cvss"].iter().find_map(|k| num(&c[*k])).filter(|f| *f > 0.0);
        r.cves.push((id.to_ascii_uppercase(), cvss, c["description"].as_str().unwrap_or("").chars().filter(|c| !c.is_control()).take(160).collect()));
    }
    for cat in ["kex", "enc", "mac", "key"] {
        for a in v[cat].as_array().into_iter().flatten() {
            let Some(name) = a["algorithm"].as_str() else { continue };
            if let Some(reason) = a["notes"]["fail"].as_array().and_then(|f| f.first()).and_then(Value::as_str) {
                r.weak.push((cat.to_string(), name.to_string(), reason.chars().filter(|c| !c.is_control()).take(100).collect()));
            }
        }
    }
    Some(r)
}

pub fn findings_for(host: &str, port: u16, r: &Report) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut add = |id: String, title: String, sev: Severity, cve: Vec<String>, cvss: Option<f32>, ev: String| {
        out.push(Finding {
            fingerprint: Finding::make_fingerprint(host, Some(port), Some("tcp"), &format!("ssh-audit-{id}")),
            host: host.to_string(),
            port: Some(port),
            protocol: Some("tcp".into()),
            service: Some("ssh".into()),
            title,
            severity: sev,
            cve,
            cvss,
            epss: None,
            kev: false,
            priority: 0.0,
            evidence: ev,
            tool: "ssh-audit".into(),
            fix_available: None,
            vendor_priority: None,
        });
    };
    for (id, cvss, desc) in &r.cves {
        let sev = cvss.map(Severity::from_cvss).unwrap_or(Severity::Medium);
        add(id.clone(), format!("{} is affected by {id}", if r.software.is_empty() { "SSH server" } else { &r.software }), sev, vec![id.clone()], *cvss, desc.clone());
    }
    if !r.weak.is_empty() {
        let mut by_cat: Vec<(String, Vec<&str>)> = Vec::new();
        for (cat, name, _) in &r.weak {
            match by_cat.iter_mut().find(|(c, _)| c == cat) {
                Some((_, v)) => v.push(name),
                None => by_cat.push((cat.clone(), vec![name])),
            }
        }
        let mut ev = by_cat.iter().map(|(c, v)| format!("{c}: {}", v.join(", "))).collect::<Vec<_>>().join("; ");
        let mut reasons: Vec<&str> = Vec::new();
        for (_, _, why) in &r.weak {
            if !reasons.contains(&why.as_str()) && reasons.len() < 3 {
                reasons.push(why);
            }
        }
        ev.push_str(&format!(" | why: {}", reasons.join("; ")));
        let ev: String = ev.chars().take(500).collect();
        add("weak-algorithms".into(), "Weak SSH algorithms offered".into(), Severity::Medium, vec![], None, ev);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real `ssh-audit -j` output (v3.9.0) for OpenSSH 9.6p1 on Ubuntu 24.04 (host fingerprints removed).
    const SAMPLE: &str = include_str!("../tests/fixtures/sshaudit_sample.json");

    #[test]
    fn real_report_flags_weak_algorithms() {
        let r = parse_json(SAMPLE).unwrap();
        assert_eq!(r.software, "OpenSSH_9.6p1");
        assert!(r.cves.is_empty());
        assert!(r.weak.iter().any(|(c, a, _)| c == "mac" && a == "hmac-sha1-etm@openssh.com"), "{:?}", r.weak);
        let f = findings_for("10.0.0.5", 22, &r);
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].title.as_str(), f[0].severity, f[0].port), ("Weak SSH algorithms offered", Severity::Medium, Some(22)));
        assert!(f[0].evidence.contains("mac:") && f[0].evidence.contains("why:"), "{}", f[0].evidence);
        // `warn`-only algorithms (e.g. no post-quantum protection) are not reported.
        assert!(!f[0].evidence.contains("curve25519-sha256 "), "{}", f[0].evidence);
    }

    #[test]
    fn cves_become_findings() {
        let j = r#"{"banner":{"software":"OpenSSH_7.2p2"},"cves":[{"name":"cve-2016-6210","description":"user enumeration","cvssv2":4.3},{"name":"CVE-2018-15473","cvssv2":"5.0"},{"name":"bogus"}],"kex":[],"enc":[],"mac":[],"key":[]}"#;
        let r = parse_json(j).unwrap();
        let f = findings_for("h", 22, &r);
        assert_eq!(f.len(), 2);
        assert_eq!((f[0].cve.as_slice(), f[0].cvss, f[0].severity), (["CVE-2016-6210".to_string()].as_slice(), Some(4.3), Severity::Medium));
        assert_eq!(f[1].cvss, Some(5.0));
        assert_ne!(f[0].fingerprint, f[1].fingerprint);
    }

    #[test]
    fn rejects_non_reports() {
        assert!(parse_json("").is_none() && parse_json("[1]").is_none() && parse_json("{\"a\":1}").is_none() && parse_json("ERROR").is_none());
    }

    #[test]
    fn host_is_last_arg() {
        let a = SshAudit::default().build_args("10.0.0.5", 2222);
        assert_eq!(a.last().map(String::as_str), Some("10.0.0.5"));
        assert!(a.windows(2).any(|w| w == ["-p", "2222"]) && a.contains(&"-j".to_string()));
    }
}
