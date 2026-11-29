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
    /// Algorithms ssh-audit rates `fail` (broken / suspect) or `warn` (weak, not ideal).
    pub weak: Vec<Weak>,
    /// ssh-audit's own hardening advice (`recommendations`).
    pub fixes: Vec<Fix>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Fail,
    Warn,
}

#[derive(Debug, PartialEq)]
pub struct Weak {
    /// `kex`, `enc`, `mac` or `key`.
    pub cat: String,
    pub name: String,
    pub level: Level,
    pub reasons: Vec<String>,
}

#[derive(Debug, PartialEq)]
pub struct Fix {
    /// `critical` (fail-rated algorithms) or `warning`.
    pub level: Level,
    /// `del`, `add` or `chg`.
    pub action: String,
    pub cat: String,
    pub name: String,
    pub note: String,
}

fn num(v: &Value) -> Option<f32> {
    v.as_f64().map(|f| f as f32).or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

/// Text from a report, without control characters and capped at `max` chars.
fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

const CATS: [&str; 4] = ["kex", "enc", "mac", "key"];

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
        r.cves.push((id.to_ascii_uppercase(), cvss, clean(c["description"].as_str().unwrap_or(""), 160)));
    }
    for cat in CATS {
        for a in v[cat].as_array().into_iter().flatten() {
            let Some(name) = a["algorithm"].as_str() else { continue };
            for (key, level) in [("fail", Level::Fail), ("warn", Level::Warn)] {
                let reasons: Vec<String> = a["notes"][key].as_array().into_iter().flatten().filter_map(Value::as_str).map(|s| clean(s, 120)).collect();
                if !reasons.is_empty() {
                    r.weak.push(Weak { cat: cat.into(), name: clean(name, 80), level, reasons });
                }
            }
        }
    }
    for (key, level) in [("critical", Level::Fail), ("warning", Level::Warn)] {
        for action in ["del", "add", "chg"] {
            for cat in CATS {
                for item in v["recommendations"][key][action][cat].as_array().into_iter().flatten() {
                    let Some(name) = item["name"].as_str() else { continue };
                    r.fixes.push(Fix {
                        level,
                        action: action.into(),
                        cat: cat.into(),
                        name: clean(name, 80),
                        note: clean(item["notes"].as_str().unwrap_or(""), 120),
                    });
                }
            }
        }
    }
    Some(r)
}

/// The `sshd_config` keyword that holds algorithms of `cat`.
fn directive(cat: &str) -> &'static str {
    match cat {
        "kex" => "KexAlgorithms",
        "enc" => "Ciphers",
        "mac" => "MACs",
        _ => "HostKeyAlgorithms",
    }
}

/// `sshd_config` lines that drop `names` (`-name` removes an algorithm from the default list, OpenSSH 7.5+).
fn config_lines(items: &[(&str, &str)]) -> Vec<String> {
    CATS.iter()
        .filter_map(|cat| {
            let names: Vec<String> = items.iter().filter(|(c, _)| c == cat).map(|(_, n)| format!("-{n}")).collect();
            (!names.is_empty()).then(|| format!("{} {}", directive(cat), names.join(",")))
        })
        .collect()
}

/// ssh-audit's `fail` list is mostly "suspected" curves (a doubt, not a proven weakness) and broken primitives
/// such as SHA-1; a finding made only of the former is not worth Medium.
fn is_suspicion(reasons: &[String]) -> bool {
    reasons.iter().all(|r| r.contains("suspected"))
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
            evidence: ev.chars().take(2000).collect(),
            tool: "ssh-audit".into(),
            fix_available: None,
            vendor_priority: None,
        });
    };
    for (id, cvss, desc) in &r.cves {
        let sev = cvss.map(Severity::from_cvss).unwrap_or(Severity::Medium);
        add(id.clone(), format!("{} is affected by {id}", if r.software.is_empty() { "SSH server" } else { &r.software }), sev, vec![id.clone()], *cvss, desc.clone());
    }

    // Fail-rated algorithms: one finding, with the exact fix.
    let fails: Vec<&Weak> = r.weak.iter().filter(|w| w.level == Level::Fail).collect();
    if !fails.is_empty() {
        let mut ev = String::from("Algorithms offered that ssh-audit rates as failing:");
        for w in &fails {
            ev.push_str(&format!("\n- {} {}: {}", w.cat, w.name, w.reasons.join("; ")));
        }
        // ssh-audit's `critical/del` list is the exact removal advice; fall back to the algorithms seen.
        let dels: Vec<(&str, &str)> = r.fixes.iter().filter(|f| f.level == Level::Fail && f.action == "del").map(|f| (f.cat.as_str(), f.name.as_str())).collect();
        let dels = if dels.is_empty() { fails.iter().map(|w| (w.cat.as_str(), w.name.as_str())).collect() } else { dels };
        ev.push_str("\nRecommendation: add these lines to /etc/ssh/sshd_config, then reload sshd (HostKey files of a removed key type can be deleted too):");
        for l in config_lines(&dels) {
            ev.push_str(&format!("\n{l}"));
        }
        let sev = if fails.iter().all(|w| is_suspicion(&w.reasons)) { Severity::Low } else { Severity::Medium };
        add("weak-algorithms".into(), "Weak SSH algorithms offered".into(), sev, vec![], None, ev);
    }

    // Warn-rated algorithms and ssh-audit's "change" advice: lower priority. The post-quantum remark is left out,
    // it applies to nearly every key exchange and would drown the rest; algorithms already listed as failing
    // above are not repeated.
    let warns: Vec<(&Weak, Vec<&String>)> = r
        .weak
        .iter()
        .filter(|w| w.level == Level::Warn && !fails.iter().any(|f| f.cat == w.cat && f.name == w.name))
        .map(|w| (w, w.reasons.iter().filter(|x| !x.contains("post-quantum")).collect::<Vec<_>>()))
        .filter(|(_, rs)| !rs.is_empty())
        .collect();
    let chgs: Vec<&Fix> = r.fixes.iter().filter(|f| f.action == "chg").collect();
    if !warns.is_empty() || !chgs.is_empty() {
        let mut ev = String::new();
        if !warns.is_empty() {
            ev.push_str("Algorithms offered that ssh-audit warns about:");
            for (w, rs) in &warns {
                ev.push_str(&format!("\n- {} {}: {}", w.cat, w.name, rs.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("; ")));
            }
        }
        if !chgs.is_empty() {
            if !ev.is_empty() {
                ev.push('\n');
            }
            ev.push_str("Recommendation:");
            for c in &chgs {
                ev.push_str(&format!("\n- {} {}: {}", c.cat, c.name, if c.note.is_empty() { "see ssh-audit" } else { &c.note }));
                if c.note.contains("modulus") {
                    // The Diffie-Hellman group sizes live in /etc/ssh/moduli, not in sshd_config.
                    ev.push_str("\n  Keep only moduli of 3072 bits or more in /etc/ssh/moduli (back it up first): cp /etc/ssh/moduli /etc/ssh/moduli.bak && awk '$5 >= 3071' /etc/ssh/moduli.bak > /etc/ssh/moduli");
                }
            }
        }
        add("weak-algorithms-warn".into(), "SSH algorithms with weaknesses (warnings)".into(), Severity::Low, vec![], None, ev);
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
        assert!(r.weak.iter().any(|w| w.cat == "mac" && w.name == "hmac-sha1-etm@openssh.com" && w.level == Level::Fail), "{:?}", r.weak);
        let f = findings_for("10.0.0.5", 22, &r);
        assert_eq!(f.len(), 2, "{f:#?}");
        // Fail-rated algorithms: SHA-1 is a real weakness, so Medium; the exact fix comes from ssh-audit.
        let w = &f[0];
        assert_eq!((w.title.as_str(), w.severity, w.port), ("Weak SSH algorithms offered", Severity::Medium, Some(22)));
        assert!(w.evidence.contains("\n- mac hmac-sha1: using broken SHA-1 hash algorithm"), "{}", w.evidence);
        assert!(w.evidence.contains("\nRecommendation: add these lines") && w.evidence.contains("\nKexAlgorithms -ecdh-sha2-nistp256,-ecdh-sha2-nistp384,-ecdh-sha2-nistp521"), "{}", w.evidence);
        assert!(w.evidence.contains("\nMACs -hmac-sha1,-hmac-sha1-etm@openssh.com"), "{}", w.evidence);
        assert!(w.evidence.contains("\nHostKeyAlgorithms -ecdsa-sha2-nistp256"), "{}", w.evidence);
        // Warnings: separate Low finding, ssh-audit's "change" advice included, the post-quantum remark is not.
        let n = &f[1];
        assert_eq!((n.title.as_str(), n.severity), ("SSH algorithms with weaknesses (warnings)", Severity::Low));
        assert!(n.evidence.contains("\nRecommendation:\n- kex diffie-hellman-group-exchange-sha256: increase modulus size to 3072 bits or larger"), "{}", n.evidence);
        assert!(n.evidence.contains("awk '$5 >= 3071' /etc/ssh/moduli.bak"), "{}", n.evidence);
        // hmac-sha1 / the ecdsa key already fail above, so the warnings do not repeat them.
        assert!(!n.evidence.contains("hmac-sha1") && !n.evidence.contains("ecdsa"), "{}", n.evidence);
        assert!(n.evidence.contains("mac umac-64-etm@openssh.com: using small 64-bit tag size"), "{}", n.evidence);
        assert!(!n.evidence.contains("post-quantum") && !n.evidence.contains("curve25519-sha256"), "{}", n.evidence);
        assert_ne!(w.fingerprint, n.fingerprint);
    }

    #[test]
    fn only_suspected_curves_is_low_and_no_warn_finding_without_warnings() {
        let j = r#"{"banner":{"software":"OpenSSH_9.6p1"},"cves":[],"kex":[{"algorithm":"ecdh-sha2-nistp256","notes":{"fail":["using elliptic curves that are suspected as being backdoored"]}}],"enc":[],"mac":[],"key":[]}"#;
        let f = findings_for("h", 22, &parse_json(j).unwrap());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Low);
        // No `recommendations` in the report: the fix falls back to the algorithms that failed.
        assert!(f[0].evidence.ends_with("KexAlgorithms -ecdh-sha2-nistp256"), "{}", f[0].evidence);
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
