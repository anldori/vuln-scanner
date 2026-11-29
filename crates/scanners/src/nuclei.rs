//! nuclei plugin: runs `nuclei -jsonl` and converts each match into a [`Finding`].

use crate::common::web_sites;
use crate::exec::run_capture_partial;
use anyhow::Result;
use async_trait::async_trait;
use serde_json::Value;
use vs_core::{Finding, ScanOptions, Scanner, Severity, Target};

pub struct Nuclei {
    pub binary: String,
    /// Max requests per second sent by nuclei.
    pub rate_limit: u32,
    /// Max requests per second when the target is loopback (no network or third party is affected).
    pub loopback_rate_limit: u32,
}

impl Default for Nuclei {
    fn default() -> Self {
        Self { binary: "nuclei".into(), rate_limit: 50, loopback_rate_limit: 150 }
    }
}

impl Nuclei {
    /// Request rate for `target`: the loopback limit (never below the normal one) for local targets.
    fn rate_for(&self, target: &Target) -> u32 {
        if target.is_loopback() { self.rate_limit.max(self.loopback_rate_limit) } else { self.rate_limit }
    }

    fn base_args(&self, rate: u32) -> Vec<String> {
        let mut a: Vec<String> = [
            "-jsonl",
            "-silent",
            "-nc",           // no colour
            "-duc",          // never self-update during a scan
            "-ni",           // no interactsh: do not talk to external OAST servers
            "-timeout", "10",
            "-retries", "1",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        a.push("-rl".into());
        a.push(rate.to_string());
        // Progress as JSON lines on stderr (parsed by `stats_line`); works together with -silent.
        a.extend(["-stats", "-sj", "-si", "20"].map(String::from));
        a
    }

    pub fn build_args(&self, target: &Target, endpoints: &[String]) -> Vec<String> {
        let mut a = self.base_args(self.rate_for(target));
        // Target is the value of `-u`, so it can never be parsed as another flag.
        a.push("-u".into());
        a.push(target.as_arg());
        for e in endpoints {
            a.push("-u".into());
            a.push(e.clone());
        }
        a
    }

    /// Second pass over crawled URLs with query parameters: only the DAST (fuzzing) templates run.
    pub fn build_dast_args(&self, target: &Target, urls: &[String]) -> Vec<String> {
        let mut a = self.base_args(self.rate_for(target));
        a.push("-dast".into());
        for u in urls {
            a.push("-u".into());
            a.push(u.clone());
        }
        a
    }
}

#[async_trait]
impl Scanner for Nuclei {
    fn name(&self) -> &'static str {
        "nuclei"
    }

    async fn run(&self, target: &Target, opts: &ScanOptions) -> Result<Vec<Finding>> {
        let extra = web_endpoints(target, &opts.found);
        if !extra.is_empty() {
            opts.log(&format!("nuclei: also probing {} web port(s): {}", extra.len(), extra.join(", ")));
        }
        let n_hosts = extra.len() + 1;
        let timeout = nuclei_timeout(opts.timeout_secs);
        let (out, timed_out) = run_capture_partial(&self.binary, &self.build_args(target, &extra), timeout, |l| {
            if let Some(m) = stats_line(l, n_hosts) {
                opts.log(&format!("nuclei: {m}"));
            }
        })
        .await?;
        let mut findings = parse_jsonl(&out);
        if timed_out {
            opts.log(&format!(
                "nuclei: stopped at the {timeout}s limit, keeping the {} finding(s) found so far (raise NUCLEI_TIMEOUT_SECS, or scan fewer ports)",
                findings.len()
            ));
        }
        // URLs with parameters found by the crawler get a fuzzing pass; a failure here keeps the first pass.
        let dast = pick_dast_urls(&opts.urls());
        if !dast.is_empty() {
            opts.log(&format!("nuclei: fuzzing {} crawled URL(s) with parameters (DAST templates)", dast.len()));
            let n = dast.len();
            let r = run_capture_partial(&self.binary, &self.build_dast_args(target, &dast), timeout.min(1200), |l| {
                if let Some(m) = stats_line(l, n) {
                    opts.log(&format!("nuclei (DAST): {m}"));
                }
            })
            .await;
            match r {
                Ok((o, cut)) => {
                    if cut {
                        opts.log("nuclei: DAST pass stopped at its time limit, keeping partial results");
                    }
                    findings.extend(parse_jsonl(&o));
                }
                Err(e) => opts.log(&format!("nuclei: DAST pass failed, keeping the first pass: {e:#}")),
            }
        }
        Ok(findings)
    }
}

/// One `-stats -sj` line from nuclei's stderr -> `"45% (9500/21111 requests), 3 matched, 12 errors, 71 rps, 2m5s, 13 targets"`.
/// Nuclei is template-major (every template runs against all targets), so progress is for the whole run, not per
/// target. Other stderr lines (banner, info messages) give `None`.
fn stats_line(line: &str, n_targets: usize) -> Option<String> {
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    let f = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("?").to_string();
    Some(format!(
        "{}% ({}/{} requests), {} matched, {} errors, {} rps, elapsed {}, {} target(s)",
        f("percent"), f("requests"), f("total"), f("matched"), f("errors"), f("rps"), f("duration"), n_targets
    ))
}

/// Time limit for one nuclei run: `NUCLEI_TIMEOUT_SECS`, default one hour (never below the generic scan timeout).
/// Nuclei sends ~21k requests per web target, so a few targets at 50 req/s take far longer than the generic 900s.
fn nuclei_timeout(generic: u64) -> u64 {
    let v = std::env::var("NUCLEI_TIMEOUT_SECS").ok().and_then(|v| v.trim().parse::<u64>().ok()).filter(|&v| v > 0);
    v.unwrap_or(3600).max(generic)
}

/// Max extra endpoints handed to nuclei in one run.
const MAX_ENDPOINTS: usize = 256;
/// Max crawled URLs fuzzed by the DAST pass (about 120 requests each).
const MAX_DAST_URLS: usize = 40;

/// `scheme://host:port` URLs for the web services among `findings` (see [`web_sites`]); default ports are
/// skipped because nuclei already probes them from the plain target.
pub fn web_endpoints(target: &Target, findings: &[Finding]) -> Vec<String> {
    web_sites(target, findings, true, MAX_ENDPOINTS).into_iter().map(|s| s.url).collect()
}

/// Crawled URLs worth fuzzing: they carry query parameters. One per (path, parameter names).
pub fn pick_dast_urls(urls: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for u in urls {
        let Some((path, query)) = u.split_once('?') else { continue };
        let mut names: Vec<&str> = query.split('&').filter_map(|kv| kv.split('=').next()).filter(|n| !n.is_empty()).collect();
        if names.is_empty() || !(u.starts_with("http://") || u.starts_with("https://")) {
            continue;
        }
        names.sort_unstable();
        if seen.insert((path.to_string(), names.join(","))) {
            out.push(u.clone());
        }
        if out.len() >= MAX_DAST_URLS {
            break;
        }
    }
    out
}

fn severity_of(s: &str) -> Severity {
    match s.to_ascii_lowercase().as_str() {
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => Severity::Info,
    }
}

/// `classification.cve-id` is an array in current nuclei, a string in old templates, or null.
fn cve_ids(v: &Value) -> Vec<String> {
    let ids: Vec<&str> = match v {
        Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
        Value::String(s) => s.split(',').map(str::trim).collect(),
        _ => vec![],
    };
    let mut out: Vec<String> = ids
        .into_iter()
        .map(|s| s.to_ascii_uppercase())
        .filter(|s| s.starts_with("CVE-"))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Split `scheme://host:port/path` or `host:port` into (host, port, scheme).
fn split_location(loc: &str) -> (String, Option<u16>, Option<String>) {
    let (scheme, rest) = match loc.split_once("://") {
        Some((s, r)) => (Some(s.to_ascii_lowercase()), r),
        None => (None, loc),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        // [v6]:port
        match stripped.split_once(']') {
            Some((h, p)) => (h.to_string(), p.strip_prefix(':').and_then(|p| p.parse().ok())),
            None => (authority.to_string(), None),
        }
    } else if authority.matches(':').count() == 1 {
        let (h, p) = authority.split_once(':').unwrap_or((authority, ""));
        (h.to_string(), p.parse().ok())
    } else {
        (authority.to_string(), None)
    };
    let port = port.or(match scheme.as_deref() {
        Some("http") => Some(80),
        Some("https") => Some(443),
        _ => None,
    });
    (host, port, scheme)
}

/// Parse nuclei `-jsonl` output. Unparseable lines are skipped (nuclei may print stray text).
pub fn parse_jsonl(out: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for line in out.lines().map(str::trim).filter(|l| l.starts_with('{')) {
        let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
        let Some(template) = v["template-id"].as_str() else { continue };
        let info = &v["info"];

        let loc = v["matched-at"].as_str().or_else(|| v["host"].as_str()).unwrap_or("");
        let (loc_host, port, scheme) = split_location(loc);
        // Prefer the resolved IP so findings line up with nmap's; fall back to the name.
        let host = v["ip"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or(loc_host);
        if host.is_empty() {
            continue;
        }
        let proto = match v["type"].as_str() {
            Some("udp") => "udp",
            _ => "tcp",
        };
        let cves = cve_ids(&info["classification"]["cve-id"]);
        let cvss = info["classification"]["cvss-score"].as_f64().map(|f| f as f32).filter(|f| *f > 0.0);
        let mut severity = severity_of(info["severity"].as_str().unwrap_or("info"));
        if let Some(c) = cvss {
            severity = severity.max(Severity::from_cvss(c));
        }

        let name = info["name"].as_str().unwrap_or(template);
        let mut evidence = loc.to_string();
        if let Some(extra) = v["extracted-results"].as_array() {
            let joined: Vec<&str> = extra.iter().filter_map(Value::as_str).collect();
            if !joined.is_empty() {
                evidence.push_str(" → ");
                evidence.push_str(&joined.join(", "));
            }
        }

        findings.push(Finding {
            fingerprint: Finding::make_fingerprint(&host, port, Some(proto), template),
            host,
            port,
            protocol: Some(proto.to_string()),
            service: scheme,
            title: name.to_string(),
            severity,
            cve: cves,
            cvss,
            epss: None,
            kev: false,
            priority: 0.0,
            evidence,
            tool: "nuclei".into(),
            fix_available: None,
            vendor_priority: None,
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    #[test]
    fn stats_line_parses_progress_and_ignores_noise() {
        let l = r#"{"duration":"0:01:35","errors":"32","hosts":"1","matched":"2","percent":"33","requests":"7026","rps":"73","startedAt":"x","templates":"11330","total":"21111"}"#;
        let m = stats_line(l, 13).unwrap();
        assert!(m.starts_with("33% (7026/21111 requests), 2 matched"), "{m}");
        assert!(m.contains("13 target(s)"));
        assert!(stats_line("[INF] Templates loaded", 1).is_none());
        assert!(stats_line("   __     _", 1).is_none());
    }

    use super::*;

    const SAMPLE: &str = include_str!("../tests/fixtures/nuclei_sample.jsonl");

    #[test]
    fn parses_matches_and_skips_garbage() {
        let f = parse_jsonl(SAMPLE);
        assert_eq!(f.len(), 4, "{f:#?}");

        let info = &f[0];
        assert_eq!(info.severity, Severity::Info);
        assert_eq!(info.port, Some(80));
        assert!(info.evidence.contains("Apache/2.4.49"));

        let cve = &f[1];
        assert_eq!(cve.cve, ["CVE-2021-41773", "CVE-2021-42013"]);
        assert_eq!(cve.cvss, Some(7.5));
        assert_eq!(cve.severity, Severity::High);
        assert_eq!(cve.port, Some(8080));
        assert_eq!(cve.host, "192.168.1.10");

        let xfo = &f[2];
        assert_eq!(xfo.port, Some(443));
        assert!(xfo.cve.is_empty());
        assert_eq!(xfo.severity, Severity::Low);

        assert_eq!(f[3].port, Some(2222));
        assert_eq!(f[3].severity, Severity::Info); // "unknown" => info
    }

    #[test]
    fn fingerprints_differ_per_template() {
        let f = parse_jsonl(SAMPLE);
        assert_ne!(f[0].fingerprint, f[1].fingerprint);
    }

    #[test]
    fn target_is_value_of_u_flag() {
        let n = Nuclei::default();
        let args = n.build_args(&Target::parse("10.0.0.5").unwrap(), &[]);
        let i = args.iter().position(|a| a == "-u").unwrap();
        assert_eq!(args[i + 1], "10.0.0.5");
        assert!(args.contains(&"-ni".to_string()));
    }

    #[test]
    fn endpoints_become_extra_u_flags() {
        let n = Nuclei::default();
        let args = n.build_args(&Target::parse("10.0.0.5").unwrap(), &["http://10.0.0.5:8080".into()]);
        let us: Vec<&String> = args.iter().enumerate().filter(|(_, a)| *a == "-u").map(|(i, _)| &args[i + 1]).collect();
        assert_eq!(us, ["10.0.0.5", "http://10.0.0.5:8080"]);
    }

    fn open_port(host: &str, port: u16, svc: Option<&str>) -> Finding {
        Finding {
            fingerprint: String::new(),
            host: host.into(),
            port: Some(port),
            protocol: Some("tcp".into()),
            service: svc.map(String::from),
            title: String::new(),
            severity: Severity::Info,
            cve: vec![],
            cvss: None,
            epss: None,
            kev: false,
            priority: 0.0,
            evidence: String::new(),
            tool: "rustscan".into(),
            fix_available: None,
            vendor_priority: None,
        }
    }

    #[test]
    fn web_endpoints_picks_http_ports_only() {
        let f = [
            open_port("10.0.0.5", 80, Some("http")),     // default port: covered by the plain target
            open_port("10.0.0.5", 8080, Some("http")),
            open_port("10.0.0.5", 8443, Some("https")),
            open_port("10.0.0.5", 8080, Some("http")),   // duplicate
            open_port("10.0.0.5", 22, Some("ssh")),
            open_port("10.0.0.5", 9999, None),
            open_port("::1", 3000, Some("http")),
        ];
        let t = Target::parse("10.0.0.5").unwrap();
        assert_eq!(web_endpoints(&t, &f), ["http://10.0.0.5:8080", "https://10.0.0.5:8443", "http://[::1]:3000"]);
        // Hostname target keeps the name instead of the resolved IP.
        let t = Target::parse("example.com").unwrap();
        assert_eq!(web_endpoints(&t, &f[1..2]), ["http://example.com:8080"]);
    }

    #[test]
    fn loopback_targets_get_the_higher_rate_limit() {
        let n = Nuclei::default();
        let rl = |t: &str| {
            let a = n.build_args(&Target::parse(t).unwrap(), &[]);
            a[a.iter().position(|x| x == "-rl").unwrap() + 1].clone()
        };
        assert_eq!(rl("127.0.0.1"), "150");
        assert_eq!(rl("::1"), "150");
        assert_eq!(rl("127.0.0.0/8"), "150");
        assert_eq!(rl("localhost"), "150");
        assert_eq!(rl("10.0.0.5"), "50");
        assert_eq!(rl("0.0.0.0/0"), "50");
        assert_eq!(rl("example.com"), "50");
    }

    #[test]
    fn dast_pass_only_takes_parameterised_urls_once_per_shape() {
        let urls: Vec<String> = ["http://h:80/a", "http://h:80/s?id=1", "http://h:80/s?id=2", "http://h:80/s?id=3&q=x", "http://h:80/s?q=1&id=9", "ftp://h/x?a=1", "http://h:80/p?"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(pick_dast_urls(&urls), ["http://h:80/s?id=1", "http://h:80/s?id=3&q=x"]);
        let a = Nuclei::default().build_dast_args(&Target::parse("10.0.0.5").unwrap(), &urls[1..2]);
        assert!(a.contains(&"-dast".to_string()) && a.windows(2).any(|w| w == ["-u", "http://h:80/s?id=1"]));
    }

    #[test]
    fn split_location_cases() {
        assert_eq!(split_location("https://a.b/x"), ("a.b".into(), Some(443), Some("https".into())));
        assert_eq!(split_location("1.2.3.4:2222"), ("1.2.3.4".into(), Some(2222), None));
        assert_eq!(split_location("http://[::1]:8080/"), ("::1".into(), Some(8080), Some("http".into())));
    }
}
