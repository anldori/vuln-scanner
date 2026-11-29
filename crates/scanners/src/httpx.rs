//! httpx plugin (ProjectDiscovery): finds which open ports really speak HTTP(S) - on any port, not only the
//! well-known ones - and records title / server / technologies. Its `http`/`https` findings are what nuclei
//! and sslscan aim at afterwards.
//!
//! NOTE: many distros ship an unrelated Python `httpx` CLI under the same name; [`is_projectdiscovery`] tells
//! them apart so the wrong one is never run.

use crate::common::{open_tcp_ports, probe_host};
use crate::exec::run_capture;
use anyhow::Result;
use async_trait::async_trait;
use serde_json::Value;
use vs_core::{Finding, ScanOptions, Scanner, Severity, Target};

/// Max `host:port` inputs per run.
const MAX_INPUTS: usize = 512;

/// Services identified by banner as definitely not web: no point probing them over HTTP.
const NON_WEB: &[&str] = &["ssh", "ftp", "smtp", "pop3", "imap", "mysql", "telnet", "postgresql", "redis", "mongodb"];

pub struct Httpx {
    pub binary: String,
    /// Max requests per second.
    pub rate_limit: u32,
}

impl Default for Httpx {
    fn default() -> Self {
        Self { binary: "httpx".into(), rate_limit: 50 }
    }
}

/// True if `binary` is ProjectDiscovery's httpx (and not the Python `httpx` CLI).
pub fn is_projectdiscovery(binary: &str) -> bool {
    let Ok(out) = std::process::Command::new(binary)
        .arg("-version")
        .stdin(std::process::Stdio::null())
        .output()
    else {
        return false;
    };
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)).to_ascii_lowercase();
    text.contains("projectdiscovery") || text.contains("current version")
}

impl Httpx {
    /// `inputs` are `host:port` values; each one is the value of its own `-u`, so none can become a flag.
    pub fn build_args(&self, inputs: &[String]) -> Vec<String> {
        let mut a: Vec<String> = ["-json", "-silent", "-nc", "-duc", "-title", "-td", "-sc", "-server", "-timeout", "10", "-retries", "1"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        a.push("-rl".into());
        a.push(self.rate_limit.to_string());
        for i in inputs {
            a.push("-u".into());
            a.push(i.clone());
        }
        a
    }
}

/// `host:port` inputs for the open ports in `found` that might be web services.
pub fn inputs(target: &Target, found: &[Finding]) -> Vec<String> {
    let mut out = Vec::new();
    for (f, port) in open_tcp_ports(found) {
        if f.service.as_deref().is_some_and(|s| NON_WEB.contains(&s)) {
            continue;
        }
        if let Some(h) = probe_host(target, f) {
            out.push(format!("{h}:{port}"));
        }
        if out.len() >= MAX_INPUTS {
            break;
        }
    }
    out
}

#[async_trait]
impl Scanner for Httpx {
    fn name(&self) -> &'static str {
        "httpx"
    }

    async fn run(&self, target: &Target, opts: &ScanOptions) -> Result<Vec<Finding>> {
        let inputs = inputs(target, &opts.found);
        if inputs.is_empty() {
            opts.log("httpx: no open ports to probe (run a port scanner first)");
            return Ok(vec![]);
        }
        opts.log(&format!("httpx: probing {} open port(s) for web services", inputs.len()));
        let out = run_capture(&self.binary, &self.build_args(&inputs), opts.timeout_secs).await?;
        Ok(parse_jsonl(&out))
    }
}

/// httpx prints numbers as strings in some versions (`"port":"8080"`).
fn num(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

/// Printable, bounded text so page titles are safe to store and render.
fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect::<String>().trim().to_string()
}

pub fn parse_jsonl(out: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for line in out.lines().map(str::trim).filter(|l| l.starts_with('{')) {
        let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
        if v["failed"].as_bool() == Some(true) {
            continue;
        }
        let scheme = match v["scheme"].as_str() {
            Some(s @ ("http" | "https")) => s,
            _ => continue,
        };
        let Some(port) = num(&v["port"]).and_then(|p| u16::try_from(p).ok()) else { continue };
        let host = v["host"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or_else(|| v["input"].as_str().and_then(|i| i.rsplit_once(':').map(|x| x.0)))
            .unwrap_or("")
            .trim_matches(['[', ']'])
            .to_string();
        if host.is_empty() {
            continue;
        }
        let title = clean(v["title"].as_str().unwrap_or(""), 80);
        let server = clean(v["webserver"].as_str().unwrap_or(""), 60);
        let tech: Vec<String> = v["tech"].as_array().map(|a| a.iter().filter_map(Value::as_str).map(|s| clean(s, 40)).take(12).collect()).unwrap_or_default();
        let status = num(&v["status_code"]);

        let mut ev = clean(v["url"].as_str().unwrap_or(""), 120);
        if let Some(s) = status {
            ev.push_str(&format!(" [{s}]"));
        }
        if !title.is_empty() {
            ev.push_str(&format!(" \"{title}\""));
        }
        if !server.is_empty() {
            ev.push_str(&format!(" server={server}"));
        }
        if !tech.is_empty() {
            ev.push_str(&format!(" tech={}", tech.join(",")));
        }
        findings.push(Finding {
            fingerprint: Finding::make_fingerprint(&host, Some(port), Some("tcp"), "httpx-web"),
            host,
            port: Some(port),
            protocol: Some("tcp".into()),
            service: Some(scheme.into()),
            title: format!("Web service ({scheme})"),
            severity: Severity::Info,
            cve: vec![],
            cvss: None,
            epss: None,
            kev: false,
            priority: 0.0,
            evidence: ev,
            tool: "httpx".into(),
            fix_available: None,
            vendor_priority: None,
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = include_str!("../tests/fixtures/httpx_sample.jsonl");

    fn open(host: &str, port: u16, svc: Option<&str>) -> Finding {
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
    fn parses_web_services_and_skips_failures() {
        let f = parse_jsonl(SAMPLE);
        assert_eq!(f.len(), 2, "{f:#?}");
        assert_eq!((f[0].host.as_str(), f[0].port, f[0].service.as_deref()), ("10.0.0.5", Some(8080), Some("http")));
        assert!(f[0].evidence.contains("Apache/2.4.49") && f[0].evidence.contains("Index of /"), "{}", f[0].evidence);
        assert_eq!((f[1].port, f[1].service.as_deref()), (Some(9443), Some("https")));
    }

    #[test]
    fn inputs_skip_non_web_and_use_hostname() {
        let found = [open("10.0.0.5", 22, Some("ssh")), open("10.0.0.5", 8080, Some("http")), open("10.0.0.5", 9999, None), open("10.0.0.5", 9999, None)];
        assert_eq!(inputs(&Target::parse("10.0.0.5").unwrap(), &found), ["10.0.0.5:8080", "10.0.0.5:9999"]);
        assert_eq!(inputs(&Target::parse("lab.example.com").unwrap(), &found[1..2]), ["lab.example.com:8080"]);
    }

    #[test]
    fn each_input_is_value_of_u() {
        let a = Httpx::default().build_args(&["10.0.0.5:80".into(), "10.0.0.5:81".into()]);
        let us: Vec<&String> = a.iter().enumerate().filter(|(_, x)| *x == "-u").map(|(i, _)| &a[i + 1]).collect();
        assert_eq!(us, ["10.0.0.5:80", "10.0.0.5:81"]);
        assert!(a.contains(&"-duc".to_string()));
    }
}
