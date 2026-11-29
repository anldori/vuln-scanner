//! katana plugin (ProjectDiscovery): crawls the web services found by httpx / the port scanners to discover
//! pages and parameters. Each site gets one Info finding summarising the crawl; URLs with query parameters are
//! shared with nuclei (via `ScanOptions::add_urls`) for a DAST fuzzing pass.
//!
//! Safe by construction: GET-only (no form submission), restricted to the exact host (`-fs fqdn`), bounded depth,
//! time and rate, static assets filtered out.

use crate::common::{web_sites, Site};
use crate::exec::run_capture;
use anyhow::Result;
use async_trait::async_trait;
use serde_json::Value;
use vs_core::{Finding, ScanOptions, Scanner, Severity, Target};

const MAX_SITES: usize = 8;
const MAX_URLS: usize = 500;
const STATIC_EXT: &str = "png,jpg,jpeg,gif,svg,ico,css,woff,woff2,ttf,eot,otf,mp3,mp4,webm,webp,pdf,zip,gz";

pub struct Katana {
    pub binary: String,
    pub depth: u8,
    /// Crawl time budget per site (seconds).
    pub crawl_secs: u32,
    pub rate_limit: u32,
}

impl Default for Katana {
    fn default() -> Self {
        Self { binary: "katana".into(), depth: 2, crawl_secs: 60, rate_limit: 50 }
    }
}

impl Katana {
    /// Every site is the value of its own `-u`, so none can become a flag.
    pub fn build_args(&self, sites: &[String]) -> Vec<String> {
        let mut a: Vec<String> = ["-jsonl", "-silent", "-nc", "-duc", "-or", "-ob", "-iqp", "-fs", "fqdn", "-timeout", "10", "-retry", "1", "-c", "5"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        a.extend(["-d".to_string(), self.depth.to_string(), "-rl".into(), self.rate_limit.to_string(), "-ct".into(), format!("{}s", self.crawl_secs), "-ef".into(), STATIC_EXT.into()]);
        for s in sites {
            a.push("-u".into());
            a.push(s.clone());
        }
        a
    }
}

#[async_trait]
impl Scanner for Katana {
    fn name(&self) -> &'static str {
        "katana"
    }

    async fn run(&self, target: &Target, opts: &ScanOptions) -> Result<Vec<Finding>> {
        let sites = web_sites(target, &opts.found, false, MAX_SITES);
        if sites.is_empty() {
            opts.log("katana: no web services found, nothing to crawl");
            return Ok(vec![]);
        }
        let urls: Vec<String> = sites.iter().map(|s| s.url.clone()).collect();
        opts.log(&format!("katana: crawling {} web service(s), depth {} (max {}s each)", urls.len(), self.depth, self.crawl_secs));
        let budget = (self.crawl_secs as u64 + 30) * urls.len() as u64;
        let out = run_capture(&self.binary, &self.build_args(&urls), budget.min(opts.timeout_secs)).await?;
        let crawled = parse_jsonl(&out);
        let with_params: Vec<String> = crawled.iter().filter(|u| u.contains('?')).cloned().collect();
        opts.add_urls(with_params);
        Ok(findings_for(&sites, &crawled))
    }
}

/// Unique endpoints in crawl order (the first one per site is the entry page itself).
pub fn parse_jsonl(out: &str) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut urls = Vec::new();
    for line in out.lines().map(str::trim).filter(|l| l.starts_with('{')) {
        let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
        let Some(u) = v["request"]["endpoint"].as_str().filter(|u| u.starts_with("http://") || u.starts_with("https://")) else { continue };
        let u: String = u.chars().filter(|c| !c.is_control()).take(300).collect();
        if seen.insert(u.clone()) {
            urls.push(u);
        }
        if urls.len() >= MAX_URLS {
            break;
        }
    }
    urls
}

/// One Info finding per site that yielded URLs.
pub fn findings_for(sites: &[Site], crawled: &[String]) -> Vec<Finding> {
    let mut out = Vec::new();
    for s in sites {
        let mine: Vec<&String> = crawled.iter().filter(|u| u.as_str() == s.url || u.starts_with(&format!("{}/", s.url)) || u.starts_with(&format!("{}?", s.url))).collect();
        if mine.is_empty() {
            continue;
        }
        let params = mine.iter().filter(|u| u.contains('?')).count();
        let mut ev = format!("{} URL(s), {} with parameters", mine.len(), params);
        let sample: Vec<&str> = mine.iter().filter(|u| u.contains('?')).chain(mine.iter()).map(|u| u.as_str()).take(5).collect();
        ev.push_str(&format!(" | e.g. {}", sample.join(" ")));
        out.push(Finding {
            fingerprint: Finding::make_fingerprint(&s.host, Some(s.port), Some("tcp"), "katana-crawl"),
            host: s.host.clone(),
            port: Some(s.port),
            protocol: Some("tcp".into()),
            service: Some(s.service.clone()),
            title: format!("Web crawl: {} URL(s) discovered", mine.len()),
            severity: Severity::Info,
            cve: vec![],
            cvss: None,
            epss: None,
            kev: false,
            priority: 0.0,
            evidence: ev.chars().take(600).collect(),
            tool: "katana".into(),
            fix_available: None,
            vendor_priority: None,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real katana 1.8.0 output (`-jsonl -or -ob`) from crawling this portal's own UI.
    const SAMPLE: &str = include_str!("../tests/fixtures/katana_sample.jsonl");

    fn site(url: &str, port: u16) -> Site {
        Site { url: url.into(), host: "127.0.0.1".into(), port, scheme: "http", service: "http".into() }
    }

    #[test]
    fn parses_real_output() {
        let u = parse_jsonl(SAMPLE);
        assert_eq!(u.len(), 3, "{u:?}");
        assert_eq!(u[0], "http://127.0.0.1:18080");
        assert!(u.iter().any(|x| x.ends_with("/plugins")));
        let f = findings_for(&[site("http://127.0.0.1:18080", 18080), site("http://127.0.0.1:9", 9)], &u);
        assert_eq!(f.len(), 1); // the second site produced nothing
        assert_eq!((f[0].port, f[0].severity, f[0].tool.as_str()), (Some(18080), Severity::Info, "katana"));
        assert!(f[0].title.contains("3 URL(s)"), "{}", f[0].title);
    }

    #[test]
    fn counts_parameters_and_skips_junk() {
        let j = "{\"request\":{\"endpoint\":\"http://h:80/a?x=1\"}}\nnot json\n{\"request\":{\"endpoint\":\"javascript:alert(1)\"}}\n{\"request\":{\"endpoint\":\"http://h:80/a?x=1\"}}\n{\"request\":{\"endpoint\":\"http://h:80\"}}\n";
        let u = parse_jsonl(j);
        assert_eq!(u, ["http://h:80/a?x=1", "http://h:80"]);
        let f = findings_for(&[site("http://h:80", 80)], &u);
        assert!(f[0].evidence.contains("1 with parameters") && f[0].evidence.contains("a?x=1"), "{}", f[0].evidence);
        // A site whose URL is only a prefix of another host must not claim its URLs.
        assert!(findings_for(&[site("http://h:8", 8)], &u).is_empty());
    }

    #[test]
    fn sites_are_values_of_u_and_crawl_is_bounded() {
        let a = Katana::default().build_args(&["http://10.0.0.5:8080".into()]);
        assert!(a.windows(2).any(|w| w == ["-u", "http://10.0.0.5:8080"]));
        assert!(a.windows(2).any(|w| w == ["-fs", "fqdn"]) && a.windows(2).any(|w| w == ["-ct", "60s"]) && a.windows(2).any(|w| w == ["-d", "2"]));
        assert!(a.contains(&"-ob".to_string()) && a.contains(&"-duc".to_string()));
    }
}
