//! sslscan plugin (https://github.com/rbsec/sslscan): TLS configuration audit of the TLS ports found by the
//! port scanners / httpx - obsolete protocols, weak ciphers, Heartbleed, insecure renegotiation, compression
//! and certificate problems. Parses sslscan's XML (`--xml=-`).

use crate::common::tls_ports;
use crate::exec::run_capture;
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use std::collections::HashMap;
use vs_core::{Finding, ScanOptions, Scanner, Severity, Target};

/// Max TLS ports audited per scan.
const MAX_PORTS: usize = 32;
/// Per-port time limit (seconds).
const PORT_TIMEOUT: u64 = 90;

pub struct SslScan {
    pub binary: String,
}

impl Default for SslScan {
    fn default() -> Self {
        Self { binary: "sslscan".into() }
    }
}

impl SslScan {
    /// `endpoint` is `host:port` (validated by the caller) and is the last positional argument.
    pub fn build_args(&self, endpoint: &str) -> Vec<String> {
        ["--xml=-", "--no-colour", "--no-failed", "--timeout=10", endpoint].iter().map(|s| s.to_string()).collect()
    }
}

#[async_trait]
impl Scanner for SslScan {
    fn name(&self) -> &'static str {
        "sslscan"
    }

    async fn run(&self, target: &Target, opts: &ScanOptions) -> Result<Vec<Finding>> {
        let ports = tls_ports(target, &opts.found, MAX_PORTS);
        if ports.is_empty() {
            opts.log("sslscan: no TLS ports found, nothing to audit");
            return Ok(vec![]);
        }
        let mut findings = Vec::new();
        let (mut ok, mut last_err) = (0, None);
        for (f, port, endpoint) in &ports {
            opts.log(&format!("sslscan: auditing {endpoint}"));
            match run_capture(&self.binary, &self.build_args(endpoint), PORT_TIMEOUT.min(opts.timeout_secs)).await {
                Ok(out) => {
                    ok += 1;
                    findings.extend(findings_for(&f.host, *port, f.service.as_deref(), &parse_xml(&out)));
                }
                Err(e) => {
                    opts.log(&format!("sslscan: {endpoint}: {e:#}"));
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

#[derive(Debug, Default, PartialEq)]
pub struct Cipher {
    pub version: String,
    pub bits: u32,
    pub name: String,
    pub strength: String,
}

#[derive(Debug, Default, PartialEq)]
pub struct Report {
    /// `(type, version)` of every protocol the server has enabled, e.g. `("tls", "1.0")`.
    pub protocols: Vec<(String, String)>,
    pub ciphers: Vec<Cipher>,
    pub heartbleed: bool,
    /// Server supports client-initiated renegotiation insecurely (`supported=1 secure=0`).
    pub insecure_renegotiation: bool,
    pub compression: bool,
    pub self_signed: bool,
    pub expired: bool,
    pub signature_algorithm: String,
    pub key_type: String,
    pub key_bits: u32,
    pub subject: String,
    pub not_after: String,
}

fn attrs(e: &BytesStart) -> HashMap<String, String> {
    e.attributes()
        .flatten()
        .filter_map(|a| Some((a.key.as_ref().to_string(), a.normalized_value(XmlVersion::Implicit1_0).ok()?.into_owned())))
        .collect()
}

fn flag(m: &HashMap<String, String>, k: &str) -> bool {
    matches!(m.get(k).map(String::as_str), Some("1" | "true"))
}

/// Tolerant parser: unknown tags are ignored, a truncated document yields what was read so far.
pub fn parse_xml(out: &str) -> Report {
    let xml = out.find("<?xml").or_else(|| out.find("<document")).map(|i| &out[i..]).unwrap_or(out);
    let mut r = Report::default();
    let mut rd = Reader::from_str(xml);
    let mut cur = String::new(); // element whose text we are reading
    loop {
        let ev = match rd.read_event() {
            Ok(Event::Eof) | Err(_) => break,
            Ok(ev) => ev,
        };
        match ev {
            Event::Start(ref e) | Event::Empty(ref e) => {
                let name = e.name().as_ref().to_string();
                let a = attrs(e);
                match name.as_str() {
                    "protocol" if flag(&a, "enabled") => {
                        r.protocols.push((a.get("type").cloned().unwrap_or_default(), a.get("version").cloned().unwrap_or_default()));
                    }
                    "cipher" => r.ciphers.push(Cipher {
                        version: a.get("sslversion").cloned().unwrap_or_default(),
                        bits: a.get("bits").and_then(|b| b.parse().ok()).unwrap_or(0),
                        name: a.get("cipher").cloned().unwrap_or_default(),
                        strength: a.get("strength").cloned().unwrap_or_default(),
                    }),
                    "heartbleed" if flag(&a, "vulnerable") => r.heartbleed = true,
                    "renegotiation" if flag(&a, "supported") && a.contains_key("secure") && !flag(&a, "secure") => r.insecure_renegotiation = true,
                    "compression" if flag(&a, "supported") => r.compression = true,
                    "pk" => {
                        r.key_type = a.get("type").cloned().unwrap_or_default();
                        r.key_bits = a.get("bits").and_then(|b| b.parse().ok()).unwrap_or(0);
                    }
                    _ => {}
                }
                cur = if matches!(ev, Event::Start(_)) { name } else { String::new() };
            }
            Event::Text(t) => {
                let text = t.xml_content(XmlVersion::Implicit1_0).trim().to_string();
                if text.is_empty() {
                    continue;
                }
                match cur.as_str() {
                    "self-signed" => r.self_signed = text == "true",
                    "expired" => r.expired = text == "true",
                    "signature-algorithm" => r.signature_algorithm = text,
                    "subject" => r.subject = text.chars().take(120).collect(),
                    "not-valid-after" => r.not_after = text,
                    _ => {}
                }
            }
            Event::End(_) => cur.clear(),
            _ => {}
        }
    }
    r
}

fn is_weak(c: &Cipher) -> bool {
    let n = c.name.to_ascii_uppercase();
    c.strength.eq_ignore_ascii_case("weak")
        || (c.bits > 0 && c.bits < 112)
        || n.contains("NULL")
        || n.contains("EXPORT")
        || n.contains("ANON")
        || n.starts_with("ADH")
        || n.starts_with("AECDH")
        || n.contains("RC4")
        || n.contains("RC2")
        || n.contains("-MD5")
        || (n.contains("DES") && !n.contains("3DES") && !n.contains("DES-CBC3"))
}

fn is_3des(c: &Cipher) -> bool {
    let n = c.name.to_ascii_uppercase();
    n.contains("3DES") || n.contains("DES-CBC3")
}

/// Turn a parsed report into findings for `host:port`.
pub fn findings_for(host: &str, port: u16, service: Option<&str>, r: &Report) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut add = |id: &str, title: String, sev: Severity, cve: &[&str], ev: String| {
        out.push(Finding {
            fingerprint: Finding::make_fingerprint(host, Some(port), Some("tcp"), &format!("sslscan-{id}")),
            host: host.to_string(),
            port: Some(port),
            protocol: Some("tcp".into()),
            service: service.map(String::from),
            title,
            severity: sev,
            cve: cve.iter().map(|c| c.to_string()).collect(),
            cvss: None,
            epss: None,
            kev: false,
            priority: 0.0,
            evidence: ev,
            tool: "sslscan".into(),
            fix_available: None,
            vendor_priority: None,
        });
    };

    for (ty, ver) in &r.protocols {
        match (ty.as_str(), ver.as_str()) {
            ("ssl", "2") => add("ssl2", "SSLv2 enabled".into(), Severity::High, &[], "server accepts SSLv2".into()),
            ("ssl", "3") => add("ssl3", "SSLv3 enabled (POODLE)".into(), Severity::High, &["CVE-2014-3566"], "server accepts SSLv3".into()),
            ("tls", "1.0") => add("tls1.0", "Deprecated TLS 1.0 enabled".into(), Severity::Medium, &[], "server accepts TLSv1.0".into()),
            ("tls", "1.1") => add("tls1.1", "Deprecated TLS 1.1 enabled".into(), Severity::Medium, &[], "server accepts TLSv1.1".into()),
            _ => {}
        }
    }
    let list = |cs: Vec<&Cipher>| -> String {
        let mut v: Vec<String> = cs.iter().take(8).map(|c| format!("{} {} ({} bit)", c.version, c.name, c.bits)).collect();
        if cs.len() > 8 {
            v.push(format!("+{} more", cs.len() - 8));
        }
        v.join("; ")
    };
    let weak: Vec<&Cipher> = r.ciphers.iter().filter(|c| is_weak(c)).collect();
    if !weak.is_empty() {
        add("weak-ciphers", "Weak TLS ciphers accepted".into(), Severity::Medium, &[], list(weak));
    }
    let des: Vec<&Cipher> = r.ciphers.iter().filter(|c| is_3des(c)).collect();
    if !des.is_empty() {
        add("sweet32", "3DES cipher accepted (SWEET32)".into(), Severity::Medium, &["CVE-2016-2183"], list(des));
    }
    if r.heartbleed {
        add("heartbleed", "OpenSSL Heartbleed".into(), Severity::Critical, &["CVE-2014-0160"], "server is vulnerable to Heartbleed".into());
    }
    if r.insecure_renegotiation {
        add("insecure-renegotiation", "Insecure TLS renegotiation".into(), Severity::Medium, &["CVE-2009-3555"], "client-initiated renegotiation without secure renegotiation".into());
    }
    if r.compression {
        add("compression", "TLS compression enabled (CRIME)".into(), Severity::Medium, &["CVE-2012-4929"], "server supports TLS compression".into());
    }
    let cert = format!("subject={} notAfter={}", r.subject, r.not_after);
    if r.expired {
        add("cert-expired", "TLS certificate expired".into(), Severity::Medium, &[], cert.clone());
    }
    if r.self_signed {
        add("cert-selfsigned", "Self-signed TLS certificate".into(), Severity::Low, &[], cert.clone());
    }
    let sig = r.signature_algorithm.to_ascii_lowercase();
    if sig.contains("md5") || sig.contains("sha1") {
        add("cert-weaksig", "TLS certificate uses a weak signature".into(), Severity::Medium, &[], format!("{} ({})", r.signature_algorithm, cert));
    }
    if r.key_type.eq_ignore_ascii_case("rsa") && r.key_bits > 0 && r.key_bits < 2048 {
        add("cert-weakkey", "TLS certificate key too short".into(), Severity::Medium, &[], format!("RSA {} bit ({})", r.key_bits, cert));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = include_str!("../tests/fixtures/sslscan_sample.xml");

    fn titles(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.title.as_str()).collect()
    }

    #[test]
    fn parses_report() {
        let r = parse_xml(SAMPLE);
        assert_eq!(r.protocols, [("ssl".to_string(), "3".to_string()), ("tls".into(), "1.0".into()), ("tls".into(), "1.2".into())]);
        assert_eq!(r.ciphers.len(), 4);
        assert!(r.heartbleed && r.compression && r.insecure_renegotiation);
        assert!(r.self_signed && r.expired);
        assert_eq!((r.key_type.as_str(), r.key_bits), ("RSA", 1024));
        assert_eq!(r.signature_algorithm, "sha1WithRSAEncryption");
    }

    #[test]
    fn maps_to_findings() {
        let f = findings_for("10.0.0.5", 443, Some("https"), &parse_xml(SAMPLE));
        let t = titles(&f);
        for want in [
            "SSLv3 enabled (POODLE)",
            "Deprecated TLS 1.0 enabled",
            "Weak TLS ciphers accepted",
            "3DES cipher accepted (SWEET32)",
            "OpenSSL Heartbleed",
            "Insecure TLS renegotiation",
            "TLS compression enabled (CRIME)",
            "TLS certificate expired",
            "Self-signed TLS certificate",
            "TLS certificate uses a weak signature",
            "TLS certificate key too short",
        ] {
            assert!(t.contains(&want), "missing {want}: {t:?}");
        }
        assert!(!t.contains(&"Deprecated TLS 1.1 enabled"));
        let hb = f.iter().find(|f| f.title == "OpenSSL Heartbleed").unwrap();
        assert_eq!((hb.severity, hb.cve.as_slice()), (Severity::Critical, ["CVE-2014-0160".to_string()].as_slice()));
        // The strong cipher is not reported as weak.
        let weak = f.iter().find(|f| f.title == "Weak TLS ciphers accepted").unwrap();
        assert!(weak.evidence.contains("RC4") && !weak.evidence.contains("AES256-GCM"), "{}", weak.evidence);
        let mut fps: Vec<_> = f.iter().map(|f| &f.fingerprint).collect();
        fps.sort();
        fps.dedup();
        assert_eq!(fps.len(), f.len());
    }

    #[test]
    fn clean_server_has_no_findings_and_garbage_is_harmless() {
        let ok = r#"<document><ssltest host="h" port="443"><protocol type="tls" version="1.2" enabled="1"/><protocol type="tls" version="1.0" enabled="0"/>
          <renegotiation supported="1" secure="1"/><compression supported="0"/><heartbleed sslversion="TLSv1.2" vulnerable="0"/>
          <cipher status="preferred" sslversion="TLSv1.2" bits="256" cipher="ECDHE-RSA-AES256-GCM-SHA384" strength="strong"/>
          <certificates><certificate type="short"><self-signed>false</self-signed><expired>false</expired></certificate></certificates></ssltest></document>"#;
        assert!(findings_for("h", 443, None, &parse_xml(ok)).is_empty());
        assert!(findings_for("h", 443, None, &parse_xml("ERROR: boom <<<")).is_empty());
    }

    #[test]
    fn endpoint_is_last_positional_arg() {
        let a = SslScan::default().build_args("10.0.0.5:443");
        assert_eq!(a.last().map(String::as_str), Some("10.0.0.5:443"));
        assert!(a.contains(&"--xml=-".to_string()));
    }
}
