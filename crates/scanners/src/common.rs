//! Helpers shared by plugins that aim at ports found by earlier plugins.

use vs_core::{Finding, Target};

/// Host to hand to a tool for finding `f`: the scan's hostname when the target is a name (keeps virtual
/// hosting / TLS SNI working), otherwise the finding's IP. Findings are not trusted blindly: the result must
/// itself be a valid single host (never a CIDR, never something starting with `-`). IPv6 is bracketed.
pub fn probe_host(target: &Target, f: &Finding) -> Option<String> {
    let host = match target {
        Target::Host(h) => h.clone(),
        _ => f.host.clone(),
    };
    match Target::parse(&host) {
        Ok(Target::Ip(_)) | Ok(Target::Host(_)) => {}
        _ => return None,
    }
    Some(if host.contains(':') { format!("[{host}]") } else { host })
}

/// Open TCP ports (`host`, `port`) among `found`, one per (host, port), in discovery order.
pub fn open_tcp_ports(found: &[Finding]) -> Vec<(&Finding, u16)> {
    let mut seen = std::collections::HashSet::new();
    found
        .iter()
        .filter_map(|f| Some((f, f.port?)))
        .filter(|(f, _)| f.protocol.as_deref().is_none_or(|p| p == "tcp"))
        .filter(|(f, p)| seen.insert((f.host.clone(), *p)))
        .collect()
}

/// A web service found by earlier plugins.
#[derive(Debug, Clone, PartialEq)]
pub struct Site {
    /// `scheme://host:port` (hostname when the scan target is a name, so virtual hosting works).
    pub url: String,
    /// Host as recorded in findings (IP), so new findings line up with the existing ones.
    pub host: String,
    pub port: u16,
    pub scheme: &'static str,
    pub service: String,
}

/// Web services (`http`/`https` on a TCP port) among `found`, one per URL, at most `max`. With `skip_default`,
/// http:80 and https:443 are left out (nuclei already probes them from the plain target).
pub fn web_sites(target: &Target, found: &[Finding], skip_default: bool, max: usize) -> Vec<Site> {
    let mut out: Vec<Site> = Vec::new();
    for f in found {
        let (Some(port), Some(svc)) = (f.port, f.service.as_deref()) else { continue };
        let scheme = match svc {
            "http" => "http",
            "https" => "https",
            _ => continue,
        };
        if f.protocol.as_deref().is_some_and(|p| p != "tcp") || (skip_default && matches!((scheme, port), ("http", 80) | ("https", 443))) {
            continue;
        }
        let Some(h) = probe_host(target, f) else { continue };
        let url = format!("{scheme}://{h}:{port}");
        if !out.iter().any(|s| s.url == url) {
            out.push(Site { url, host: f.host.clone(), port, scheme, service: svc.to_string() });
        }
        if out.len() >= max {
            break;
        }
    }
    out
}

/// Ports with an `ssh` service among `found`: `(finding, port, bare host)`; at most `max`.
pub fn ssh_ports<'a>(target: &Target, found: &'a [Finding], max: usize) -> Vec<(&'a Finding, u16, String)> {
    let ssh: std::collections::HashSet<(&str, u16)> =
        found.iter().filter(|f| f.service.as_deref() == Some("ssh")).filter_map(|f| Some((f.host.as_str(), f.port?))).collect();
    open_tcp_ports(found)
        .into_iter()
        .filter(|(f, p)| ssh.contains(&(f.host.as_str(), *p)))
        .filter_map(|(f, p)| Some((f, p, probe_host(target, f)?.trim_matches(['[', ']']).to_string())))
        .take(max)
        .collect()
}

/// Ports that speak TLS from the first byte (besides anything identified as https).
const TLS_PORTS: &[u16] = &[443, 465, 636, 853, 993, 995, 8443, 9443];

/// TLS ports among `found` as `(finding, port, "host:port")`: services identified as https plus the well-known
/// implicit-TLS ports, at most `max`.
pub fn tls_ports<'a>(target: &Target, found: &'a [Finding], max: usize) -> Vec<(&'a Finding, u16, String)> {
    // Any finding may identify the port as https (httpx does, the port scanner often cannot).
    let https: std::collections::HashSet<(&str, u16)> =
        found.iter().filter(|f| f.service.as_deref() == Some("https")).filter_map(|f| Some((f.host.as_str(), f.port?))).collect();
    let mut out = Vec::new();
    for (f, port) in open_tcp_ports(found) {
        if !https.contains(&(f.host.as_str(), port)) && !TLS_PORTS.contains(&port) {
            continue;
        }
        if let Some(h) = probe_host(target, f) {
            out.push((f, port, format!("{h}:{port}")));
        }
        if out.len() >= max {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use vs_core::Severity;

    fn f(host: &str, port: u16, service: Option<&str>, tool: &str) -> Finding {
        Finding {
            fingerprint: String::new(),
            host: host.into(),
            port: Some(port),
            protocol: Some("tcp".into()),
            service: service.map(String::from),
            title: String::new(),
            severity: Severity::Info,
            cve: vec![],
            cvss: None,
            epss: None,
            kev: false,
            priority: 0.0,
            evidence: String::new(),
            tool: tool.into(),
            fix_available: None,
            vendor_priority: None,
        }
    }

    #[test]
    fn https_found_by_httpx_counts_even_if_the_port_scanner_saw_no_service() {
        let found = [f("10.0.0.5", 14443, None, "portscan"), f("10.0.0.5", 9999, None, "portscan"), f("10.0.0.5", 14443, Some("https"), "httpx"), f("10.0.0.5", 443, Some("http"), "portscan")];
        let t = Target::parse("10.0.0.5").unwrap();
        let ports: Vec<String> = tls_ports(&t, &found, 10).into_iter().map(|(_, _, e)| e).collect();
        assert_eq!(ports, ["10.0.0.5:14443", "10.0.0.5:443"]); // 443 is a well-known TLS port; 9999 is not TLS
    }
}
