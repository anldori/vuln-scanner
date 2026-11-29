//! Plugin registry: which external tools exist, where they are, and which scanners can run right now.
//!
//! Scanners are built **per scan** from this registry (not once at startup), so a tool that is installed while
//! the server runs is picked up by the next scan without a restart.

use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use vs_core::Scanner;
use vs_report::esc;
use vs_scanners::exec::which;
use vs_scanners::httpx::is_projectdiscovery;
use vs_scanners::{is_available, Httpx, Katana, Nmap, Nuclei, PortScan, RustScan, SshAudit, SslScan, TestSsl, Vuls};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Group {
    Core,
    Optional,
    Builtin,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ext {
    Zip,
    TarGz,
}

/// How the plugin manager installs a tool.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Install {
    /// Nothing to install (built in).
    None,
    /// Single binary from the latest GitHub release: `<prefix>_<ver>_<os>_<arch>.<ext>` plus `<prefix>_<ver>_checksums.txt`
    /// (sha256 verified). `os` = (linux, macOS) spelling used by that project.
    Release { repo: &'static str, prefix: &'static str, ext: Ext, bin: &'static str, os: (&'static str, &'static str) },
    /// Whole source tree of a branch or of the latest release tag (tools that publish no binaries, e.g. testssl.sh,
    /// ssh-audit). No checksum is published. `expect` must appear (case-insensitively) in the tool's smoke-test output.
    SourceTree { repo: &'static str, branch: &'static str, latest_tag: bool, expect: &'static str },
    /// `cargo install <krate> --root <plugin dir>/<id>`.
    Cargo { krate: &'static str },
    /// Distribution package, installed with sudo (fixed command, never user input).
    Apt { pkg: &'static str },
}

pub struct PluginDef {
    pub install: Install,
    /// Run order inside a scan: 0 port scanners, 1 web discovery, 2 service audits (TLS, SSH), 3 crawler, 4 nuclei.
    pub stage: u8,
    pub id: &'static str,
    pub name: &'static str,
    pub group: Group,
    pub desc: &'static str,
    /// Executable names to look for, best first. Empty = built into the server.
    pub bins: &'static [&'static str],
    /// Env var that overrides the binary (`""` = none).
    pub env: &'static str,
    pub version_arg: &'static str,
    /// Name used in `SCANNERS`; `None` when the tool is not a network-scan plugin.
    pub scanner: Option<&'static str>,
    /// False while the scanner plugin itself has not been written yet.
    pub implemented: bool,
    /// Manual install command for tools that need root.
    pub hint: &'static str,
}

pub const CATALOG: &[PluginDef] = &[
    PluginDef { install: Install::Cargo { krate: "rustscan" }, stage: 0, id: "rustscan", name: "RustScan", group: Group::Core, desc: "Fast discovery of open ports (all 65535); banners are grabbed by the built-in prober.",
        bins: &["rustscan"], env: "RUSTSCAN_BIN", version_arg: "--version", scanner: Some("rustscan"), implemented: true, hint: "cargo install rustscan" },
    PluginDef { install: Install::Release { repo: "projectdiscovery/httpx", prefix: "httpx", ext: Ext::Zip, bin: "httpx", os: ("linux", "macOS") }, stage: 1, id: "httpx", name: "httpx", group: Group::Core, desc: "Finds web services on any port (title, server, technologies) and feeds nuclei and the TLS audit.",
        bins: &["httpx-pd", "httpx"], env: "HTTPX_BIN", version_arg: "-version", scanner: Some("httpx"), implemented: true, hint: "" },
    PluginDef { install: Install::Release { repo: "projectdiscovery/nuclei", prefix: "nuclei", ext: Ext::Zip, bin: "nuclei", os: ("linux", "macOS") }, stage: 4, id: "nuclei", name: "nuclei", group: Group::Core, desc: "Template-based vulnerability checks for web and network services.",
        bins: &["nuclei"], env: "NUCLEI_BIN", version_arg: "-version", scanner: Some("nuclei"), implemented: true, hint: "" },
    PluginDef { install: Install::Release { repo: "future-architect/vuls", prefix: "vuls", ext: Ext::TarGz, bin: "vuls", os: ("linux", "darwin") }, stage: 0, id: "vuls", name: "Vuls", group: Group::Core, desc: "Deep scan over SSH: installed OS packages matched against a vulnerability DB (~15 GB).",
        bins: &["vuls"], env: "VULS_BIN", version_arg: "-v", scanner: None, implemented: true, hint: "" },
    PluginDef { install: Install::SourceTree { repo: "drwetter/testssl.sh", branch: "3.2", latest_tag: false, expect: "testssl" }, stage: 2, id: "testssl", name: "testssl.sh", group: Group::Core, desc: "In-depth TLS/SSL audit (protocols, ciphers, known attacks, certificate).",
        bins: &["testssl.sh", "testssl"], env: "TESTSSL_BIN", version_arg: "--version", scanner: Some("testssl"), implemented: true, hint: "" },
    PluginDef { install: Install::SourceTree { repo: "jtesta/ssh-audit", branch: "", latest_tag: true, expect: "ssh-audit" }, stage: 2, id: "ssh-audit", name: "ssh-audit", group: Group::Core,
        desc: "SSH server audit: weak algorithms and known CVEs of the server software (needs Python 3).",
        bins: &["ssh-audit.py", "ssh-audit"], env: "SSHAUDIT_BIN", version_arg: "-h", scanner: Some("ssh-audit"), implemented: true, hint: "" },
    PluginDef { install: Install::Release { repo: "projectdiscovery/katana", prefix: "katana", ext: Ext::Zip, bin: "katana", os: ("linux", "macOS") }, stage: 3, id: "katana", name: "katana", group: Group::Core,
        desc: "Crawls the web services found to discover pages and parameters; nuclei then fuzzes the parameterised URLs (DAST).",
        bins: &["katana"], env: "KATANA_BIN", version_arg: "-version", scanner: Some("katana"), implemented: true, hint: "" },
    PluginDef { install: Install::Apt { pkg: "sslscan" }, stage: 2, id: "sslscan", name: "sslscan", group: Group::Optional, desc: "Quick TLS configuration audit (alternative to testssl.sh).",
        bins: &["sslscan"], env: "SSLSCAN_BIN", version_arg: "--version", scanner: Some("sslscan"), implemented: true, hint: "sudo apt install sslscan" },
    PluginDef { install: Install::Apt { pkg: "nmap" }, stage: 0, id: "nmap", name: "Nmap", group: Group::Optional, desc: "Classic port/service scanner (optional; RustScan is the default).",
        bins: &["nmap"], env: "NMAP_BIN", version_arg: "--version", scanner: Some("nmap"), implemented: true, hint: "sudo apt install nmap" },
    PluginDef { install: Install::None, stage: 0, id: "portscan", name: "Built-in port scan", group: Group::Builtin, desc: "Pure-Rust TCP connect scan with banner grabbing; needs no external tool.",
        bins: &[], env: "", version_arg: "", scanner: Some("portscan"), implemented: true, hint: "" },
];

pub const DEFAULT_SCANNERS: &str = "rustscan,httpx,testssl,ssh-audit,katana,nuclei";

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Env,
    Managed,
    Path,
    Builtin,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Resolved {
    Found { path: String, source: Source },
    /// A binary with the right name exists but is a different program (e.g. the Python `httpx` CLI).
    Wrong(String),
    Missing,
}

pub struct Registry {
    /// Scanner names (from `SCANNERS`), in the order the user wants them.
    pub wanted: Vec<String>,
    pub ports: Option<Vec<u16>>,
    pub nmap_scripts: Vec<String>,
    /// Where the plugin manager keeps tools it installs: `<dir>/<plugin id>/<binary>`.
    pub plugin_dir: PathBuf,
    pub loopback: bool,
    pub vuls_db: PathBuf,
    pub skip_vuls_db_update: bool,
}

fn home() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into()))
}

impl Registry {
    pub fn from_env(bind: &str) -> Result<Self> {
        let list = std::env::var("SCANNERS").unwrap_or_else(|_| DEFAULT_SCANNERS.into());
        let wanted: Vec<String> = list.split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect();
        for n in &wanted {
            if !CATALOG.iter().any(|d| d.scanner == Some(n.as_str())) {
                let known: Vec<&str> = CATALOG.iter().filter_map(|d| d.scanner).collect();
                bail!("unknown scanner `{n}` in SCANNERS (known: {})", known.join(", "));
            }
        }
        let ports = match std::env::var("PORTS").ok().filter(|v| !v.trim().is_empty()) {
            Some(spec) => Some(PortScan::parse_ports(&spec).context("invalid PORTS")?),
            None => None,
        };
        let nmap_scripts = std::env::var("NMAP_SCRIPTS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let plugin_dir = std::env::var("PLUGIN_DIR").map(PathBuf::from).unwrap_or_else(|_| home().join(".local/share/vuln-scanner/plugins"));
        let vuls_db = std::env::var("VULS_DB").map(PathBuf::from).unwrap_or_else(|_| home().join(".local/share/vuln-scanner/vuls.db"));
        let loopback = bind.parse::<std::net::SocketAddr>().map(|a| a.ip().is_loopback()).unwrap_or(bind.starts_with("localhost:"));
        Ok(Self {
            wanted,
            ports,
            nmap_scripts,
            plugin_dir,
            loopback,
            vuls_db,
            skip_vuls_db_update: std::env::var("VULS_SKIP_DB_UPDATE").map(|x| x == "1").unwrap_or(false),
        })
    }

    pub fn resolve(&self, d: &PluginDef) -> Resolved {
        let env = (!d.env.is_empty()).then(|| std::env::var(d.env).ok()).flatten().filter(|v| !v.trim().is_empty());
        self.resolve_with(d, env)
    }

    /// Order: env override → plugin dir (installed from the UI) → `PATH`.
    pub fn resolve_with(&self, d: &PluginDef, env: Option<String>) -> Resolved {
        if d.bins.is_empty() {
            return Resolved::Found { path: "(built-in)".into(), source: Source::Builtin };
        }
        let mut cands: Vec<(String, Source)> = Vec::new();
        if let Some(e) = env {
            cands.push((e, Source::Env));
        }
        for b in d.bins {
            let base = self.plugin_dir.join(d.id);
            cands.push((base.join(b).to_string_lossy().into_owned(), Source::Managed));
            cands.push((base.join("bin").join(b).to_string_lossy().into_owned(), Source::Managed)); // cargo install --root
        }
        for b in d.bins {
            if let Some(p) = which(b) {
                cands.push((p.to_string_lossy().into_owned(), Source::Path));
            }
        }
        let mut wrong = None;
        for (path, source) in cands {
            if !is_available(&path) {
                continue;
            }
            // `httpx` is also an unrelated Python CLI: never run that one.
            if d.id == "httpx" && !is_projectdiscovery(&path) {
                wrong.get_or_insert(path);
                continue;
            }
            return Resolved::Found { path, source };
        }
        wrong.map_or(Resolved::Missing, Resolved::Wrong)
    }

    fn make(&self, d: &PluginDef, path: String) -> Box<dyn Scanner> {
        match d.id {
            "rustscan" => Box::new(RustScan { binary: path, ports: self.ports.clone(), ..RustScan::default() }),
            "portscan" => {
                let mut ps = PortScan::default();
                if let Some(p) = &self.ports {
                    ps.ports = p.clone();
                }
                Box::new(ps)
            }
            "nmap" => Box::new(Nmap { binary: path, scripts: self.nmap_scripts.clone() }),
            "httpx" => Box::new(Httpx { binary: path, ..Httpx::default() }),
            "sslscan" => Box::new(SslScan { binary: path }),
            "testssl" => Box::new(TestSsl { binary: path }),
            "ssh-audit" => Box::new(SshAudit { binary: path }),
            "katana" => Box::new(Katana { binary: path, ..Katana::default() }),
            _ => Box::new(Nuclei { binary: path, ..Nuclei::default() }),
        }
    }

    /// Scanners usable right now, in `SCANNERS` order, plus one note per wanted scanner that is not usable.
    pub fn build_scanners(&self) -> (Vec<Box<dyn Scanner>>, Vec<String>) {
        let mut out: Vec<(u8, Box<dyn Scanner>)> = Vec::new();
        let mut notes: Vec<String> = Vec::new();
        for name in &self.wanted {
            let Some(d) = CATALOG.iter().find(|d| d.scanner == Some(name.as_str())) else { continue };
            match self.resolve(d) {
                Resolved::Found { path, .. } => out.push((d.stage, self.make(d, path))),
                Resolved::Wrong(p) => notes.push(format!("{name}: `{p}` is not the expected tool (install it from the Plugins page)")),
                Resolved::Missing => notes.push(format!("{name}: not installed (Plugins page)")),
            }
        }
        // Stable sort: plugins of the same stage keep the order of `SCANNERS`.
        out.sort_by_key(|(stage, _)| *stage);
        (out.into_iter().map(|(_, sc)| sc).collect(), notes)
    }

    /// Async wrapper: resolving httpx runs a subprocess, so keep it off the async threads.
    pub async fn scanners(self: &Arc<Self>) -> (Vec<Box<dyn Scanner>>, Vec<String>) {
        let me = self.clone();
        tokio::task::spawn_blocking(move || me.build_scanners()).await.unwrap_or_default()
    }

    /// `Some(reason)` when deep scans are unavailable.
    pub fn deep_off(&self) -> Option<String> {
        let vuls = CATALOG.iter().find(|d| d.id == "vuls")?;
        if !self.loopback {
            Some("Deep scan is disabled: it sends SSH credentials, and the UI has no login yet, so it only works when BIND is a loopback address.".into())
        } else if !matches!(self.resolve(vuls), Resolved::Found { .. }) {
            Some("Deep scan is disabled: Vuls is not installed (open the Plugins page).".into())
        } else if !is_available("ssh") || !is_available("ssh-keyscan") || !is_available("ssh-keygen") {
            Some("Deep scan is disabled: the OpenSSH client (ssh, ssh-keyscan, ssh-keygen) is required.".into())
        } else {
            None
        }
    }

    pub fn vuls(&self) -> Option<Vuls> {
        if self.deep_off().is_some() {
            return None;
        }
        let vuls = CATALOG.iter().find(|d| d.id == "vuls")?;
        let Resolved::Found { path, .. } = self.resolve(vuls) else { return None };
        let mut v = Vuls::new(path, self.vuls_db.clone());
        v.skip_db_update = self.skip_vuls_db_update;
        Some(v)
    }

    /// Status of every plugin (runs `<tool> --version`, so call from a blocking context).
    pub fn status(&self) -> Vec<PluginView> {
        let deep_ok = self.deep_off().is_none();
        CATALOG
            .iter()
            .map(|d| {
                let r = self.resolve(d);
                let (state, path, source, version) = match &r {
                    Resolved::Found { path, source } => {
                        let mut v = (*source != Source::Builtin && !d.version_arg.is_empty()).then(|| probe(path, d.version_arg)).flatten().and_then(|o| first_version(&o));
                        if v.is_none() && *source == Source::Managed {
                            // Tools without a version flag: the installer records the version it installed.
                            v = std::fs::read_to_string(self.plugin_dir.join(d.id).join(".version")).ok().map(|t| t.trim().chars().take(24).collect());
                        }
                        ("installed", Some(path.clone()), Some(*source), v)
                    }
                    Resolved::Wrong(p) => ("wrong", Some(p.clone()), None, None),
                    Resolved::Missing => ("missing", None, None, None),
                };
                let installed = state == "installed";
                let in_use = installed && match d.scanner {
                    Some(s) => self.wanted.iter().any(|w| w == s),
                    None => d.id == "vuls" && deep_ok,
                };
                let mut notes = Vec::new();
                if state == "wrong" {
                    notes.push("a different program with the same name was found (Python httpx?); the right one is not installed".to_string());
                }
                match d.id {
                    "nuclei" if installed => {
                        let ok = [home().join("nuclei-templates"), home().join(".local/nuclei-templates")].iter().any(|p| p.is_dir());
                        notes.push(if ok { "templates: found".into() } else { "templates: missing (run `nuclei -update-templates`)".into() });
                    }
                    "vuls" if installed => notes.push(match std::fs::metadata(&self.vuls_db) {
                        Ok(m) => format!("vulnerability DB: {:.1} GB", m.len() as f64 / 1e9),
                        Err(_) => "vulnerability DB: not downloaded yet (first deep scan fetches ~15 GB)".into(),
                    }),
                    "vuls" if !self.loopback => notes.push("deep scan needs BIND on a loopback address".into()),
                    _ => {}
                }
                if !d.implemented {
                    notes.push("scanner plugin not implemented yet".into());
                }
                PluginView {
                    id: d.id,
                    name: d.name,
                    group: d.group,
                    desc: d.desc,
                    state,
                    path,
                    source,
                    version,
                    in_use,
                    implemented: d.implemented,
                    hint: d.hint,
                    notes,
                    can_install: d.install != Install::None,
                    needs_sudo: matches!(d.install, Install::Apt { .. }),
                    managed: source == Some(Source::Managed),
                }
            })
            .collect()
    }
}

#[derive(Serialize)]
pub struct PluginView {
    pub id: &'static str,
    pub name: &'static str,
    pub group: Group,
    pub desc: &'static str,
    /// `installed`, `missing` or `wrong`.
    pub state: &'static str,
    pub path: Option<String>,
    pub source: Option<Source>,
    pub version: Option<String>,
    pub in_use: bool,
    pub implemented: bool,
    pub hint: &'static str,
    pub notes: Vec<String>,
    /// The plugin manager knows how to install it.
    pub can_install: bool,
    /// Installing needs sudo (a distribution package).
    pub needs_sudo: bool,
    /// Installed by the plugin manager (so it can be updated / removed from the UI).
    pub managed: bool,
}

/// Run `path arg` and return stdout+stderr; gives up after 5 s.
pub(crate) fn probe(path: &str, arg: &str) -> Option<String> {
    let mut child = std::process::Command::new(path).arg(arg).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().ok()?;
    let t0 = Instant::now();
    loop {
        if child.try_wait().ok()?.is_some() {
            break;
        }
        if t0.elapsed() > Duration::from_secs(5) {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let o = child.wait_with_output().ok()?;
    Some(format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
}

/// First `1.2` / `1.2.3`-looking number in `text` (`vuls-0.43.0-ab` → `0.43.0`, `v3.11.1` → `3.11.1`).
pub fn first_version(text: &str) -> Option<String> {
    for tok in text.split_whitespace() {
        let b = tok.as_bytes();
        for i in 0..b.len() {
            if !b[i].is_ascii_digit() || (i > 0 && (b[i - 1].is_ascii_digit() || b[i - 1] == b'.')) {
                continue;
            }
            let v: String = tok[i..].chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
            let v = v.trim_end_matches('.');
            if v.contains('.') && v.len() <= 24 {
                return Some(v.to_string());
            }
        }
    }
    None
}

// ---- page ----

const CSS: &str = r##"<style>
.pl{display:grid;gap:.8rem}
.pc{display:grid;grid-template-columns:1fr auto;gap:.3rem 1rem;padding:1rem 1.1rem;align-items:start}
.pc h3{margin:0;font-size:1rem}.pc p{margin:.2rem 0 0;color:var(--muted);font-size:.88rem}
.pc .meta{grid-column:1/-1;font-size:.82rem;color:var(--muted);display:flex;gap:.4rem 1rem;flex-wrap:wrap}
.pc code{font-size:.8rem}
.pill.installed{color:var(--ok)}.pill.missing{color:var(--muted)}.pill.wrong{color:var(--fail)}
.tag{font-size:.72rem;border:1px solid var(--line);border-radius:999px;padding:.05rem .5rem;margin-left:.4rem;color:var(--muted);font-weight:500}
.tag.use{color:var(--ok);border-color:currentColor}
.acts{display:flex;gap:.5rem;align-items:center;flex-wrap:wrap;justify-content:flex-end}
.acts .sudo{font:inherit;font-size:.85rem;padding:.4rem .6rem;border-radius:8px;border:1px solid var(--line);background:var(--bg);color:var(--fg);width:11rem}
.joblog{margin:.6rem 0 0;max-height:22rem;overflow:auto;font-size:.8rem;white-space:pre-wrap;background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:.7rem}
#jobbox[hidden]{display:none}
</style>"##;

const JS: &str = r##"<script>
(function(){
var box=document.getElementById('jobbox'),log=document.getElementById('joblog'),title=document.getElementById('jobtitle');
function lock(b){[].forEach.call(document.querySelectorAll('.act'),function(x){x.disabled=b})}
function show(){box.hidden=false;log.textContent='';lock(true)}
function poll(job,n){
 fetch('/api/plugins/jobs/'+job+'?after='+n).then(function(r){return r.json()}).then(function(j){
  if(j.lines&&j.lines.length){log.textContent+=j.lines.join('\n')+'\n';log.scrollTop=log.scrollHeight}
  if(j.status==='running'){setTimeout(function(){poll(job,j.next)},1000);return}
  if(j.status==='done'){title.textContent='Finished';setTimeout(function(){location.reload()},1500)}
  else{title.textContent='Finished with errors';lock(false)}
 }).catch(function(){setTimeout(function(){poll(job,n)},2000)});
}
function post(url,params,onok){
 return fetch(url,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams(params)})
  .then(function(r){return r.json().then(function(j){return {ok:r.ok,j:j}})})
  .then(function(x){if(!x.ok){alert(x.j.error||'request failed');lock(false);return}onok(x.j)});
}
document.addEventListener('click',function(e){
 var b=e.target.closest('.act');if(!b||b.disabled)return;
 var act=b.dataset.act,id=b.dataset.id||'';
 if(act==='remove'){if(!confirm('Remove '+id+' from the plugin directory?'))return;lock(true);post('/plugins/'+encodeURIComponent(id)+'/remove',{},function(){location.reload()});return}
 var pwEl=b.parentNode.querySelector('.sudo'),pw=pwEl?pwEl.value:'';
 lock(true);
 post('/plugins/install',{ids:act==='core'?'core':id,sudo_password:pw},function(j){if(pwEl)pwEl.value='';show();title.textContent='Installing...';poll(j.job,0)});
});
if(box&&box.dataset.job){show();title.textContent='Installing...';poll(box.dataset.job,0)}
})();
</script>"##;

pub fn page_html(items: &[PluginView], install_off: Option<&str>, running_job: Option<&str>) -> String {
    let mut h = String::from(
        "<a class=\"crumb\" href=\"/\">&larr; All scans</a><h1>Plugins</h1>\
         <p class=\"sub\">External tools the scanner orchestrates. Scans pick up a newly installed tool automatically.</p>\
         <p class=\"hint\">Tools are installed into <code>PLUGIN_DIR</code> (nothing is written outside your home, except apt packages). \
         You can also point the server at your own binary with the plugin's env var (e.g. <code>NUCLEI_BIN</code>).</p>",
    );
    let can = install_off.is_none();
    if let Some(why) = install_off {
        h.push_str(&format!("<div class=\"notice\">Installing from the UI is disabled: {}</div>", esc(why)));
    } else if items.iter().any(|p| p.group == Group::Core && p.state != "installed" && p.can_install) {
        h.push_str("<p><button class=\"btn act\" data-act=\"core\">Install all missing Core plugins</button></p>");
    }
    h.push_str(&format!(
        "<div id=\"jobbox\" class=\"card pad\" data-job=\"{}\" hidden><div class=\"toolbar\"><b id=\"jobtitle\">Installing...</b>\
         <span class=\"grow\"></span><a class=\"btn ghost\" href=\"/plugins\">Reload</a></div><pre id=\"joblog\" class=\"joblog\"></pre></div>",
        esc(running_job.unwrap_or(""))
    ));
    for (group, title) in [(Group::Core, "Core"), (Group::Optional, "Optional"), (Group::Builtin, "Built-in")] {
        let mut cards = String::new();
        for p in items.iter().filter(|p| p.group == group) {
            let label = match p.state {
                "installed" => "installed",
                "wrong" => "wrong program",
                _ => "not installed",
            };
            let ver = p.version.as_deref().map(|v| format!(" <span class=\"muted\">v{}</span>", esc(v))).unwrap_or_default();
            let mut meta = String::new();
            if let Some(path) = &p.path {
                let src = match p.source {
                    Some(Source::Env) => "env override",
                    Some(Source::Managed) => "plugin dir",
                    Some(Source::Path) => "PATH",
                    _ => "",
                };
                meta.push_str(&format!("<span><code>{}</code>{}</span>", esc(path), if src.is_empty() { String::new() } else { format!(" ({src})") }));
            }
            if p.state != "installed" && !p.hint.is_empty() {
                meta.push_str(&format!("<span>manual install: <code>{}</code></span>", esc(p.hint)));
            }
            for n in &p.notes {
                meta.push_str(&format!("<span>{}</span>", esc(n)));
            }
            let mut actions = String::new();
            if can && p.can_install {
                if p.state != "installed" {
                    actions.push_str(&format!("<button class=\"btn ghost act\" data-act=\"install\" data-id=\"{}\">Install</button>", p.id));
                    if p.needs_sudo {
                        actions.push_str("<input type=\"password\" class=\"sudo\" placeholder=\"sudo password\" autocomplete=\"new-password\" maxlength=\"256\" aria-label=\"sudo password\" \
                            title=\"Used once for apt-get, kept in memory only. Leave empty if sudo needs no password.\">");
                    }
                } else if p.managed {
                    actions.push_str(&format!("<button class=\"btn ghost act\" data-act=\"install\" data-id=\"{0}\">Update</button>\
                        <button class=\"btn ghost act\" data-act=\"remove\" data-id=\"{0}\">Remove</button>", p.id));
                }
            }
            cards.push_str(&format!(
                "<div class=\"card pc\"><div><h3>{name}{ver}{inuse}</h3><p>{desc}</p></div><div class=\"acts\"><span class=\"pill {state}\">{label}</span>{actions}</div>{meta_div}</div>",
                name = esc(p.name),
                inuse = if p.in_use { "<span class=\"tag use\">in use</span>" } else { "" },
                desc = esc(p.desc),
                state = p.state,
                meta_div = if meta.is_empty() { String::new() } else { format!("<div class=\"meta\">{meta}</div>") },
            ));
        }
        if !cards.is_empty() {
            h.push_str(&format!("<h2>{title}</h2><div class=\"pl\">{cards}</div>"));
        }
    }
    h.push_str(CSS);
    h.push_str(JS);
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(wanted: &[&str]) -> Registry {
        Registry {
            wanted: wanted.iter().map(|s| s.to_string()).collect(),
            ports: None,
            nmap_scripts: vec![],
            plugin_dir: PathBuf::from("/nonexistent/plugins"),
            loopback: true,
            vuls_db: PathBuf::from("/nonexistent/vuls.db"),
            skip_vuls_db_update: false,
        }
    }

    fn def(id: &str) -> &'static PluginDef {
        CATALOG.iter().find(|d| d.id == id).unwrap()
    }

    #[test]
    fn extracts_versions() {
        assert_eq!(first_version("[INF] Current Version: v3.11.1\n").as_deref(), Some("3.11.1"));
        assert_eq!(first_version("vuls-0.43.0-5ab58516").as_deref(), Some("0.43.0"));
        assert_eq!(first_version("rustscan 2.4.1").as_deref(), Some("2.4.1"));
        assert_eq!(first_version("Nmap version 7.94SVN ( https://nmap.org )").as_deref(), Some("7.94"));
        assert_eq!(first_version("no numbers here 12"), None);
    }

    #[test]
    fn resolve_order_and_missing() {
        let r = reg(&[]);
        // Env override wins and must exist.
        assert_eq!(r.resolve_with(def("nmap"), Some("/bin/sh".into())), Resolved::Found { path: "/bin/sh".into(), source: Source::Env });
        assert_eq!(r.resolve_with(def("sslscan"), Some("/no/such/tool".into())).clone(), r.resolve_with(def("sslscan"), None));
        assert_eq!(r.resolve_with(def("portscan"), None), Resolved::Found { path: "(built-in)".into(), source: Source::Builtin });
    }

    #[test]
    fn a_non_projectdiscovery_httpx_is_rejected() {
        // /bin/sh is an existing executable that is certainly not ProjectDiscovery httpx.
        assert_eq!(reg(&[]).resolve_with(def("httpx"), Some("/bin/sh".into())), Resolved::Wrong("/bin/sh".into()));
    }

    #[test]
    fn builds_only_usable_scanners_in_order() {
        let (sc, notes) = reg(&["portscan", "rustscan_missing_ok"]).build_scanners();
        assert_eq!(sc.iter().map(|s| s.name()).collect::<Vec<_>>(), ["portscan"]);
        assert!(notes.is_empty()); // unknown names are rejected at startup, not here
        let mut r = reg(&["portscan", "sslscan"]);
        r.plugin_dir = PathBuf::from("/nonexistent");
        let (sc, notes) = r.build_scanners();
        if !is_available("sslscan") {
            assert_eq!(sc.len(), 1);
            assert!(notes[0].starts_with("sslscan: not installed"), "{notes:?}");
        }
    }

    #[test]
    fn deep_needs_loopback() {
        let mut r = reg(&[]);
        r.loopback = false;
        assert!(r.deep_off().unwrap().contains("loopback"));
        assert!(r.vuls().is_none());
    }

    #[test]
    fn page_escapes_and_groups() {
        let mut v = reg(&["portscan"]).status();
        v[0].notes.push("<script>x</script>".into());
        let h = page_html(&v, None, None);
        assert!(!h.contains("<script>x</script>") && h.contains("&lt;script&gt;"));
        assert!(h.contains("<h2>Core</h2>") && h.contains("<h2>Optional</h2>") && h.contains("<h2>Built-in</h2>"));
        assert!(h.contains("in use")); // the built-in port scan is wanted and always available
    }
}
