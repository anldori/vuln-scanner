//! One-click plugin installer.
//!
//! Safety model: the UI only names a catalog entry; what gets downloaded/run is fixed in `plugins::CATALOG`.
//! Downloads come from allow-listed hosts over HTTPS, are size-capped, sha256-verified when the project
//! publishes checksums, extracted by us (never via a shell) and moved into place atomically after a smoke test.
//! `sudo` is only ever used for a fixed `apt-get` command; the password lives in RAM, is zeroized and is
//! redacted from every log line.

use crate::db;
use crate::plugins::{first_version, probe, Ext, Install, PluginDef, Registry, Resolved, CATALOG};
use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use vs_scanners::exec::{run_capture, which};
use vs_scanners::httpx::is_projectdiscovery;
use vs_scanners::with_ticker;
use zeroize::Zeroizing;

const MAX_DOWNLOAD: u64 = 300 * 1024 * 1024;
const MAX_TREE_BYTES: u64 = 200 * 1024 * 1024;
const MAX_TREE_ENTRIES: usize = 20_000;
const MAX_LOG_LINES: usize = 3000;
const KEEP_JOBS: usize = 10;

#[derive(Serialize, Clone)]
pub struct JobView {
    pub id: String,
    /// `running`, `done` or `failed`.
    pub status: &'static str,
    pub lines: Vec<String>,
    /// Pass back as `after` to get only newer lines.
    pub next: usize,
}

struct Job {
    id: String,
    status: &'static str,
    lines: Vec<String>,
}

#[derive(Default)]
struct State {
    jobs: Vec<Job>,
    running: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum StartError {
    Busy,
}

#[derive(Clone)]
struct Log {
    st: Arc<Mutex<State>>,
    id: String,
    secrets: Arc<Vec<Zeroizing<String>>>,
}

impl Log {
    fn line(&self, s: impl AsRef<str>) {
        let mut t = s.as_ref().to_string();
        for r in self.secrets.iter().filter(|r| !r.is_empty()) {
            t = t.replace(r.as_str(), "***");
        }
        if let Ok(mut g) = self.st.lock() {
            if let Some(j) = g.jobs.iter_mut().find(|j| j.id == self.id) {
                if j.lines.len() < MAX_LOG_LINES {
                    j.lines.push(t);
                }
            }
        }
    }
}

pub struct Installer {
    reg: Arc<Registry>,
    pool: Option<SqlitePool>,
    http: reqwest::Client,
    api_base: String,
    web_base: String,
    token: Option<String>,
    sudo_bin: String,
    is_root: bool,
    st: Arc<Mutex<State>>,
    /// The running install job, so a shutdown can stop it.
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

fn host_allowed(url: &reqwest::Url, extra: &[String], https_only: bool) -> bool {
    if https_only && url.scheme() != "https" {
        return false;
    }
    let Some(h) = url.host_str() else { return false };
    extra.iter().any(|e| e == h)
        || matches!(h, "api.github.com" | "github.com" | "codeload.github.com")
        || h.ends_with(".githubusercontent.com")
}

fn which_cargo() -> Option<PathBuf> {
    which("cargo").or_else(|| {
        let p = PathBuf::from(std::env::var("HOME").ok()?).join(".cargo/bin/cargo");
        p.is_file().then_some(p)
    })
}

impl Installer {
    pub fn new(reg: Arc<Registry>, pool: SqlitePool) -> Result<Self> {
        let api = std::env::var("PLUGIN_API_BASE").ok().filter(|v| !v.is_empty());
        let web = std::env::var("PLUGIN_WEB_BASE").ok().filter(|v| !v.is_empty());
        let overridden = api.is_some() || web.is_some();
        let (api, web) = (api.unwrap_or_else(|| "https://api.github.com".into()), web.unwrap_or_else(|| "https://github.com".into()));
        let extra: Vec<String> = [&api, &web].iter().filter_map(|u| reqwest::Url::parse(u).ok()?.host_str().map(String::from)).filter(|_| overridden).collect();
        Self::build(reg, Some(pool), api, web, extra, !overridden)
    }

    fn build(reg: Arc<Registry>, pool: Option<SqlitePool>, api_base: String, web_base: String, extra_hosts: Vec<String>, https_only: bool) -> Result<Self> {
        let policy = reqwest::redirect::Policy::custom(move |a| {
            if a.previous().len() > 5 {
                a.error("too many redirects")
            } else if host_allowed(a.url(), &extra_hosts, https_only) {
                a.follow()
            } else {
                a.error("redirect to a host that is not allowed")
            }
        });
        let http = reqwest::Client::builder()
            .user_agent("vuln-scanner-plugin-installer")
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(900))
            .redirect(policy)
            .build()?;
        let is_root = std::process::Command::new("id").arg("-u").output().map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0").unwrap_or(false);
        Ok(Self {
            reg,
            pool,
            http,
            api_base: api_base.trim_end_matches('/').into(),
            web_base: web_base.trim_end_matches('/').into(),
            token: std::env::var("GITHUB_TOKEN").ok().filter(|t| !t.is_empty()),
            sudo_bin: std::env::var("SUDO_BIN").unwrap_or_else(|_| "sudo".into()),
            is_root,
            st: Arc::new(Mutex::new(State::default())),
            task: Mutex::new(None),
        })
    }

    // ---- jobs ----

    /// Id of the job that is running right now, if any.
    pub fn running_job(&self) -> Option<String> {
        let g = self.st.lock().ok()?;
        g.jobs.iter().find(|j| j.status == "running").map(|j| j.id.clone())
    }

    pub fn job(&self, id: &str, after: usize) -> Option<JobView> {
        let g = self.st.lock().ok()?;
        let j = g.jobs.iter().find(|j| j.id == id)?;
        Some(JobView { id: j.id.clone(), status: j.status, lines: j.lines.iter().skip(after).cloned().collect(), next: j.lines.len() })
    }

    /// Start installing `defs` one after another in the background. One job at a time.
    pub fn start(self: &Arc<Self>, defs: Vec<&'static PluginDef>, sudo_password: Option<Zeroizing<String>>) -> Result<String, StartError> {
        let id = uuid::Uuid::new_v4().simple().to_string()[..12].to_string();
        {
            let mut g = self.st.lock().map_err(|_| StartError::Busy)?;
            if g.running {
                return Err(StartError::Busy);
            }
            g.running = true;
            g.jobs.push(Job { id: id.clone(), status: "running", lines: Vec::new() });
            if g.jobs.len() > KEEP_JOBS {
                g.jobs.remove(0);
            }
        }
        let secrets: Vec<Zeroizing<String>> = sudo_password.iter().cloned().collect();
        let log = Log { st: self.st.clone(), id: id.clone(), secrets: Arc::new(secrets) };
        let me = self.clone();
        let handle = tokio::spawn(async move {
            let mut all_ok = true;
            for d in defs {
                log.line(format!("=== {} ===", d.name));
                match me.install_one(d, sudo_password.as_ref().map(|p| p.as_str()), &log).await {
                    Ok(ver) => {
                        let v = ver.map(|v| format!(" v{v}")).unwrap_or_default();
                        log.line(format!("OK: {} installed{v}", d.name));
                        me.audit("plugin_install", &format!("{} ok{v}", d.id)).await;
                    }
                    Err(e) => {
                        all_ok = false;
                        log.line(format!("FAILED: {}: {e:#}", d.name));
                        me.audit("plugin_install", &format!("{} failed", d.id)).await;
                    }
                }
            }
            if let Ok(mut g) = me.st.lock() {
                g.running = false;
                if let Some(j) = g.jobs.iter_mut().find(|j| j.id == log.id) {
                    j.status = if all_ok { "done" } else { "failed" };
                }
            }
        });
        if let Ok(mut t) = self.task.lock() {
            *t = Some(handle);
        }
        Ok(id)
    }

    /// Stop a running install because the server is shutting down. Downloads and `cargo install` stop at once and
    /// their temp directories are removed; an `apt-get` already started by sudo is owned by root and finishes on
    /// its own (killing a package manager half-way would be worse than letting it complete).
    pub async fn shutdown(&self) {
        let handle = self.task.lock().ok().and_then(|mut t| t.take());
        let Some(h) = handle else { return };
        if h.is_finished() {
            return;
        }
        h.abort();
        let _ = h.await;
        if let Ok(mut g) = self.st.lock() {
            g.running = false;
            for j in g.jobs.iter_mut().filter(|j| j.status == "running") {
                j.status = "failed";
                j.lines.push("FAILED: interrupted because the server shut down".to_string());
            }
        }
        self.audit("plugin_install", "interrupted by shutdown").await;
    }

    /// Delete a tool this manager installed (`<plugin dir>/<id>`). Tools found on PATH are never touched.
    pub fn remove(&self, d: &PluginDef) -> Result<()> {
        if !matches!(d.install, Install::Release { .. } | Install::SourceTree { .. } | Install::Cargo { .. }) {
            bail!("{} was not installed by the plugin manager", d.name);
        }
        if self.running_job().is_some() {
            bail!("an install is running; wait for it to finish");
        }
        match std::fs::remove_dir_all(self.reg.plugin_dir.join(d.id)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn audit(&self, action: &str, detail: &str) {
        if let Some(p) = &self.pool {
            db::audit(p, action, detail).await;
        }
    }

    // ---- one plugin ----

    async fn install_one(&self, d: &'static PluginDef, pw: Option<&str>, log: &Log) -> Result<Option<String>> {
        let ver = match d.install {
            Install::None => bail!("{} is built in", d.name),
            Install::Release { repo, prefix, ext, bin, os } => self.install_release(d, repo, prefix, ext, bin, os, log).await?,
            Install::SourceTree { repo, branch, latest_tag, expect } => self.install_tree(d, repo, branch, latest_tag, expect, log).await?,
            Install::Cargo { krate } => self.install_cargo(d, krate, log).await?,
            Install::Apt { pkg } => self.install_apt(d, pkg, pw, log).await?,
        };
        if !matches!(self.reg.resolve(d), Resolved::Found { .. }) {
            bail!("installed, but the server cannot find a working {} afterwards", d.name);
        }
        if let Some(v) = &ver {
            // Shown on the Plugins page for tools that have no version flag.
            let _ = std::fs::write(self.reg.plugin_dir.join(d.id).join(".version"), v);
        }
        if d.id == "nuclei" {
            if let Resolved::Found { path, .. } = self.reg.resolve(d) {
                log.line("updating nuclei templates (can take a minute)...");
                let l2 = log.clone();
                let r = with_ticker(Duration::from_secs(20), run_capture(&path, &["-update-templates".to_string(), "-silent".to_string()], 900), |el| {
                    l2.line(format!("still updating templates ({}s)", el.as_secs()))
                })
                .await;
                match r {
                    Ok(_) => log.line("nuclei templates updated"),
                    Err(e) => log.line(format!("warning: template update failed ({e:#}); run `nuclei -update-templates` later")),
                }
            }
        }
        Ok(ver)
    }

    async fn api_json(&self, path: &str) -> Result<serde_json::Value> {
        let url = format!("{}{}", self.api_base, path);
        let mut rq = self.http.get(&url).header("Accept", "application/vnd.github+json");
        if let Some(t) = &self.token {
            rq = rq.bearer_auth(t);
        }
        let r = rq.send().await.with_context(|| format!("GET {url}"))?;
        if matches!(r.status().as_u16(), 403 | 429) {
            bail!("GitHub refused the request (rate limit?). Set GITHUB_TOKEN or try again later");
        }
        Ok(r.error_for_status().with_context(|| format!("GET {url}"))?.json().await?)
    }

    /// Stream `url` to `dest`, returning its sha256 (hex).
    async fn download(&self, url: &str, dest: &Path, max: u64, log: &Log) -> Result<String> {
        let mut resp = self.http.get(url).send().await.with_context(|| format!("download {url}"))?.error_for_status()?;
        if resp.content_length().is_some_and(|l| l > max) {
            bail!("download is larger than {} MB; refusing", max / 1024 / 1024);
        }
        let mut f = tokio::fs::File::create(dest).await?;
        let (mut h, mut total, mut last) = (Sha256::new(), 0u64, Instant::now());
        while let Some(chunk) = resp.chunk().await? {
            total += chunk.len() as u64;
            if total > max {
                bail!("download exceeded {} MB; aborted", max / 1024 / 1024);
            }
            h.update(&chunk);
            f.write_all(&chunk).await?;
            if last.elapsed() > Duration::from_secs(5) {
                log.line(format!("  downloaded {:.1} MB", total as f64 / 1e6));
                last = Instant::now();
            }
        }
        f.flush().await?;
        log.line(format!("  downloaded {:.1} MB", total as f64 / 1e6));
        Ok(hex::encode(h.finalize()))
    }

    fn tmp_dir(&self) -> Result<TmpDir> {
        let p = self.reg.plugin_dir.join(format!(".tmp-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]));
        std::fs::create_dir_all(&p).with_context(|| format!("create {}", p.display()))?;
        Ok(TmpDir(p))
    }

    #[allow(clippy::too_many_arguments)]
    async fn install_release(&self, d: &PluginDef, repo: &str, prefix: &str, ext: Ext, bin: &str, os: (&str, &str), log: &Log) -> Result<Option<String>> {
        let arch = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            a => bail!("no prebuilt {} for CPU architecture {a}", d.name),
        };
        let os = match std::env::consts::OS {
            "linux" => os.0,
            "macos" => os.1,
            o => bail!("unsupported OS {o}"),
        };
        log.line(format!("looking up the latest release of {repo}"));
        let rel = self.api_json(&format!("/repos/{repo}/releases/latest")).await?;
        let pick = pick_assets(&rel, prefix, ext, os, arch)?;
        log.line(format!("version {} ({})", pick.version, pick.archive_name));
        let tmp = self.tmp_dir()?;
        let archive = tmp.0.join("archive");
        let got = self.download(&pick.archive_url, &archive, MAX_DOWNLOAD, log).await?;
        let sums = tmp.0.join("sums");
        self.download(&pick.sums_url, &sums, 1024 * 1024, log).await?;
        verify_sums(&std::fs::read_to_string(&sums)?, &pick.archive_name, &got)?;
        log.line("sha256 verified");

        let new = tmp.0.join(format!("{bin}.new"));
        {
            let (a, n, b) = (archive.clone(), new.clone(), bin.to_string());
            tokio::task::spawn_blocking(move || extract_one(&a, ext, &b, &n)).await??;
        }
        let ver = self.smoke(d, &new).await?;
        let dir = self.reg.plugin_dir.join(d.id);
        std::fs::create_dir_all(&dir)?;
        std::fs::rename(&new, dir.join(bin)).context("move into plugin dir")?;
        Ok(ver)
    }

    /// Run the fresh binary once so a broken download never replaces a working install.
    async fn smoke(&self, d: &PluginDef, path: &Path) -> Result<Option<String>> {
        Ok(self.smoke_text(d, path).await?.0)
    }

    /// Like [`Self::smoke`], also returning what the tool printed.
    async fn smoke_text(&self, d: &PluginDef, path: &Path) -> Result<(Option<String>, String)> {
        let (p, arg, id) = (path.to_string_lossy().into_owned(), d.version_arg, d.id);
        let out = tokio::task::spawn_blocking(move || {
            if id == "httpx" && !is_projectdiscovery(&p) {
                return Err(anyhow!("downloaded httpx is not ProjectDiscovery httpx"));
            }
            probe(&p, arg).ok_or_else(|| anyhow!("the downloaded binary does not run"))
        })
        .await??;
        Ok((first_version(&out), out))
    }

    async fn install_tree(&self, d: &PluginDef, repo: &str, branch: &str, latest_tag: bool, expect: &str, log: &Log) -> Result<Option<String>> {
        // What to download: the latest release tag, or the head of a branch.
        let (git_ref, label, tag_version) = if latest_tag {
            log.line(format!("looking up the latest release of {repo}"));
            let rel = self.api_json(&format!("/repos/{repo}/releases/latest")).await?;
            let tag = rel["tag_name"].as_str().unwrap_or("").to_string();
            if tag.is_empty() || !tag.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) {
                bail!("the latest release of {repo} has an unusable tag name");
            }
            (format!("refs/tags/{tag}"), tag.clone(), Some(tag.trim_start_matches('v').to_string()))
        } else {
            log.line(format!("looking up {repo} branch {branch}"));
            let b = self.api_json(&format!("/repos/{repo}/branches/{branch}")).await?;
            let sha = b["commit"]["sha"].as_str().unwrap_or("").chars().take(7).collect::<String>();
            (format!("refs/heads/{branch}"), format!("commit {sha}"), None)
        };
        log.line(format!("version: {label}"));
        log.line("note: this project publishes no checksums; trusting GitHub over HTTPS");
        let tmp = self.tmp_dir()?;
        let archive = tmp.0.join("tree.tgz");
        self.download(&format!("{}/{repo}/archive/{git_ref}.tar.gz", self.web_base), &archive, MAX_DOWNLOAD, log).await?;
        let tree = tmp.0.join("tree");
        let (a, t) = (archive.clone(), tree.clone());
        let (files, skipped) = tokio::task::spawn_blocking(move || extract_tree(&a, &t)).await??;
        log.line(format!("extracted {files} files{}", if skipped > 0 { format!(" ({skipped} unsafe entries skipped)") } else { String::new() }));
        let entry = tree.join(d.bins[0]);
        if !entry.is_file() {
            bail!("{} not found in the downloaded tree", d.bins[0]);
        }
        let (ver, text) = self.smoke_text(d, &entry).await.context("smoke test")?;
        if !expect.is_empty() && !text.to_ascii_lowercase().contains(expect) {
            let head: String = text.trim().chars().take(200).collect();
            bail!("smoke test: unexpected output (is a required interpreter such as python3 missing?): {head}");
        }
        let dest = self.reg.plugin_dir.join(d.id);
        let old = tmp.0.join("old");
        if dest.exists() {
            std::fs::rename(&dest, &old).context("move the old version away")?;
        }
        if let Err(e) = std::fs::rename(&tree, &dest) {
            let _ = std::fs::rename(&old, &dest); // put the old one back
            return Err(anyhow!(e).context("move into plugin dir"));
        }
        Ok(tag_version.or(ver))
    }

    async fn install_cargo(&self, d: &PluginDef, krate: &str, log: &Log) -> Result<Option<String>> {
        let cargo = which_cargo().ok_or_else(|| anyhow!("cargo not found: install Rust first (https://rustup.rs)"))?;
        let root = self.reg.plugin_dir.join(d.id);
        std::fs::create_dir_all(&root)?;
        log.line(format!("cargo install {krate} (compiles from source; takes a few minutes)"));
        let args: Vec<String> = ["install", "--locked", krate, "--root"].iter().map(|s| s.to_string()).chain([root.to_string_lossy().into_owned()]).collect();
        let l2 = log.clone();
        with_ticker(Duration::from_secs(20), run_capture(&cargo.to_string_lossy(), &args, 1800), |el| l2.line(format!("still building ({}s)", el.as_secs()))).await?;
        let bin = root.join("bin").join(d.bins[0]);
        self.smoke(d, &bin).await
    }

    async fn install_apt(&self, d: &PluginDef, pkg: &str, pw: Option<&str>, log: &Log) -> Result<Option<String>> {
        if !vs_scanners::is_available("apt-get") {
            bail!("apt-get not found on this system; install {pkg} manually ({})", d.hint);
        }
        let nopass = !self.is_root && self.sudo_nopasswd().await;
        if !self.is_root && !nopass && pw.is_none() {
            bail!("this needs sudo: type your sudo password in the field next to the button (or run `{}` yourself)", d.hint);
        }
        let pw = if nopass || self.is_root { None } else { pw };
        self.audit("plugin_sudo", &format!("apt-get install {pkg}")).await;
        log.line("apt-get update");
        self.run_priv(&["apt-get", "update", "-qq"], pw).await?;
        log.line(format!("apt-get install {pkg}"));
        self.run_priv(&["apt-get", "install", "-y", pkg], pw).await?;
        match self.reg.resolve(d) {
            Resolved::Found { path, .. } => Ok(probe(&path, d.version_arg).and_then(|o| first_version(&o))),
            _ => bail!("{pkg} was installed but `{}` is not on PATH", d.bins[0]),
        }
    }

    async fn sudo_nopasswd(&self) -> bool {
        tokio::process::Command::new(&self.sudo_bin)
            .args(["-n", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// Run a fixed command as root: directly when we already are root, otherwise through sudo. The password is
    /// written to sudo's stdin (`-S`), never to argv or env.
    pub async fn run_priv(&self, args: &[&str], pw: Option<&str>) -> Result<String> {
        let mut cmd;
        if self.is_root {
            cmd = tokio::process::Command::new(args[0]);
            cmd.args(&args[1..]).env("DEBIAN_FRONTEND", "noninteractive");
        } else {
            cmd = tokio::process::Command::new(&self.sudo_bin);
            if pw.is_some() {
                cmd.args(["-S", "-p", ""]);
            } else {
                cmd.arg("-n");
            }
            // sudo scrubs most of the environment, so the variable goes in argv.
            cmd.args(["--", "env", "DEBIAN_FRONTEND=noninteractive"]).args(args);
        }
        let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true).spawn().context("failed to start sudo")?;
        if let Some(mut si) = child.stdin.take() {
            if let Some(p) = pw {
                let _ = si.write_all(p.as_bytes()).await; // ignore EPIPE: sudo may not need it (cached credentials)
                let _ = si.write_all(b"\n").await;
            }
            drop(si);
        }
        let out = tokio::time::timeout(Duration::from_secs(900), child.wait_with_output()).await.map_err(|_| anyhow!("timed out after 15 minutes"))??;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        let err = String::from_utf8_lossy(&out.stderr).to_string();
        let low = err.to_ascii_lowercase();
        if low.contains("incorrect password") || low.contains("sorry, try again") || low.contains("a password is required") || low.contains("no password was provided") {
            bail!("sudo: wrong or missing password");
        }
        if low.contains("not in the sudoers") || low.contains("may not run sudo") {
            bail!("this user is not allowed to use sudo");
        }
        if low.contains("could not get lock") || low.contains("unable to acquire the dpkg") {
            bail!("another package manager holds the dpkg lock; try again in a minute");
        }
        let tail: String = err.trim().chars().rev().take(300).collect::<Vec<_>>().into_iter().rev().collect();
        let tail = match pw {
            Some(p) if !p.is_empty() => tail.replace(p, "***"),
            _ => tail,
        };
        bail!("`{}` failed ({}): {tail}", args.join(" "), out.status)
    }
}

/// Directory removed when dropped (also on error paths).
struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug)]
pub struct Picked {
    pub version: String,
    pub archive_name: String,
    pub archive_url: String,
    pub sums_url: String,
}

/// Choose the archive and checksums file from a GitHub `releases/latest` JSON by exact name.
pub fn pick_assets(rel: &serde_json::Value, prefix: &str, ext: Ext, os: &str, arch: &str) -> Result<Picked> {
    let tag = rel["tag_name"].as_str().ok_or_else(|| anyhow!("release has no tag"))?;
    let version = tag.trim_start_matches('v').to_string();
    let e = match ext {
        Ext::Zip => "zip",
        Ext::TarGz => "tar.gz",
    };
    let archive_name = format!("{prefix}_{version}_{os}_{arch}.{e}");
    // Projects name the file `<prefix>_<ver>_checksums.txt` (nuclei, httpx, vuls) or `<prefix>-<ver>-checksums.txt` (katana).
    let sums_names = [format!("{prefix}_{version}_checksums.txt"), format!("{prefix}-{version}-checksums.txt")];
    let find = |name: &str| rel["assets"].as_array().and_then(|a| a.iter().find(|x| x["name"].as_str() == Some(name))).and_then(|x| x["browser_download_url"].as_str()).map(String::from);
    let archive_url = find(&archive_name).ok_or_else(|| anyhow!("release {tag} has no asset `{archive_name}`"))?;
    let sums_url = sums_names.iter().find_map(|n| find(n)).ok_or_else(|| anyhow!("release {tag} has no checksums file `{}`; refusing to install unverified", sums_names[0]))?;
    Ok(Picked { version, archive_name, archive_url, sums_url })
}

/// `sums` lines look like `<hex>  <file>` (optionally `<hex> *<file>`).
pub fn verify_sums(sums: &str, name: &str, got_hex: &str) -> Result<()> {
    let want = sums
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            Some((it.next()?, it.next()?.trim_start_matches('*')))
        })
        .find(|(_, f)| *f == name)
        .map(|(h, _)| h.to_ascii_lowercase())
        .ok_or_else(|| anyhow!("no checksum for {name} in the checksums file"))?;
    if want != got_hex.to_ascii_lowercase() {
        bail!("checksum mismatch for {name} (expected {want}, got {got_hex}); download discarded");
    }
    Ok(())
}

fn set_mode(p: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Copy exactly one file (named `bin`, any directory inside the archive) out of a zip / tar.gz into `dest` (0755).
pub fn extract_one(archive: &Path, ext: Ext, bin: &str, dest: &Path) -> Result<()> {
    let is_bin = |p: &Path| p.file_name().is_some_and(|n| n == bin);
    let mut out = std::fs::File::create(dest)?;
    let mut found = false;
    match ext {
        Ext::Zip => {
            let mut z = zip::ZipArchive::new(std::fs::File::open(archive)?)?;
            for i in 0..z.len() {
                let f = z.by_index(i)?;
                if f.is_file() && f.enclosed_name().is_some_and(|p| is_bin(&p)) {
                    if f.size() > MAX_DOWNLOAD {
                        bail!("{bin} in the archive is too large");
                    }
                    std::io::copy(&mut f.take(MAX_DOWNLOAD), &mut out)?;
                    found = true;
                    break;
                }
            }
        }
        Ext::TarGz => {
            let mut t = tar::Archive::new(flate2::read::GzDecoder::new(std::fs::File::open(archive)?));
            for e in t.entries()? {
                let e = e?;
                if e.header().entry_type().is_file() && is_bin(&e.path()?) {
                    std::io::copy(&mut e.take(MAX_DOWNLOAD), &mut out)?;
                    found = true;
                    break;
                }
            }
        }
    }
    out.flush()?;
    if !found {
        bail!("`{bin}` not found in the archive");
    }
    set_mode(dest, 0o755)
}

/// Unpack a source tarball into `dest`, dropping the top-level directory. Only regular files and directories
/// with plain relative names are written; symlinks, hardlinks and `..`/absolute paths are skipped.
/// Returns (files written, entries skipped as unsafe).
pub fn extract_tree(archive: &Path, dest: &Path) -> Result<(usize, usize)> {
    std::fs::create_dir_all(dest)?;
    let mut t = tar::Archive::new(flate2::read::GzDecoder::new(std::fs::File::open(archive)?));
    let (mut files, mut skipped, mut bytes, mut n) = (0usize, 0usize, 0u64, 0usize);
    for e in t.entries()? {
        let mut e = e?;
        n += 1;
        if n > MAX_TREE_ENTRIES {
            bail!("archive has too many entries");
        }
        let ty = e.header().entry_type();
        if !(ty.is_file() || ty.is_dir()) {
            if ty.is_symlink() || ty.is_hard_link() {
                skipped += 1;
            }
            continue; // pax headers etc.
        }
        let path = e.path()?.into_owned();
        let mut comps = path.components();
        if !matches!(comps.next(), Some(Component::Normal(_))) {
            skipped += 1; // absolute path, or starts with `..`
            continue;
        }
        let rel: PathBuf = comps.as_path().to_path_buf();
        if rel.as_os_str().is_empty() {
            continue;
        }
        if !rel.components().all(|c| matches!(c, Component::Normal(_))) {
            skipped += 1;
            continue;
        }
        let target = dest.join(&rel);
        if ty.is_dir() {
            std::fs::create_dir_all(&target)?;
            continue;
        }
        bytes += e.size();
        if bytes > MAX_TREE_BYTES {
            bail!("archive is larger than {} MB unpacked", MAX_TREE_BYTES / 1024 / 1024);
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let exec = e.header().mode().unwrap_or(0o644) & 0o111 != 0;
        let mut f = std::fs::File::create(&target)?;
        let mut buf = Vec::new();
        e.read_to_end(&mut buf)?;
        f.write_all(&buf)?;
        drop(f);
        set_mode(&target, if exec { 0o755 } else { 0o644 })?;
        files += 1;
    }
    Ok((files, skipped))
}

/// Catalog entries the UI may install: everything except built-ins.
pub fn installable(id: &str) -> Option<&'static PluginDef> {
    CATALOG.iter().find(|d| d.id == id && d.install != Install::None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn unique(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("vs-test-{name}-{}", uuid::Uuid::new_v4().simple()))
    }

    fn registry(plugin_dir: PathBuf) -> Arc<Registry> {
        Arc::new(Registry {
            wanted: vec![],
            ports: None,
            nmap_scripts: vec![],
            plugin_dir,
            loopback: true,
            vuls_db: PathBuf::from("/nonexistent"),
            skip_vuls_db_update: false,
        })
    }

    /// Tiny HTTP/1.1 server: path -> body.
    async fn serve(l: TcpListener, routes: HashMap<String, Vec<u8>>) {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let routes = routes.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (code, body) = match routes.get(&path) {
                    Some(b) => ("200 OK", b.clone()),
                    None => ("404 Not Found", b"nope".to_vec()),
                };
                let head = format!("HTTP/1.1 {code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(&body).await;
            });
        }
    }

    fn make_zip(name: &str, content: &[u8]) -> Vec<u8> {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut buf);
            w.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
            w.write_all(content).unwrap();
            w.finish().unwrap();
        }
        buf.into_inner()
    }

    static FAKE: PluginDef = PluginDef {
        install: Install::Release { repo: "o/faketool", prefix: "faketool", ext: Ext::Zip, bin: "faketool", os: ("linux", "macOS") },
        stage: 0,
        id: "faketool",
        name: "Fake tool",
        group: crate::plugins::Group::Optional,
        desc: "",
        bins: &["faketool"],
        env: "",
        version_arg: "--version",
        scanner: None,
        implemented: true,
        hint: "",
    };

    async fn mock_installer(good_sum: bool) -> (Arc<Installer>, PathBuf) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let arch = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            _ => "amd64",
        };
        let os = if std::env::consts::OS == "macos" { "macOS" } else { "linux" };
        let archive_name = format!("faketool_1.2.3_{os}_{arch}.zip");
        let zip = make_zip("faketool", b"#!/bin/sh\necho \"faketool 1.2.3\"\n");
        let sum = if good_sum { hex::encode(Sha256::digest(&zip)) } else { "0".repeat(64) };
        let rel = serde_json::json!({"tag_name":"v1.2.3","assets":[
            {"name": archive_name, "browser_download_url": format!("{base}/dl/{archive_name}")},
            {"name": "faketool_1.2.3_checksums.txt", "browser_download_url": format!("{base}/dl/sums")}]});
        let mut routes = HashMap::new();
        routes.insert("/repos/o/faketool/releases/latest".to_string(), rel.to_string().into_bytes());
        routes.insert(format!("/dl/{archive_name}"), zip);
        routes.insert("/dl/sums".to_string(), format!("{sum}  {archive_name}\n").into_bytes());
        tokio::spawn(serve(l, routes));
        let dir = unique("plugins");
        let host = "127.0.0.1".to_string();
        let inst = Installer::build(registry(dir.clone()), None, base.clone(), base, vec![host], false).unwrap();
        (Arc::new(inst), dir)
    }

    async fn run_job(inst: &Arc<Installer>) -> JobView {
        let id = inst.start(vec![&FAKE], None).unwrap();
        for _ in 0..100 {
            let j = inst.job(&id, 0).unwrap();
            if j.status != "running" {
                return j;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("job did not finish");
    }

    #[tokio::test]
    async fn installs_a_release_end_to_end() {
        let (inst, dir) = mock_installer(true).await;
        let j = run_job(&inst).await;
        assert_eq!(j.status, "done", "{:#?}", j.lines);
        assert!(j.lines.iter().any(|l| l.contains("sha256 verified")));
        let bin = dir.join("faketool/faketool");
        assert!(bin.is_file());
        let out = probe(&bin.to_string_lossy(), "--version").unwrap();
        assert_eq!(first_version(&out).as_deref(), Some("1.2.3"));
        assert!(!std::fs::read_dir(&dir).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with(".tmp-")), "temp dir left behind");
        // The job slot is free again, and remove() deletes only our directory.
        inst.remove(&FAKE).unwrap();
        assert!(!dir.join("faketool").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_bad_checksum_installs_nothing() {
        let (inst, dir) = mock_installer(false).await;
        let j = run_job(&inst).await;
        assert_eq!(j.status, "failed");
        assert!(j.lines.iter().any(|l| l.contains("checksum mismatch")), "{:#?}", j.lines);
        assert!(!dir.join("faketool/faketool").exists());
        assert!(!std::fs::read_dir(&dir).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with(".tmp-")));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn shutdown_stops_a_running_job_and_cleans_up() {
        // A server that accepts the connection and never answers keeps the job busy.
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = l.accept().await {
                held.push(s);
            }
        });
        let dir = unique("shutdown");
        let inst = Arc::new(Installer::build(registry(dir.clone()), None, base.clone(), base, vec!["127.0.0.1".into()], false).unwrap());
        let id = inst.start(vec![&FAKE], None).unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(inst.job(&id, 0).unwrap().status, "running");
        tokio::time::timeout(Duration::from_secs(5), inst.shutdown()).await.expect("shutdown must not hang");
        let j = inst.job(&id, 0).unwrap();
        assert_eq!(j.status, "failed");
        assert!(j.lines.last().unwrap().contains("shut down"), "{:?}", j.lines);
        assert_eq!(inst.running_job(), None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn only_one_job_at_a_time() {
        let (inst, dir) = mock_installer(true).await;
        let first = inst.start(vec![&FAKE], None).unwrap();
        assert_eq!(inst.start(vec![&FAKE], None), Err(StartError::Busy));
        assert_eq!(inst.running_job().as_deref(), Some(first.as_str()));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn picks_assets_by_exact_name() {
        let rel = serde_json::json!({"tag_name":"v0.43.0","assets":[
            {"name":"vuls_0.43.0_linux_amd64.tar.gz","browser_download_url":"https://x/a"},
            {"name":"vuls-scanner_0.43.0_linux_amd64.tar.gz","browser_download_url":"https://x/wrong"},
            {"name":"vuls_0.43.0_checksums.txt","browser_download_url":"https://x/s"}]});
        let p = pick_assets(&rel, "vuls", Ext::TarGz, "linux", "amd64").unwrap();
        assert_eq!((p.version.as_str(), p.archive_url.as_str(), p.sums_url.as_str()), ("0.43.0", "https://x/a", "https://x/s"));
        assert!(pick_assets(&rel, "vuls", Ext::TarGz, "linux", "arm64").is_err());
        let katana = serde_json::json!({"tag_name":"v1.8.0","assets":[
            {"name":"katana_1.8.0_linux_amd64.zip","browser_download_url":"https://x/k"},
            {"name":"katana-1.8.0-checksums.txt","browser_download_url":"https://x/ks"}]});
        let p = pick_assets(&katana, "katana", Ext::Zip, "linux", "amd64").unwrap();
        assert_eq!((p.archive_url.as_str(), p.sums_url.as_str()), ("https://x/k", "https://x/ks"));
        let no_sums = serde_json::json!({"tag_name":"v1","assets":[{"name":"t_1_linux_amd64.zip","browser_download_url":"https://x"}]});
        assert!(pick_assets(&no_sums, "t", Ext::Zip, "linux", "amd64").unwrap_err().to_string().contains("checksums"));
    }

    #[test]
    fn checksum_lines() {
        assert!(verify_sums("abc123  f.zip\nzzz  g.zip\n", "f.zip", "ABC123").is_ok());
        assert!(verify_sums("abc123 *f.zip\n", "f.zip", "abc123").is_ok());
        assert!(verify_sums("abc123  f.zip\n", "f.zip", "def").unwrap_err().to_string().contains("mismatch"));
        assert!(verify_sums("abc123  other.zip\n", "f.zip", "abc123").is_err());
    }

    #[test]
    fn tree_extraction_skips_unsafe_entries() {
        let dir = unique("tree");
        std::fs::create_dir_all(&dir).unwrap();
        let tgz = dir.join("t.tgz");
        {
            let gz = flate2::write::GzEncoder::new(std::fs::File::create(&tgz).unwrap(), flate2::Compression::fast());
            let mut b = tar::Builder::new(gz);
            let mut add = |name: &str, data: &[u8], mode: u32| {
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(mode);
                h.set_entry_type(tar::EntryType::Regular);
                let raw = h.as_gnu_mut().unwrap();
                raw.name = [0; 100];
                raw.name[..name.len()].copy_from_slice(name.as_bytes()); // bypass the builder's own `..` check
                h.set_cksum();
                b.append(&h, data).unwrap();
            };
            add("top/testssl.sh", b"#!/bin/sh\n", 0o755);
            add("top/etc/data.txt", b"x", 0o644);
            add("top/../../evil", b"bad", 0o644);
            add("/abs/evil", b"bad", 0o644);
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            h.set_link_name("/etc/passwd").unwrap();
            h.set_path("top/link").unwrap();
            h.set_cksum();
            b.append(&h, std::io::empty()).unwrap();
            b.into_inner().unwrap().finish().unwrap();
        }
        let dest = dir.join("out");
        let (files, skipped) = extract_tree(&tgz, &dest).unwrap();
        assert_eq!(files, 2);
        assert!(skipped >= 3, "skipped {skipped}");
        assert!(dest.join("testssl.sh").is_file() && dest.join("etc/data.txt").is_file());
        assert!(!dest.join("link").exists() && !dir.join("evil").exists() && !dest.join("../evil").exists());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(dest.join("testssl.sh")).unwrap().permissions().mode() & 0o111, 0o111);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn sudo_password_goes_through_stdin_and_is_redacted() {
        let dir = unique("sudo");
        std::fs::create_dir_all(&dir).unwrap();
        let stub = dir.join("sudo");
        // Fake sudo: `-n` always fails; with `-S` it reads the password from stdin and checks it.
        std::fs::write(&stub, "#!/bin/sh\n[ \"$1\" = \"-n\" ] && { echo 'a password is required' >&2; exit 1; }\nread pw\n[ \"$pw\" = hunter2 ] || { echo 'Sorry, try again.' >&2; exit 1; }\necho \"ran: $*\"\n").unwrap();
        set_mode(&stub, 0o755).unwrap();
        let mut inst = Installer::build(registry(dir.clone()), None, "http://x".into(), "http://x".into(), vec![], false).unwrap();
        inst.sudo_bin = stub.to_string_lossy().into_owned();
        inst.is_root = false;
        assert!(!inst.sudo_nopasswd().await);
        let out = inst.run_priv(&["apt-get", "install", "-y", "sslscan"], Some("hunter2")).await.unwrap();
        assert!(out.contains("-S -p  -- env DEBIAN_FRONTEND=noninteractive apt-get install -y sslscan"), "{out}");
        assert!(!out.contains("hunter2"));
        let err = inst.run_priv(&["apt-get", "install", "-y", "sslscan"], Some("wrong")).await.unwrap_err().to_string();
        assert_eq!(err, "sudo: wrong or missing password");
        let err = inst.run_priv(&["apt-get", "update"], None).await.unwrap_err().to_string();
        assert_eq!(err, "sudo: wrong or missing password");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn log_redacts_secrets() {
        let st = Arc::new(Mutex::new(State::default()));
        st.lock().unwrap().jobs.push(Job { id: "j".into(), status: "running", lines: vec![] });
        let log = Log { st: st.clone(), id: "j".into(), secrets: Arc::new(vec![Zeroizing::new("s3cret".to_string())]) };
        log.line("failed: password s3cret was wrong");
        assert_eq!(st.lock().unwrap().jobs[0].lines[0], "failed: password *** was wrong");
    }

    #[test]
    fn only_catalog_ids_are_installable() {
        assert!(installable("nuclei").is_some() && installable("sslscan").is_some());
        assert!(installable("portscan").is_none() && installable("rm -rf /").is_none());
    }
}
