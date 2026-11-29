# vuln-scanner

A vulnerability scanner written in Rust. It is an **orchestrator**: it runs proven external tools
(RustScan, httpx, testssl.sh, ssh-audit, katana, nuclei, Vuls), normalizes their output into one finding model, enriches CVEs with
NVD / EPSS / CISA KEV data, ranks findings by risk, and shows everything in a small web UI with
exportable reports.

> **Use it only on systems you own or are explicitly authorized to test.**

## Features

- **Basic scan** – a pipeline: open ports and services (RustScan + banner grabbing) → web services on any
  port (httpx) → TLS audit (testssl.sh) and SSH audit (ssh-audit) → web crawl (katana) → web and network
  checks (nuclei), plus a DAST fuzzing pass over the crawled URLs that have parameters.
- **Plugin manager** – a Plugins page that shows every external tool and installs, updates and removes
  them with one click, so the installer only has to build the portal.
- **Deep scan** – logs in over SSH and matches installed OS packages against the Vuls vulnerability
  database. Supports private keys, encrypted keys (passphrase) and passwords.
- **Connection check phase** – a deep scan first verifies the SSH login and reports clearly why it
  failed (wrong credentials, connection refused, timeout) before doing any work.
- **Several hosts at once** – paste a list of hosts; each becomes its own scan.
- **Live progress** – a phase stepper (check connection → vulnerability scan → network scan →
  enrich → save) and a streaming log with heartbeats, so a long scan never looks stuck.
- **Risk-based priority (0–100)** – CVSS 50 % + EPSS 30 % + CISA KEV 20 %. KEV membership raises a
  finding to at least *High*.
- **Noise control** – "Hide unfixed" filter for vulnerabilities that have no vendor fix yet.
- **Reports** – HTML, JSON and CSV.
- **Scan history** – findings carry a stable fingerprint (host, port, vulnerability id) so scans
  can be compared over time.

## Architecture

```
crates/core/      domain model (Target, Scan, Finding, Severity), Scanner trait, scope checks, SSH credential type
crates/scanners/  plugins: rustscan, portscan (pure Rust), nmap (optional), httpx, sslscan, testssl, ssh-audit, katana, nuclei, vuls
crates/enrich/    EPSS + CISA KEV + NVD CVSS lookups (only CVE ids leave the machine)
crates/server/    axum web UI + JSON API, SQLite (sqlx), background worker
crates/report/    HTML / JSON / CSV rendering
migrations/       SQLite schema (applied at startup)
```

- The `scans` table doubles as the job queue (`queued → running → done | failed`); there is no Redis.
- External tools are run with `tokio::process`, argument arrays (never a shell) and hard timeouts.
- Enrichment is best effort: a failure becomes a warning on the scan, never a failed scan.

## Quick start

Linux or macOS (x86_64 / arm64). The installer needs `curl` and a C compiler (it installs them if missing).

```bash
./install.sh            # installs Rust if needed, builds and starts the portal
```

Then open <http://127.0.0.1:8080>, go to **Plugins** and click **Install all missing Core plugins**
(RustScan, httpx, nuclei, Vuls, testssl.sh, ssh-audit, katana). Scans use a newly installed tool immediately, no restart needed.

Useful installer options:

| Option | Meaning |
|---|---|
| `--scope VALUE` | Scope for the server (default: `any`, see [Security](#security-model)) |
| `--no-run` | Build only, do not start the portal |
| `--no-rust` | Do not install the Rust toolchain |
| `--check`, `--dry-run` | Show what is installed / what would be done |

Run again later (no reinstall needed):

```bash
./run.sh                    # builds only if the sources changed, then starts the portal
./run.sh --scope any        # allow any target (default: loopback only)
./run.sh --bg               # background; log in vs-server.log
./run.sh --stop             # stop the background server
```

Or manually: `cargo run --release -p vs-server`.

## Using the web UI

1. Click **+ New scan**.
2. Enter one or more hosts (IP, hostname or CIDR – one per line or comma separated).
3. Choose **Basic** or **Deep**. For Deep, enter the SSH user, port and a private key (plus
   passphrase if it is encrypted) or a password.
4. Open a scan to follow its phases and log; findings appear when it finishes.

Deep scans work on single hosts only (no CIDR). The first deep scan downloads the Vuls
vulnerability database (about 15 GB).

## Configuration

All configuration is through environment variables.

| Variable | Default | Description |
|---|---|---|
| `BIND` | `127.0.0.1:8080` | Listen address. Deep scan is only offered on a loopback address. |
| `DATABASE_URL` | `sqlite://vuln-scanner.db` | SQLite database |
| `SCOPE` | `127.0.0.0/8,::1` | Allowed targets: comma-separated IPs, CIDRs, hostnames, or `any` |
| `SCANNERS` | `rustscan,httpx,testssl,ssh-audit,katana,nuclei` | Scanner plugins: `rustscan`, `portscan`, `nmap`, `httpx`, `sslscan`, `testssl`, `ssh-audit`, `katana`, `nuclei`. They run in stages (port scanners, httpx, TLS/SSH audits, katana, nuclei) whatever the order here. Tools that are not installed are skipped with a warning. |
| `PORTS` | all 65535 (rustscan) | Port list/ranges, e.g. `22,80,8000-8100` |
| `RUSTSCAN_BIN`, `HTTPX_BIN`, `NUCLEI_BIN`, `TESTSSL_BIN`, `SSHAUDIT_BIN`, `KATANA_BIN`, `SSLSCAN_BIN`, `NMAP_BIN` | – | Use your own binary instead of the one found in the plugin dir / `PATH` |
| `NUCLEI_TIMEOUT_SECS` | `3600` | Time limit of the nuclei run (~21k requests per web target). On timeout nuclei is stopped and the findings so far are kept |
| `PLUGIN_DIR` | `~/.local/share/vuln-scanner/plugins` | Where the Plugins page installs tools |
| `GITHUB_TOKEN` | – | Optional; avoids GitHub's 60 requests/hour limit when installing plugins |
| `NMAP_SCRIPTS` | – | Extra nmap scripts, e.g. `vulners` (**sends banners to vulners.com**, opt-in) |
| `VULS_BIN` | `vuls` | Path to Vuls |
| `VULS_DB` | `~/.local/share/vuln-scanner/vuls.db` | Vuls vulnerability database (~15 GB) |
| `VULS_SKIP_DB_UPDATE` | – | `1` skips the database update check on every deep scan |
| `ENRICH` | on | `0` disables enrichment (offline use) |
| `NVD_API_KEY` | – | Raises the NVD rate limit |

Scanner notes:

- `rustscan` (default) finds open ports on all 65535 ports, then banner-probes each open port
  for service and version.
- `portscan` is a pure-Rust TCP connect scanner (about 130 common ports) that needs no external tool.
- `nmap` is optional and kept for `-sV` and NSE scripts.
- `httpx` (ProjectDiscovery) finds web services on any port; its results are what nuclei and the TLS audits aim at.
  Note: many distros ship an unrelated Python `httpx`; the portal detects and ignores it.
- `testssl` (testssl.sh) audits TLS in depth; `sslscan` is a quicker optional alternative.
- `ssh-audit` audits every SSH port found: known CVEs of the server software and weak algorithms. Algorithms rated
  `fail` become one finding (Medium, or Low when they are only "suspected" curves) with a bold **Recommendation**
  and ready-to-paste `sshd_config` lines that remove them (`KexAlgorithms -...`, `MACs -...`; OpenSSH 7.5+);
  `warn`-rated ones (not repeated from the first finding) and ssh-audit's "change" advice, such as small
  Diffie-Hellman moduli in `/etc/ssh/moduli`, become a separate Low finding. Needs Python 3.
- `katana` crawls each web service found (GET only, same host only, depth 2, 60 s per site, static files skipped).
  It reports one Info finding per site and hands the URLs that have query parameters to nuclei, which fuzzes
  them with its DAST templates (at most 40 URLs). To turn it off, drop it from `SCANNERS`.
- `nuclei` runs about 21k requests per web target, so many ports take a long time. The scan log prints progress
  every 20 s (`nuclei: 33% (7026/21111 requests), ...`; nuclei works template by template, so there is no per-URL
  status). It sends 150 req/s to loopback targets and 50 req/s to everything else. When `NUCLEI_TIMEOUT_SECS`
  is reached the run is stopped and the findings found so far are kept. To scan faster, narrow `PORTS`.

### Plugins page

`/plugins` lists every external tool with its state, version and path, and can **install, update and remove**
them. Tools are downloaded from GitHub into `PLUGIN_DIR` (sha256-verified where the project publishes
checksums; testssl.sh publishes none), `RustScan` is built with `cargo install`, and `sslscan`/`nmap` use
`apt-get` through sudo (type your sudo password next to the button; it stays in memory only). Installing is only
enabled when the portal listens on a loopback address and you open it as `localhost` / `127.0.0.1`.

## Security model

- **Scope allowlist** – only targets inside `SCOPE` can be scanned; everything else is rejected, both
  when the scan is submitted and again when the worker runs it. The server's own default is
  loopback only. `install.sh` starts the portal with `SCOPE=any`; pass `--scope` to restrict it.
- **Input validation** – targets must be an IP, CIDR or hostname and may not start with `-`;
  they are passed to external tools as separate arguments, never through a shell.
- **Credentials stay in memory** – SSH passwords, keys and passphrases are never written to the
  database, logs or audit trail (the audit log records only user, port and auth method). They are
  wiped from memory when the scan ends. Temporary key files are mode 0600 in a private temp
  directory that is deleted even on errors or timeouts. If the server restarts, queued deep scans
  fail and must be submitted again.
- **Deep scan only on loopback** – because the UI has no login yet, deep scan is disabled when
  `BIND` is not a loopback address.
- **Audit log** – every scan is recorded.
- **Data leaving the machine** – enrichment sends only CVE ids to EPSS, NVD and the CISA KEV
  mirror. Vuls downloads its database from GitHub Container Registry.
- **No authentication yet** – do not expose the web UI to untrusted networks.

## Development

```bash
cargo build
cargo test
cargo clippy --all-targets
cargo test -p vs-scanners -- --ignored   # live test; needs the rustscan binary
```

Parser tests use fixtures in `crates/scanners/tests/fixtures/`. The database schema is pre-release:
`migrations/001_init.sql` is edited in place; columns added later are registered in `ADDED_COLUMNS`
(`crates/server/src/db.rs`) so existing databases are upgraded automatically at startup.

## Roadmap

- Login / authentication and RBAC for the web UI
- Scheduled scans and diffs between scans
- PDF and SARIF reports
- Trivy for library scanning
- Per-host credentials in one submission
- Opt-in exploit verification (explicit confirmation, audited)

See `PROGRESS.md` for detailed status.

## License

No license has been chosen yet.
