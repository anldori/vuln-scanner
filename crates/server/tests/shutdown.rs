//! End-to-end: SIGTERM while a scan is running must stop the server promptly, kill the scan's tools (including
//! helpers they started) and record the interruption.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn alive(pid: u32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(s) => s.rsplit(')').next().and_then(|r| r.trim().chars().next()).is_some_and(|st| st != 'Z'),
        Err(_) => false,
    }
}

fn wait_for(what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(secs) {
        if ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("timed out waiting for {what}");
}

fn http(port: u16, req: &str, body: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let msg = format!("{req} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    s.write_all(msg.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn start_server(dir: &Path, port: u16, fake_nuclei: &Path) -> Child {
    let child = Command::new(env!("CARGO_BIN_EXE_vs-server"))
        .env("BIND", format!("127.0.0.1:{port}"))
        .env("DATABASE_URL", format!("sqlite://{}?mode=rwc", dir.join("t.db").display()))
        .env("PLUGIN_DIR", dir.join("plugins"))
        .env("SCANNERS", "nuclei")
        .env("NUCLEI_BIN", fake_nuclei)
        .env("ENRICH", "0")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start vs-server");
    wait_for("the server to listen", 20, || TcpStream::connect(("127.0.0.1", port)).is_ok());
    child
}

fn tmpdir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("vs-shutdown-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn sigterm_stops_scans_kills_their_tools_and_records_it() {
    let dir = tmpdir();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();

    // A "nuclei" that records its pid and the pid of a helper process, then hangs.
    let (script_pid, helper_pid) = (dir.join("script.pid"), dir.join("helper.pid"));
    let fake = dir.join("fake-nuclei");
    std::fs::write(&fake, format!("#!/bin/sh\necho $$ > {}\nsleep 300 &\necho $! > {}\nwait\n", script_pid.display(), helper_pid.display())).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let mut server = start_server(&dir, port, &fake);
    let reply = http(port, "POST /scans", "targets=127.0.0.1&scan_type=basic");
    assert!(reply.starts_with("HTTP/1.1 303"), "scan was not accepted: {reply}");
    wait_for("the scan to start its tool", 20, || helper_pid.exists() && std::fs::read_to_string(&helper_pid).map(|s| !s.trim().is_empty()).unwrap_or(false));
    let read = |p: &Path| std::fs::read_to_string(p).unwrap().trim().parse::<u32>().unwrap();
    let (script, helper) = (read(&script_pid), read(&helper_pid));
    assert!(alive(script) && alive(helper));

    // SIGTERM, as `kill`, systemd or `docker stop` would send.
    let t0 = Instant::now();
    assert!(Command::new("kill").arg(server.id().to_string()).status().unwrap().success());
    wait_for("the server to exit", 12, || server.try_wait().unwrap().is_some());
    let status = server.wait().unwrap();
    assert!(status.success(), "exit status {status:?}");
    assert!(t0.elapsed() < Duration::from_secs(10), "shutdown took {:?}", t0.elapsed());

    wait_for("the scan's tool to die", 5, || !alive(script));
    wait_for("the tool's helper process to die", 5, || !alive(helper));

    // The interruption is recorded by the shutdown itself (a restart would say "interrupted by server restart").
    let mut again = start_server(&dir, port, &fake);
    let body = http(port, "GET /api/scans", "");
    let _ = Command::new("kill").arg(again.id().to_string()).status();
    let _ = again.wait();
    assert!(body.contains("the server shut down while this scan was running"), "{body}");
    assert!(!body.contains("interrupted by server restart"), "{body}");
    let _ = std::fs::remove_dir_all(dir);
}
