//! Shared helper to run an external tool safely: no shell, no stdin, hard timeout.

use anyhow::{anyhow, bail, Context, Result};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt};
use tokio::process::Command;

/// Run `binary` with `args` (argv, never a shell string) and return its stdout.
/// The process is killed if it exceeds `timeout_secs`. Non-zero exit is an error.
pub async fn run_capture(binary: &str, args: &[String], timeout_secs: u64) -> Result<String> {
    run_capture_env(binary, args, timeout_secs, &[]).await
}

/// Like [`run_capture`], with extra environment variables for the child (e.g. `SSH_ASKPASS`).
pub async fn run_capture_env(binary: &str, args: &[String], timeout_secs: u64, env: &[(String, String)]) -> Result<String> {
    let (status, out, err) = run_output(binary, args, timeout_secs, env).await?;
    if !status.success() {
        let tail: String = err.trim().chars().rev().take(500).collect::<Vec<_>>().into_iter().rev().collect();
        bail!("`{binary}` exited with {status}: {tail}");
    }
    Ok(out)
}

/// Run a tool whose exit status carries information rather than failure (e.g. ssh-audit exits non-zero when it
/// finds problems): returns stdout whatever the status. Still errors when it cannot start or times out.
pub async fn run_capture_any_status(binary: &str, args: &[String], timeout_secs: u64) -> Result<String> {
    Ok(run_output(binary, args, timeout_secs, &[]).await?.1)
}

/// Kills a whole process group when dropped (timeout, cancelled scan, server shutdown). `kill_on_drop` alone
/// only reaches the direct child, so helpers it started (testssl.sh -> openssl, shell scripts -> sleep) would
/// keep running as orphans.
struct GroupKill(u32);

impl Drop for GroupKill {
    fn drop(&mut self) {
        // SAFETY: plain libc call with a pid we obtained from our own child; ESRCH (group already gone) is fine.
        unsafe {
            libc::killpg(self.0 as libc::pid_t, libc::SIGKILL);
        }
    }
}

async fn run_output(binary: &str, args: &[String], timeout_secs: u64, env: &[(String, String)]) -> Result<(std::process::ExitStatus, String, String)> {
    run_output_with(binary, args, timeout_secs, env, |_| {}).await
}

/// Like [`run_capture`], but calls `on_stderr` for every complete stderr line while the tool runs (progress
/// output such as nuclei's `-stats`). Returns stdout; stderr is kept for the error message.
pub async fn run_capture_progress(binary: &str, args: &[String], timeout_secs: u64, on_stderr: impl FnMut(&str)) -> Result<String> {
    let (status, out, err) = run_output_with(binary, args, timeout_secs, &[], on_stderr).await?;
    if !status.success() {
        let tail: String = err.trim().chars().rev().take(500).collect::<Vec<_>>().into_iter().rev().collect();
        bail!("`{binary}` exited with {status}: {tail}");
    }
    Ok(out)
}

async fn run_output_with(
    binary: &str,
    args: &[String],
    timeout_secs: u64,
    env: &[(String, String)],
    on_stderr: impl FnMut(&str),
) -> Result<(std::process::ExitStatus, String, String)> {
    match run_core(binary, args, timeout_secs, env, on_stderr).await? {
        (Some(status), out, err) => Ok((status, out, err)),
        (None, ..) => bail!("`{binary}` timed out after {timeout_secs}s"),
    }
}

/// Like [`run_capture_progress`], but a timeout is not an error: the process is killed and the stdout produced so
/// far is returned with `true`. For tools that stream results (nuclei JSONL), so a long scan keeps its findings.
pub async fn run_capture_partial(binary: &str, args: &[String], timeout_secs: u64, on_stderr: impl FnMut(&str)) -> Result<(String, bool)> {
    let (status, out, err) = run_core(binary, args, timeout_secs, &[], on_stderr).await?;
    match status {
        None => Ok((out, true)),
        Some(st) if st.success() => Ok((out, false)),
        Some(st) => {
            let tail: String = err.trim().chars().rev().take(500).collect::<Vec<_>>().into_iter().rev().collect();
            bail!("`{binary}` exited with {st}: {tail}")
        }
    }
}

/// Core runner. The exit status is `None` when the timeout hit (the tree is killed); the output read so far is
/// returned either way.
async fn run_core(
    binary: &str,
    args: &[String],
    timeout_secs: u64,
    env: &[(String, String)],
    mut on_stderr: impl FnMut(&str),
) -> Result<(Option<std::process::ExitStatus>, String, String)> {
    let mut child = Command::new(binary)
        .args(args)
        .envs(env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .process_group(0) // own group, so the whole tree can be killed and a terminal Ctrl-C does not reach it first
        .spawn()
        .with_context(|| format!("failed to start `{binary}` (is it installed? use the portal's Plugins page)"))?;
    let _group = child.id().map(GroupKill);

    let mut stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;
    let mut stderr = child.stderr.take().ok_or_else(|| anyhow!("no stderr"))?;

    // Declared outside the future so that what was read survives a timeout.
    let mut out = String::new();
    let mut err = String::new();
    let work = async {
        let read_err = async {
            let mut lines = tokio::io::BufReader::new(&mut stderr).lines();
            while let Some(line) = lines.next_line().await? {
                on_stderr(&line);
                if err.len() < 64 * 1024 {
                    err.push_str(&line);
                    err.push('\n');
                }
            }
            std::io::Result::Ok(())
        };
        let (r1, r2) = tokio::join!(read_all_lossy(&mut stdout, &mut out), read_err);
        r1?;
        r2?;
        anyhow::Ok(child.wait().await?)
    };

    let status = match tokio::time::timeout(Duration::from_secs(timeout_secs), work).await {
        Ok(r) => Some(r?),
        Err(_) => None,
    };
    Ok((status, out, err))
}

/// Append stdout to `out` as it arrives (so a timeout keeps the partial output); invalid UTF-8 is replaced.
async fn read_all_lossy(r: &mut tokio::process::ChildStdout, out: &mut String) -> std::io::Result<()> {
    let mut buf = [0u8; 8192];
    let mut pending: Vec<u8> = Vec::new();
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        pending.extend_from_slice(&buf[..n]);
        // Only flush up to the last newline so a multi-byte char is never split across reads.
        if let Some(i) = pending.iter().rposition(|&b| b == b'\n') {
            out.push_str(&String::from_utf8_lossy(&pending[..=i]));
            pending.drain(..=i);
        }
    }
    out.push_str(&String::from_utf8_lossy(&pending));
    Ok(())
}

/// True if `binary` is an existing file path or is found on `PATH`.
pub fn is_available(binary: &str) -> bool {
    if binary.contains('/') {
        return std::path::Path::new(binary).is_file();
    }
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(binary).is_file()))
        .unwrap_or(false)
}

/// Absolute path of `binary` as found on `PATH`.
pub fn which(binary: &str) -> Option<std::path::PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join(binary)).find(|p| p.is_file())
}

/// Await `fut`, calling `on_tick(elapsed)` every `every` while it is still running (progress heartbeat).
pub async fn with_ticker<T>(every: Duration, fut: impl std::future::Future<Output = T>, mut on_tick: impl FnMut(Duration)) -> T {
    tokio::pin!(fut);
    let start = std::time::Instant::now();
    let mut iv = tokio::time::interval(every);
    iv.tick().await; // the first tick fires immediately
    loop {
        tokio::select! {
            r = &mut fut => return r,
            _ = iv.tick() => on_tick(start.elapsed()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alive(pid: u32) -> bool {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            // "pid (comm) S ..." - a zombie is as good as dead.
            Ok(s) => s.rsplit(')').next().and_then(|r| r.trim().chars().next()).is_some_and(|st| st != 'Z'),
            Err(_) => false,
        }
    }

    async fn dead_soon(pid: u32) -> bool {
        for _ in 0..30 {
            if !alive(pid) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    }

    fn script(pidfile: &std::path::Path) -> Vec<String> {
        vec!["-c".into(), format!("sleep 120 & echo $! > {}; wait", pidfile.display())]
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("vs-exec-{name}-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)))
    }

    #[tokio::test]
    async fn timeout_kills_helpers_the_tool_started() {
        let pidfile = tmp("timeout");
        let r = run_capture("sh", &script(&pidfile), 1).await;
        assert!(r.unwrap_err().to_string().contains("timed out"));
        let pid: u32 = std::fs::read_to_string(&pidfile).unwrap().trim().parse().unwrap();
        assert!(dead_soon(pid).await, "the grandchild `sleep` survived the timeout");
        let _ = std::fs::remove_file(pidfile);
    }

    #[tokio::test]
    async fn dropping_the_future_kills_the_whole_tree() {
        // This is what happens to a running scan when the server shuts down (the worker task is aborted).
        let pidfile = tmp("drop");
        let args = script(&pidfile);
        let fut = run_capture("sh", &args, 120);
        assert!(tokio::time::timeout(Duration::from_millis(600), fut).await.is_err()); // dropped here
        let pid: u32 = std::fs::read_to_string(&pidfile).unwrap().trim().parse().unwrap();
        assert!(dead_soon(pid).await, "the grandchild `sleep` survived the cancellation");
        let _ = std::fs::remove_file(pidfile);
    }

    #[tokio::test]
    async fn partial_run_keeps_output_read_before_the_timeout() {
        let a: Vec<String> = vec!["-c".into(), "echo first; echo second; sleep 30".into()];
        let (out, timed_out) = run_capture_partial("sh", &a, 1, |_| {}).await.unwrap();
        assert!(timed_out);
        assert_eq!(out, "first\nsecond\n");
        let b: Vec<String> = vec!["-c".into(), "echo ok".into()];
        let (out, timed_out) = run_capture_partial("sh", &b, 5, |_| {}).await.unwrap();
        assert!(!timed_out && out.trim() == "ok");
    }

    #[tokio::test]
    async fn non_zero_status_is_an_error_unless_asked_otherwise() {
        let a: Vec<String> = vec!["-c".into(), "echo out; exit 3".into()];
        assert!(run_capture("sh", &a, 5).await.unwrap_err().to_string().contains("exited with"));
        assert_eq!(run_capture_any_status("sh", &a, 5).await.unwrap().trim(), "out");
    }
}
