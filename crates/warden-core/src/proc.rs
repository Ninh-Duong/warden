//! Runs external tools: no console window, a time limit, and a stop flag.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Why a step did not finish. Codes only: tool output may quote a secret.
#[derive(Clone, Debug, PartialEq)]
pub enum Fail {
    Missing(&'static str),
    Timeout,
    Cancelled,
    Exit(i32),
    BadOutput,
    Io,
}

impl Fail {
    pub fn code(&self) -> String {
        match self {
            Fail::Missing(tool) => format!("missing:{tool}"),
            Fail::Timeout => "timeout".into(),
            Fail::Cancelled => "cancelled".into(),
            Fail::Exit(n) => format!("exit:{n}"),
            Fail::BadOutput => "bad-output".into(),
            Fail::Io => "io".into(),
        }
    }
}

pub struct Job<'a> {
    pub cancel: &'a AtomicBool,
    pub timeout: Duration,
    /// Called while waiting, to move the progress estimate.
    pub tick: &'a dyn Fn(),
}

pub fn command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

/// Runs to the end and returns the exit code and stdout.
pub fn run(mut cmd: Command, stdin: Option<&[u8]>, job: &Job) -> Result<(i32, Vec<u8>), Fail> {
    if job.cancel.load(Ordering::Relaxed) {
        return Err(Fail::Cancelled);
    }
    cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|_| Fail::Io)?;
    let mut out = child.stdout.take().ok_or(Fail::Io)?;
    let pipe_in = child.stdin.take();
    let start = Instant::now();
    std::thread::scope(|s| {
        let reader = s.spawn(move || {
            let mut buf = Vec::new();
            out.read_to_end(&mut buf).map(|_| buf)
        });
        if let (Some(mut pipe), Some(data)) = (pipe_in, stdin) {
            s.spawn(move || {
                let _ = pipe.write_all(data);
            });
        }
        let status = loop {
            if let Some(status) = child.try_wait().map_err(|_| Fail::Io)? {
                break status;
            }
            let stop = if job.cancel.load(Ordering::Relaxed) {
                Some(Fail::Cancelled)
            } else if start.elapsed() > job.timeout {
                Some(Fail::Timeout)
            } else {
                None
            };
            if let Some(fail) = stop {
                let _ = child.kill();
                let _ = child.wait();
                return Err(fail);
            }
            (job.tick)();
            std::thread::sleep(Duration::from_millis(15));
        };
        let buf = reader.join().map_err(|_| Fail::Io)?.map_err(|_| Fail::Io)?;
        Ok((status.code().unwrap_or(-1), buf))
    })
}

/// Finds a tool on PATH, then where winget or its own installer puts it: an app started before
/// the install still has the old PATH.
pub fn find_tool(name: &'static str) -> Result<PathBuf, Fail> {
    let exe = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    let on_path = std::env::var_os("PATH")
        .and_then(|p| std::env::split_paths(&p).map(|d| d.join(&exe)).find(|f| f.is_file()));
    on_path
        .or_else(|| {
            let winget = Path::new(&std::env::var_os("LOCALAPPDATA")?).join("Microsoft/WinGet/Packages");
            std::fs::read_dir(winget).ok()?.flatten().map(|d| d.path().join(&exe)).find(|f| f.is_file())
        })
        .or_else(|| {
            let own = Path::new(&std::env::var_os("USERPROFILE")?).join(format!(".{name}/cli"));
            let mut versions: Vec<PathBuf> = std::fs::read_dir(own).ok()?.flatten().map(|d| d.path().join(&exe)).filter(|f| f.is_file()).collect();
            versions.sort_by_key(|f| f.metadata().and_then(|m| m.modified()).ok());
            versions.pop()
        })
        .ok_or(Fail::Missing(name))
}

/// A read-only Git call. Exit codes are the caller's business.
pub fn git_raw(repo: &Path, args: &[&str], stdin: Option<&[u8]>, job: &Job) -> Result<(i32, Vec<u8>), Fail> {
    let mut cmd = command(find_tool("git")?);
    cmd.arg("--no-optional-locks")
        .args(["-c", "core.fsmonitor=false", "-c", "core.quotepath=off", "-C"])
        .arg(repo)
        .args(args);
    run(cmd, stdin, job)
}

pub fn git(repo: &Path, args: &[&str], job: &Job) -> Result<Vec<u8>, Fail> {
    match git_raw(repo, args, None, job)? {
        (0, out) => Ok(out),
        (code, _) => Err(Fail::Exit(code)),
    }
}

pub fn split_nul(bytes: &[u8]) -> Vec<String> {
    bytes.split(|b| *b == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).into_owned()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slow() -> Command {
        let mut c = command("ping");
        c.args(["-n", "20", "127.0.0.1"]);
        c
    }

    #[test]
    fn stops_on_timeout_and_cancel() {
        let cancel = AtomicBool::new(false);
        let start = Instant::now();
        let job = Job { cancel: &cancel, timeout: Duration::from_millis(200), tick: &|| {} };
        assert_eq!(run(slow(), None, &job), Err(Fail::Timeout));
        let tick = || cancel.store(true, Ordering::Relaxed);
        let job = Job { cancel: &cancel, timeout: Duration::from_secs(30), tick: &tick };
        assert_eq!(run(slow(), None, &job), Err(Fail::Cancelled));
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn missing_tool_is_named() {
        assert_eq!(find_tool("no-such-tool-xyz").unwrap_err().code(), "missing:no-such-tool-xyz");
    }
}
