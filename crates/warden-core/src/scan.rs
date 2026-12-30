//! Decides what to scan, runs the steps, and reports progress.

use crate::discover::{Found, candidates, list_files};
use crate::proc::{Fail, Job, command, find_tool, git, git_raw, run, split_nul};
use crate::secrets::{self, Ctx, Rules};
use crate::store::{Outcome, Repo, Settings, Store};
use crate::{Step, code, config, deps, gitignore};
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Repositories scanned at the same time.
const WORKERS: usize = 4;
/// Looking for changes is short and mostly waits for the disk.
const CHECKERS: usize = 8;
const STEP_LIMIT: Duration = Duration::from_secs(600);
/// Raise it when a scanner changes what it reports, so that every repository is scanned again.
const ENGINE: &str = "3";

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Progress {
    pub repo_id: i64,
    /// queued | scanning | done | incomplete | cancelled
    pub status: &'static str,
    pub step: Option<Step>,
    pub pct: u8,
}

/// Share of the estimated time that has passed. gitleaks reports no progress of its own, so a
/// step stands at 95% of its share until it really ends, and 100 is only for a finished scan.
// ponytail: time-based estimate; split the history by commit range if real progress is needed.
pub fn percent(expected: &HashMap<Step, u64>, finished: &[Step], now: Option<(Step, u64)>) -> u8 {
    let of = |s: Step| expected.get(&s).copied().unwrap_or(1).max(1) as f64;
    let total: f64 = Step::ALL.iter().map(|s| of(*s)).sum();
    let mut spent: f64 = finished.iter().map(|s| of(*s)).sum();
    if let Some((step, ms)) = now {
        spent += of(step) * (ms as f64 / of(step)).min(0.95);
    }
    (spent / total * 100.0).min(99.0) as u8
}

fn dir_mb(dir: &Path) -> u64 {
    let mut bytes = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            match e.metadata() {
                Ok(m) if m.is_dir() => stack.push(e.path()),
                Ok(m) => bytes += m.len(),
                _ => {}
            }
        }
    }
    bytes / 1_000_000
}

fn first_guess(repo: &Repo) -> HashMap<Step, u64> {
    let history = if repo.is_git { 1000 + 40 * dir_mb(&Path::new(&repo.path).join(".git")) } else { 1 };
    HashMap::from([
        (Step::Secrets, 2000),
        (Step::History, history),
        (Step::Internal, 2000),
        (Step::Gitignore, 300),
        (Step::Config, 50),
        (Step::Deps, 3000),
        (Step::Code, 6000),
        (Step::Local, 1),
    ])
}

/// A repository the user can put on the list.
#[derive(Clone, Debug, Serialize)]
pub struct Candidate {
    pub path: String,
    pub is_git: bool,
    pub listed: bool,
    /// Scanned before, so its results come back with it.
    pub scanned: bool,
}

pub struct Engine {
    store: Mutex<Store>,
    data: PathBuf,
    cancel: AtomicBool,
    running: AtomicBool,
}

/// A failure the UI can translate.
type Res<T> = Result<T, String>;

fn db<T>(r: rusqlite::Result<T>) -> Res<T> {
    r.map_err(|_| "database".into())
}

impl Engine {
    pub fn open(data: &Path) -> Res<Engine> {
        // The scanners run in the folder of the repository, so a relative path would not be found there.
        let data = &std::path::absolute(data).map_err(|_| "data-folder")?;
        std::fs::create_dir_all(data).map_err(|_| "data-folder")?;
        // Left over if the app was killed during a scan.
        for e in std::fs::read_dir(data.join("rules")).into_iter().flatten().flatten() {
            if e.path().extension().is_some_and(|x| x == "tmp") {
                let _ = if e.path().is_dir() { std::fs::remove_dir_all(e.path()) } else { std::fs::remove_file(e.path()) };
            }
        }
        Ok(Engine {
            store: Mutex::new(db(Store::open(&data.join("warden.db")))?),
            data: data.into(),
            cancel: AtomicBool::new(false),
            running: AtomicBool::new(false),
        })
    }

    pub fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn rules(&self) -> Res<Rules> {
        let (key, words) = {
            let s = self.store();
            (db(s.hash_key())?, db(s.settings())?.keywords)
        };
        Rules::load(&self.data.join("rules"), key, words).map_err(|_| "rules".into())
    }

    pub fn data(&self) -> &Path {
        &self.data
    }

    pub fn stop(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    fn job(&self) -> Job<'_> {
        Job { cancel: &self.cancel, timeout: Duration::from_secs(120), tick: &|| {} }
    }

    /// Repositories in a folder, for the user to choose from. Changes nothing.
    pub fn find(&self, folder: &Path) -> Res<Vec<Candidate>> {
        let found = candidates(folder);
        let store = self.store();
        found
            .into_iter()
            .map(|f| {
                let (listed, scanned) = db(store.known(&f.path))?;
                Ok(Candidate { path: f.path.to_string_lossy().into(), is_git: f.is_git, listed, scanned })
            })
            .collect()
    }

    /// Puts folders on the list and returns their ids.
    pub fn add(&self, paths: &[String]) -> Res<Vec<i64>> {
        let paths: Vec<PathBuf> = paths.iter().map(PathBuf::from).filter(|p| p.is_dir()).collect();
        let found = parallel(CHECKERS, paths, |path| {
            let is_git = path.join(".git").exists();
            let remote = if is_git { remote(&path, &self.job()) } else { String::new() };
            (Found { path, is_git }, remote)
        });
        db(self.store().add_repos(&found))
    }

    /// Returns the repositories on the list that need a scan.
    pub fn check(&self) -> Res<Vec<i64>> {
        if self.is_running() {
            return Err("busy".into());
        }
        self.cancel.store(false, Ordering::Relaxed);
        let settings = db(self.store().settings())?;
        let listed = db(self.store().repos())?.into_iter().filter(|r| !r.missing).map(|r| r.path).collect::<Vec<_>>();
        self.add(&listed)?; // a remote, or Git itself, may be new

        let base = self.base_hash(&settings)?;
        let repos: Vec<Repo> = db(self.store().repos())?.into_iter().filter(|r| !r.missing).collect();
        let changed = parallel(CHECKERS, repos, |r| {
            let now = state_hash(Path::new(&r.path), r.is_git, &base, &self.job()).ok();
            let stale = settings.check_deps && self.store().deps_are_stale(r.id).unwrap_or(true);
            (r.id, now.is_none() || now != r.state_hash || stale)
        });
        Ok(changed.into_iter().filter(|c| c.1).map(|c| c.0).collect())
    }

    /// Rules, settings and tool versions: a change in any of them outdates every scan.
    fn base_hash(&self, settings: &Settings) -> Res<String> {
        let mut text = format!("{ENGINE}|{}|{}", self.rules()?.hash(), settings.check_deps);
        for tool in ["gitleaks", "osv-scanner", "opengrep"] {
            text += &tool_version(tool, &self.job()).unwrap_or_default();
        }
        Ok(text)
    }

    /// Scans the given repositories, four at a time, and returns when all are finished or stopped.
    pub fn scan(&self, ids: &[i64], emit: &(dyn Fn(Progress) + Sync)) -> Res<()> {
        if self.running.swap(true, Ordering::SeqCst) {
            return Err("busy".into());
        }
        struct Release<'a>(&'a AtomicBool);
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let _release = Release(&self.running);
        self.cancel.store(false, Ordering::Relaxed);

        let settings = db(self.store().settings())?;
        let rules = self.rules()?;
        let base = self.base_hash(&settings)?;
        let repos: Vec<Repo> = db(self.store().repos())?.into_iter().filter(|r| ids.contains(&r.id) && !r.missing).collect();
        for r in &repos {
            emit(Progress { repo_id: r.id, status: "queued", step: None, pct: 0 });
        }
        parallel(WORKERS, repos, |repo| {
            let status = self.scan_one(&repo, &rules, &settings, &base, emit);
            let pct = if status == "done" { 100 } else { 0 };
            emit(Progress { repo_id: repo.id, status, step: None, pct });
        });
        Ok(())
    }

    fn scan_one(&self, repo: &Repo, rules: &Rules, settings: &Settings, base: &str, emit: &(dyn Fn(Progress) + Sync)) -> &'static str {
        if self.cancel.load(Ordering::Relaxed) {
            return "cancelled";
        }
        let path = Path::new(&repo.path);
        let known = self.store().step_ms(repo.id).unwrap_or_default();
        let expected = if known.is_empty() { first_guess(repo) } else { known };

        let shown = std::cell::Cell::new(None);
        let current = std::cell::Cell::new((Step::Secrets, Instant::now()));
        let finished = std::cell::RefCell::new(Vec::new());
        let tick = || {
            let (step, since) = current.get();
            let pct = percent(&expected, &finished.borrow(), Some((step, since.elapsed().as_millis() as u64)));
            if shown.get() != Some((step, pct)) {
                shown.set(Some((step, pct)));
                emit(Progress { repo_id: repo.id, status: "scanning", step: Some(step), pct });
            }
        };
        let job = || Job { cancel: &self.cancel, timeout: STEP_LIMIT, tick: &tick };
        tick();

        // Taken before the scan: a change made while it runs is caught next time.
        let state = state_hash(path, repo.is_git, base, &job());
        let files = list_files(path, repo.is_git, &job());
        let head = match git_raw(path, &["rev-parse", "--short", "-q", "--verify", "HEAD"], None, &job()) {
            Ok((0, out)) if repo.is_git => String::from_utf8_lossy(&out).trim().to_string(),
            _ => String::new(),
        };
        let mut o = Outcome { findings: vec![], done: vec![], errors: vec![], step_ms: HashMap::new(), head, state_hash: String::new() };
        let files = match (state, files) {
            (Ok(state), Ok(files)) => {
                o.state_hash = state;
                files
            }
            (Err(e), _) | (_, Err(e)) => {
                if self.cancel.load(Ordering::Relaxed) {
                    return "cancelled";
                }
                o.errors.push(format!("files={}", e.code()));
                return if self.store().save_scan(repo.id, &o).is_ok() { "incomplete" } else { "error" };
            }
        };
        let ctx = Ctx { repo: path, is_git: repo.is_git, files: &files, rules, job: job() };

        let mut tree = None;
        let mut local = None;
        for step in Step::ALL {
            // The first step has been running since the preparation above.
            if step != current.get().0 {
                current.set((step, Instant::now()));
            }
            tick();
            let result = match step {
                Step::Secrets => secrets::scan_secrets_tree(&ctx).map(|f| {
                    tree = Some(f);
                    vec![]
                }),
                // Tree and history are one group: only both together can say that a secret is gone.
                Step::History => secrets::scan_history(&ctx).map(|h| match tree.take() {
                    Some(t) => {
                        o.done.push(Step::Secrets);
                        secrets::merge(t, h)
                    }
                    None => h,
                }),
                Step::Internal => secrets::scan_internal(&ctx),
                Step::Gitignore => gitignore::scan(&ctx),
                Step::Config => config::scan(&ctx),
                Step::Deps if !settings.check_deps => Ok(vec![]),
                Step::Deps => deps::scan(&ctx),
                // One run of Opengrep answers both.
                Step::Code => match code::scan(&ctx) {
                    Ok(found) => {
                        local = Some(Ok(found.local));
                        Ok(found.code)
                    }
                    Err(e) => {
                        local = Some(Err(e.clone()));
                        Err(e)
                    }
                },
                Step::Local => local.take().unwrap_or(Err(Fail::BadOutput)),
            };
            if self.cancel.load(Ordering::Relaxed) {
                return "cancelled"; // the previous result stays as it was
            }
            match result {
                Ok(found) => {
                    o.findings.extend(found);
                    if !matches!(step, Step::Secrets | Step::History) {
                        o.done.push(step);
                    }
                }
                Err(e) => o.errors.push(format!("{}={}", step.as_str(), e.code())),
            }
            o.step_ms.insert(step, current.get().1.elapsed().as_millis() as u64);
            finished.borrow_mut().push(step);
        }
        // The history step failed: what the tree scan found still counts.
        o.findings.extend(tree.into_iter().flatten());
        match self.store().save_scan(repo.id, &o) {
            Ok(()) if o.errors.is_empty() => "done",
            Ok(()) => "incomplete",
            Err(_) => "error",
        }
    }
}

/// Runs `work` on every item with a few threads and keeps the order.
pub(crate) fn parallel<T: Send, R: Send>(threads: usize, items: Vec<T>, work: impl Fn(T) -> R + Sync) -> Vec<R> {
    let queue = Mutex::new(items.into_iter().enumerate().collect::<VecDeque<_>>());
    let done = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let next = queue.lock().unwrap().pop_front();
                    let Some((i, item)) = next else { break };
                    let r = work(item);
                    done.lock().unwrap().push((i, r));
                }
            });
        }
    });
    let mut done = done.into_inner().unwrap();
    done.sort_by_key(|d| d.0);
    done.into_iter().map(|d| d.1).collect()
}

/// `host/owner/name`, without any credentials the URL may carry.
fn remote(repo: &Path, job: &Job) -> String {
    let out = git(repo, &["config", "--get", "remote.origin.url"], job).unwrap_or_default();
    clean_remote(&String::from_utf8_lossy(&out))
}

fn clean_remote(url: &str) -> String {
    let url = url.trim().trim_end_matches('/').trim_end_matches(".git");
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = host.rsplit('@').next().unwrap_or(host).replace(':', "/"); // git@host:owner/name
    if path.is_empty() { host } else { format!("{host}/{path}") }
}

pub fn tool_version(name: &'static str, job: &Job) -> Result<String, Fail> {
    let mut cmd = command(find_tool(name)?);
    cmd.arg(if name == "gitleaks" { "version" } else { "--version" });
    let (_, out) = run(cmd, None, job)?;
    Ok(String::from_utf8_lossy(&out).lines().next().unwrap_or("").trim().to_string())
}

/// The path in one entry of `git status --porcelain=v2 -z`.
fn status_path(entry: &str) -> &str {
    let fields = match entry.as_bytes().first() {
        Some(b'?') => 2,
        Some(b'1') => 9,
        Some(b'2') => 10,
        Some(b'u') => 11,
        _ => 1, // a header, or the old path of a rename
    };
    entry.splitn(fields, ' ').last().unwrap_or(entry)
}

/// Changes whenever something a scan reads could have changed.
fn state_hash(repo: &Path, is_git: bool, base: &str, job: &Job) -> Result<String, Fail> {
    let mut h = blake3::Hasher::new();
    h.update(base.as_bytes());
    let mut stat = |file: &str| {
        h.update(file.as_bytes());
        if let Ok(m) = std::fs::metadata(repo.join(file)) {
            let ms = m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
            h.update(&m.len().to_le_bytes());
            h.update(&ms.to_le_bytes());
        }
    };
    if !is_git {
        list_files(repo, false, job)?.iter().for_each(|f| stat(f));
        return Ok(h.finalize().to_hex().to_string());
    }
    // Includes the commit and branch of HEAD.
    let status = git(repo, &["status", "--porcelain=v2", "--branch", "-z", "--untracked-files=all"], job)?;
    // Status alone stays the same when a modified file is modified again, so add size and time.
    split_nul(&status).iter().for_each(|e| stat(status_path(e)));
    h.update(&status);
    h.update(&git(repo, &["for-each-ref", "--format=%(objectname) %(refname)"], job)?);
    Ok(h.finalize().to_hex().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_never_reaches_100_or_goes_back() {
        let expected = HashMap::from(Step::ALL.map(|s| (s, 1000)));
        let mut last = 0;
        let mut finished = vec![];
        for step in Step::ALL {
            for ms in [0, 500, 1000, 60_000] {
                let p = percent(&expected, &finished, Some((step, ms)));
                assert!(p >= last && p < 100, "{p} after {last}");
                last = p;
            }
            finished.push(step);
        }
        assert_eq!(percent(&expected, &finished, None), 99);
    }

    #[test]
    fn status_paths() {
        assert_eq!(status_path("? a b.txt"), "a b.txt");
        assert_eq!(status_path("1 .M N... 100644 100644 100644 aa bb my file.txt"), "my file.txt");
        assert_eq!(status_path("2 R. N... 100644 100644 100644 aa bb R100 new name"), "new name");
    }

    #[test]
    fn remotes_lose_credentials() {
        assert_eq!(clean_remote("https://me:tok@github.com/a/b.git\n"), "github.com/a/b");
        assert_eq!(clean_remote("git@github.com:a/b.git"), "github.com/a/b");
        assert_eq!(clean_remote(""), "");
    }
}
