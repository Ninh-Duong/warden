//! SQLite storage. Everything written here is already masked.

use crate::discover::Found;
use crate::{Finding, Location, Severity, Step, is_safe, score};
use rusqlite::{Connection, OptionalExtension, Result, params};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS repos (
  id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, is_git INTEGER NOT NULL, remote TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1, -- not used since 0.3
  present INTEGER NOT NULL DEFAULT 1, state_hash TEXT);
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY, repo_id INTEGER NOT NULL REFERENCES repos(id), version TEXT, score INTEGER,
  errors TEXT NOT NULL, step_ms TEXT NOT NULL, head TEXT NOT NULL,
  finished_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')));
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY, repo_id INTEGER NOT NULL REFERENCES repos(id), fingerprint TEXT NOT NULL,
  rule TEXT NOT NULL, step TEXT NOT NULL, severity TEXT NOT NULL, cwe TEXT NOT NULL, title TEXT NOT NULL,
  evidence TEXT NOT NULL, in_tree INTEGER NOT NULL, count INTEGER NOT NULL, locations TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open', reason TEXT NOT NULL DEFAULT '',
  first_scan INTEGER NOT NULL, last_scan INTEGER NOT NULL, fixed_scan INTEGER, UNIQUE (repo_id, fingerprint));
CREATE TABLE IF NOT EXISTS ai_notes (
  id INTEGER PRIMARY KEY, repo_id INTEGER NOT NULL REFERENCES repos(id), finding_id INTEGER, provider TEXT NOT NULL,
  verdict TEXT NOT NULL, title TEXT NOT NULL, reason TEXT NOT NULL, fix TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')));
";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub language: String,
    pub keywords: Vec<String>,
    pub check_deps: bool,
    /// Consent for Claude; Antigravity has its own, because the text goes to another company.
    pub ai_consent: bool,
    pub agy_consent: bool,
    /// claude | antigravity | "" for none
    pub agent: String,
    /// Model per agent; nothing means the agent's own default.
    pub ai_models: HashMap<String, String>,
    /// Last choice of "Include AI Agent".
    pub scan_with_ai: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            language: "en".into(),
            keywords: vec![],
            check_deps: true,
            ai_consent: false,
            agy_consent: false,
            agent: "claude".into(),
            ai_models: HashMap::new(),
            scan_with_ai: false,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Badge {
    /// safe | attention | incomplete | never
    pub state: &'static str,
    /// Version of the last complete scan.
    pub version: Option<String>,
    pub score: Option<u32>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Repo {
    pub id: i64,
    pub path: String,
    pub is_git: bool,
    pub remote: String,
    /// The folder is not on the disk now. Its results are still shown.
    pub missing: bool,
    #[serde(skip)]
    pub state_hash: Option<String>,
    pub badge: Badge,
    /// Open findings: critical, high, medium, low.
    pub open: [u32; 4],
    pub scanned_at: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct StoredFinding {
    pub id: i64,
    pub rule: String,
    pub step: String,
    pub severity: Severity,
    pub cwe: String,
    pub title: String,
    pub evidence: String,
    pub in_tree: bool,
    pub count: u32,
    pub locations: Vec<Location>,
    pub status: String,
    pub reason: String,
    pub is_new: bool,
    pub just_fixed: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScanInfo {
    pub version: Option<String>,
    pub score: Option<u32>,
    /// `step=code` for each step that did not finish.
    pub errors: Vec<String>,
    pub head: String,
    pub finished_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AiNote {
    pub finding_id: Option<i64>,
    pub provider: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub created_at: String,
    pub verdict: String,
    pub title: String,
    pub reason: String,
    pub fix: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Detail {
    pub repo: Repo,
    /// Newest first.
    pub scans: Vec<ScanInfo>,
    pub findings: Vec<StoredFinding>,
    pub ai_notes: Vec<AiNote>,
}

/// What one scan produced.
pub struct Outcome {
    pub findings: Vec<Finding>,
    /// Steps that finished. Only their old findings may turn into "fixed".
    pub done: Vec<Step>,
    pub errors: Vec<String>,
    pub step_ms: HashMap<Step, u64>,
    pub head: String,
    pub state_hash: String,
}

pub struct Store(Connection);

/// Copies the data of an earlier version into `to`, once. SQLite makes the copy, because recent
/// changes are in the WAL file and not in `warden.db`. The old folder stays as it is.
pub fn move_in(from: &Path, to: &Path) -> std::result::Result<bool, Box<dyn std::error::Error>> {
    let (old, new) = (from.join("warden.db"), to.join("warden.db"));
    if new.exists() || !old.is_file() {
        return Ok(false);
    }
    let rules = to.join("rules");
    std::fs::create_dir_all(&rules)?;
    for e in std::fs::read_dir(from.join("rules")).into_iter().flatten().flatten() {
        if e.path().is_file() && e.path().extension().is_none_or(|x| x != "tmp") {
            std::fs::copy(e.path(), rules.join(e.file_name()))?;
        }
    }
    // Under another name first: a copy that broke off must not count as done.
    let part = to.join("warden.part");
    let _ = std::fs::remove_file(&part);
    Connection::open(&old)?.execute("VACUUM INTO ?", [part.to_string_lossy()])?;
    std::fs::rename(&part, &new)?;
    Ok(true)
}

fn to_json<T: Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap_or_default()
}

fn severity_of(text: &str) -> Severity {
    serde_json::from_value(text.into()).unwrap_or(Severity::High)
}

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        let db = Connection::open(path)?;
        db.execute_batch(SCHEMA)?;
        // Added in 0.2
        if db.prepare("SELECT model FROM ai_notes").is_err() {
            db.execute("ALTER TABLE ai_notes ADD COLUMN model TEXT NOT NULL DEFAULT ''", [])?;
        }
        db.execute("INSERT OR IGNORE INTO settings VALUES ('hash_key', hex(randomblob(32)))", [])?;
        Ok(Store(db))
    }

    fn setting(&self, key: &str) -> Result<Option<String>> {
        self.0.query_row("SELECT value FROM settings WHERE key = ?", [key], |r| r.get(0)).optional()
    }

    /// Per-install key, so fingerprints cannot be matched against a list of common passwords.
    pub fn hash_key(&self) -> Result<[u8; 32]> {
        Ok(*blake3::hash(self.setting("hash_key")?.unwrap_or_default().as_bytes()).as_bytes())
    }

    pub fn settings(&self) -> Result<Settings> {
        Ok(self.setting("settings")?.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default())
    }

    pub fn save_settings(&self, s: &Settings) -> Result<()> {
        self.0.execute("INSERT OR REPLACE INTO settings VALUES ('settings', ?)", [to_json(s)])?;
        Ok(())
    }

    /// Puts repositories on the list and returns their ids. One that was there before gets its results back.
    pub fn add_repos(&mut self, found: &[(Found, String)]) -> Result<Vec<i64>> {
        let tx = self.0.transaction()?;
        let mut ids = vec![];
        for (f, remote) in found {
            // Windows does not care about upper and lower case, so neither does the list.
            let path = f.path.to_string_lossy();
            let known = tx.query_row("SELECT id FROM repos WHERE path = ? COLLATE NOCASE", [&path], |r| r.get(0)).optional()?;
            ids.push(match known {
                Some(id) => {
                    tx.execute("UPDATE repos SET is_git = ?, remote = ?, present = 1 WHERE id = ?", params![f.is_git, remote, id])?;
                    id
                }
                None => {
                    tx.execute("INSERT INTO repos (path, is_git, remote) VALUES (?, ?, ?)", params![path, f.is_git, remote])?;
                    tx.last_insert_rowid()
                }
            });
        }
        tx.commit()?;
        Ok(ids)
    }

    /// Whether a path is on the list, and whether it was ever scanned.
    pub fn known(&self, path: &Path) -> Result<(bool, bool)> {
        Ok(self
            .0
            .query_row(
                "SELECT present, EXISTS (SELECT 1 FROM scans WHERE repo_id = repos.id) FROM repos WHERE path = ? COLLATE NOCASE",
                [path.to_string_lossy()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or_default())
    }

    pub fn repos(&self) -> Result<Vec<Repo>> {
        let mut q = self.0.prepare("SELECT id, path, is_git, remote, state_hash FROM repos WHERE present = 1 ORDER BY path COLLATE NOCASE")?;
        let rows = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
        rows.map(|row| {
            let (id, path, is_git, remote, state_hash): (i64, String, bool, String, Option<String>) = row?;
            let open = self.open_severities(id)?;
            let last = self.scans(id, 1)?.into_iter().next();
            let version = self
                .0
                .query_row("SELECT version FROM scans WHERE repo_id = ? AND version IS NOT NULL ORDER BY id DESC LIMIT 1", [id], |r| r.get(0))
                .optional()?;
            let (state, points) = match &last {
                None => ("never", None),
                Some(s) if s.version.is_none() => ("incomplete", None),
                Some(_) if is_safe(&open) => ("safe", Some(score(&open))),
                Some(_) => ("attention", Some(score(&open))),
            };
            let n = |s| open.iter().filter(|x| **x == s).count() as u32;
            Ok(Repo {
                id,
                missing: !Path::new(&path).is_dir(),
                path,
                is_git,
                remote,
                state_hash,
                badge: Badge { state, version, score: points },
                open: [n(Severity::Critical), n(Severity::High), n(Severity::Medium), n(Severity::Low)],
                scanned_at: last.map(|s| s.finished_at),
            })
        })
        .collect()
    }

    fn open_severities(&self, repo: i64) -> Result<Vec<Severity>> {
        let mut q = self.0.prepare("SELECT severity FROM findings WHERE repo_id = ? AND status = 'open'")?;
        q.query_map([repo], |r| Ok(severity_of(&r.get::<_, String>(0)?)))?.collect()
    }

    fn scans(&self, repo: i64, limit: u32) -> Result<Vec<ScanInfo>> {
        let mut q = self.0.prepare("SELECT version, score, errors, head, finished_at FROM scans WHERE repo_id = ? ORDER BY id DESC LIMIT ?")?;
        q.query_map(params![repo, limit], |r| {
            Ok(ScanInfo {
                version: r.get(0)?,
                score: r.get(1)?,
                errors: serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default(),
                head: r.get(3)?,
                finished_at: r.get(4)?,
            })
        })?
        .collect()
    }

    /// Step times of the last complete scan, for the progress estimate.
    pub fn step_ms(&self, repo: i64) -> Result<HashMap<Step, u64>> {
        let json: Option<String> = self
            .0
            .query_row("SELECT step_ms FROM scans WHERE repo_id = ? AND version IS NOT NULL ORDER BY id DESC LIMIT 1", [repo], |r| r.get(0))
            .optional()?;
        Ok(json.and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default())
    }

    pub fn deps_are_stale(&self, repo: i64) -> Result<bool> {
        self.0.query_row(
            "SELECT NOT EXISTS (SELECT 1 FROM scans WHERE repo_id = ? AND version IS NOT NULL AND julianday('now') - julianday(finished_at) < 7)",
            [repo],
            |r| r.get(0),
        )
    }

    pub fn save_scan(&mut self, repo: i64, o: &Outcome) -> Result<()> {
        let complete = o.errors.is_empty();
        let tx = self.0.transaction()?;
        let version: Option<String> = if complete {
            let day: String = tx.query_row("SELECT strftime('v%Y.%m.%d', 'now', 'localtime')", [], |r| r.get(0))?;
            let n: u32 = tx.query_row(
                "SELECT count(*) FROM scans WHERE repo_id = ?1 AND (version = ?2 OR version LIKE ?2 || '.%')",
                params![repo, day],
                |r| r.get(0),
            )?;
            Some(if n == 0 { day } else { format!("{day}.{}", n + 1) })
        } else {
            None
        };
        tx.execute(
            "INSERT INTO scans (repo_id, version, errors, step_ms, head) VALUES (?, ?, ?, ?, ?)",
            params![repo, version, to_json(&o.errors), to_json(&o.step_ms), o.head],
        )?;
        let scan = tx.last_insert_rowid();
        for f in &o.findings {
            tx.execute(
                "INSERT INTO findings (repo_id, fingerprint, rule, step, severity, cwe, title, evidence, in_tree, count, locations, first_scan, last_scan)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)
                 ON CONFLICT (repo_id, fingerprint) DO UPDATE SET
                   rule = ?3, severity = ?5, cwe = ?6, title = ?7, evidence = ?8, in_tree = ?9, count = ?10, locations = ?11, last_scan = ?12,
                   first_scan = CASE status WHEN 'fixed' THEN ?12 ELSE first_scan END,
                   status = CASE status WHEN 'fixed' THEN 'open' ELSE status END, fixed_scan = NULL",
                params![
                    repo, f.fingerprint, f.rule, f.step.as_str(), to_json(&f.severity).trim_matches('"'), f.cwe, f.title, f.evidence,
                    f.in_tree, f.count, to_json(&f.locations), scan
                ],
            )?;
        }
        for step in &o.done {
            tx.execute(
                "UPDATE findings SET status = 'fixed', fixed_scan = ?1 WHERE repo_id = ?2 AND step = ?3 AND last_scan < ?1 AND status != 'fixed'",
                params![scan, repo, step.as_str()],
            )?;
        }
        if complete {
            tx.execute("UPDATE repos SET state_hash = ? WHERE id = ?", params![o.state_hash, repo])?;
        }
        tx.commit()?;
        if complete {
            let points = score(&self.open_severities(repo)?);
            self.0.execute("UPDATE scans SET score = ? WHERE id = ?", params![points, scan])?;
        }
        Ok(())
    }

    pub fn detail(&self, id: i64) -> Result<Detail> {
        let repo = self.repos()?.into_iter().find(|r| r.id == id).ok_or(rusqlite::Error::QueryReturnedNoRows)?;
        let last: i64 = self.0.query_row("SELECT coalesce(max(id), 0) FROM scans WHERE repo_id = ?", [id], |r| r.get(0))?;
        let mut q = self.0.prepare(
            "SELECT id, rule, step, severity, cwe, title, evidence, in_tree, count, locations, status, reason, first_scan, fixed_scan
             FROM findings WHERE repo_id = ? ORDER BY id",
        )?;
        let mut findings: Vec<StoredFinding> = q
            .query_map([id], |r| {
                Ok(StoredFinding {
                    id: r.get(0)?,
                    rule: r.get(1)?,
                    step: r.get(2)?,
                    severity: severity_of(&r.get::<_, String>(3)?),
                    cwe: r.get(4)?,
                    title: r.get(5)?,
                    evidence: r.get(6)?,
                    in_tree: r.get(7)?,
                    count: r.get(8)?,
                    locations: serde_json::from_str(&r.get::<_, String>(9)?).unwrap_or_default(),
                    status: r.get(10)?,
                    reason: r.get(11)?,
                    is_new: r.get::<_, i64>(12)? == last,
                    just_fixed: r.get::<_, Option<i64>>(13)? == Some(last),
                })
            })?
            .collect::<Result<_>>()?;
        findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
        let mut q = self.0.prepare("SELECT finding_id, provider, verdict, title, reason, fix, model, created_at FROM ai_notes WHERE repo_id = ? ORDER BY id")?;
        let ai_notes = q
            .query_map([id], |r| {
                Ok(AiNote { finding_id: r.get(0)?, provider: r.get(1)?, verdict: r.get(2)?, title: r.get(3)?, reason: r.get(4)?, fix: r.get(5)?, model: r.get(6)?, created_at: r.get(7)? })
            })?
            .collect::<Result<_>>()?;
        Ok(Detail { repo, scans: self.scans(id, 20)?, findings, ai_notes })
    }

    /// `open`, `ignored` (needs a reason) or `rotated` (secrets only). "Fixed" is only for a scan to say.
    pub fn set_status(&mut self, ids: &[i64], status: &str, reason: &str) -> std::result::Result<(), String> {
        let reason = reason.trim();
        if !matches!(status, "open" | "ignored" | "rotated") || (status == "ignored" && reason.is_empty()) {
            return Err("bad-status".into());
        }
        let mut save = || -> Result<()> {
            let tx = self.0.transaction()?;
            for id in ids {
                tx.execute(
                    "UPDATE findings SET status = ?1, reason = ?2 WHERE id = ?3 AND status != 'fixed' AND (?1 != 'rotated' OR step = 'secrets')",
                    params![status, reason, id],
                )?;
            }
            tx.commit()
        };
        save().map_err(|_| "database".into())
    }

    /// Takes repositories off the list, or puts them back. Their results are kept either way.
    pub fn set_listed(&self, ids: &[i64], listed: bool) -> Result<()> {
        for id in ids {
            self.0.execute("UPDATE repos SET present = ? WHERE id = ?", params![listed, id])?;
        }
        Ok(())
    }

    /// Replaces the notes of a repository. Touches nothing the scan engine wrote.
    pub fn save_ai_notes(&mut self, repo: i64, notes: &[AiNote]) -> Result<()> {
        let tx = self.0.transaction()?;
        tx.execute("DELETE FROM ai_notes WHERE repo_id = ?", [repo])?;
        for n in notes {
            tx.execute(
                "INSERT INTO ai_notes (repo_id, finding_id, provider, model, verdict, title, reason, fix) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                params![repo, n.finding_id, n.provider, n.model, n.verdict, n.title, n.reason, n.fix],
            )?;
        }
        tx.commit()
    }
}
