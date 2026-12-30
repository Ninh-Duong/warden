//! Secrets and internal information, both found by gitleaks.
//!
//! This is the only module that sees raw secrets. `RawHit` is private and never leaves it.

use crate::discover::SKIP_DIRS;
use crate::proc::{Fail, Job, command, find_tool, git, run, split_nul};
use crate::{Finding, Location, MAX_LOCATIONS, Severity, Step};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

const MAX_MB: u64 = 5;

const DEFAULTS: [(&str, &str); 4] = [
    ("secrets.toml", include_str!("../../../rules/secrets.toml")),
    ("internal.toml", include_str!("../../../rules/internal.toml")),
    ("gitignore.json", include_str!("../../../rules/gitignore.json")),
    ("code.yml", include_str!("../../../rules/code.yml")),
];

pub struct Rules {
    dir: PathBuf,
    key: [u8; 32],
    keywords: Vec<String>,
}

pub struct Ctx<'a> {
    pub repo: &'a Path,
    pub is_git: bool,
    pub files: &'a [String],
    pub rules: &'a Rules,
    pub job: Job<'a>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawHit {
    #[serde(rename = "RuleID")]
    rule_id: String,
    description: String,
    start_line: u32,
    #[serde(rename = "Match")]
    matched: String,
    secret: String,
    file: String,
    commit: String,
}

impl Rules {
    /// Uses the rule files in `dir`. A file the user edited is kept; an untouched one follows the app.
    pub fn load(dir: &Path, key: [u8; 32], keywords: Vec<String>) -> std::io::Result<Rules> {
        std::fs::create_dir_all(dir)?;
        for (name, text) in DEFAULTS {
            let file = dir.join(name);
            let mark = dir.join(format!("{name}.default"));
            let hash = |b: &[u8]| blake3::hash(b).to_hex().to_string();
            let edited = std::fs::read(&file).is_ok_and(|now| std::fs::read_to_string(&mark).unwrap_or_default() != hash(&now));
            if !edited {
                std::fs::write(&file, text)?;
                std::fs::write(&mark, hash(text.as_bytes()))?;
            }
        }
        let keywords = keywords.into_iter().map(|k| k.trim().to_string()).filter(|k| !k.is_empty()).collect();
        Ok(Rules { dir: dir.into(), key, keywords })
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub fn read(&self, name: &str) -> Result<String, Fail> {
        std::fs::read_to_string(self.dir.join(name)).map_err(|_| Fail::Io)
    }

    /// Changes whenever a rule or keyword does, so that every repository is scanned again.
    pub fn hash(&self) -> String {
        let mut h = blake3::Hasher::new();
        for (name, _) in DEFAULTS {
            h.update(self.read(name).unwrap_or_default().as_bytes());
        }
        h.update(self.keywords.join("\n").as_bytes());
        h.finalize().to_hex().to_string()
    }

    pub fn fingerprint(&self, value: &str) -> String {
        blake3::keyed_hash(&self.key, value.as_bytes()).to_hex()[..32].to_string()
    }

    fn internal_config(&self) -> Result<String, Fail> {
        let mut text = self.read("internal.toml")?;
        if !self.keywords.is_empty() {
            let any = self.keywords.iter().map(|k| escape(k)).collect::<Vec<_>>().join("|");
            let regex = serde_json::to_string(&format!("(?i)({any})")).map_err(|_| Fail::Io)?;
            text += &format!("\n[[rules]]\nid = \"internal-keyword\"\ndescription = \"Your keyword.\"\nregex = {regex}\nsecretGroup = 1\n");
        }
        Ok(text)
    }
}

fn escape(text: &str) -> String {
    text.chars().flat_map(|c| (c.is_ascii_punctuation()).then_some('\\').into_iter().chain([c])).collect()
}

fn temp_name(rules: &Rules) -> PathBuf {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    rules.dir.join(format!("run-{}-{}.tmp", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)))
}

/// A folder for the input of one tool call, gone when the value is dropped. Never put a raw secret in it.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(rules: &Rules) -> Result<Self, Fail> {
        let dir = temp_name(rules);
        std::fs::create_dir_all(&dir).map_err(|_| Fail::Io)?;
        Ok(TempDir(dir))
    }

    /// `name` may contain folders.
    pub fn write(&self, name: &str, text: &str) -> Result<PathBuf, Fail> {
        let file = self.0.join(name);
        std::fs::create_dir_all(file.parent().ok_or(Fail::Io)?).map_err(|_| Fail::Io)?;
        std::fs::write(&file, text).map_err(|_| Fail::Io)?;
        Ok(file)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A config file that lives as long as one gitleaks call. It holds rules and paths, never secrets.
struct TempConfig(PathBuf);

impl TempConfig {
    fn new(rules: &Rules, text: &str) -> Result<Self, Fail> {
        let file = temp_name(rules);
        std::fs::write(&file, text).map_err(|_| Fail::Io)?;
        Ok(TempConfig(file))
    }
}

impl Drop for TempConfig {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn gitleaks(mode: &str, target: Option<&Path>, config: &Path, stdin: Option<&[u8]>, job: &Job) -> Result<Vec<RawHit>, Fail> {
    let mut cmd = command(find_tool("gitleaks")?);
    cmd.arg(mode);
    if let Some(t) = target {
        cmd.arg(t);
    }
    if mode == "dir" {
        cmd.arg(format!("--max-target-megabytes={MAX_MB}"));
    }
    // The repository does not decide what is reported: `gitleaks:allow` comments do not count.
    cmd.args(["--ignore-gitleaks-allow", "--no-banner", "--log-level=error", "--exit-code=0", "--report-format=json", "--report-path=-", "--config"]);
    cmd.arg(config);
    let (code, out) = run(cmd, stdin, job)?;
    if code != 0 {
        return Err(Fail::Exit(code));
    }
    serde_json::from_slice::<Option<Vec<RawHit>>>(&out).map(Option::unwrap_or_default).map_err(|_| Fail::BadOutput)
}

/// Media and compiled files: large, and no scanner can read them.
const BINARY: &str = r"(?i)\.(?:png|jpe?g|gif|webp|bmp|ico|psd|mp[34]|m4a|wav|ogg|flac|mov|avi|mkv|webm|ttf|otf|woff2?|pdf|zip|7z|gz|rar|exe|dll|pyd|so|dylib|pdb|lib|onnx|safetensors|pt|npy|npz)$";

/// Folders without project files: ignored by Git, or build output by name when there is no Git.
pub(crate) fn ignored_dirs(ctx: &Ctx) -> Result<Vec<String>, Fail> {
    if !ctx.is_git {
        return Ok(SKIP_DIRS.map(String::from).into());
    }
    let out = git(ctx.repo, &["ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory"], &ctx.job)?;
    Ok(split_nul(&out).into_iter().filter_map(|d| d.strip_suffix('/').map(String::from)).take(500).collect())
}

/// Keeps gitleaks out of ignored folders and binary files. Results are filtered by file afterwards; this only saves time.
fn skip_ignored(ctx: &Ctx) -> Result<String, Fail> {
    let dirs = ignored_dirs(ctx)?;
    let sep = r"[\\/]";
    let slashes = |p: &str| p.split(['/', '\\']).map(escape).collect::<Vec<_>>().join(sep);
    let root = slashes(&ctx.repo.to_string_lossy());
    let folders = if ctx.is_git && dirs.is_empty() {
        None
    } else if ctx.is_git {
        Some(format!("(?i)^{root}{sep}(?:{})(?:{sep}|$)", dirs.iter().map(|d| slashes(d)).collect::<Vec<_>>().join("|")))
    } else {
        Some(format!("(?i)^{root}{sep}(?:.*{sep})?(?:{})(?:{sep}|$)", dirs.iter().map(|d| escape(d)).collect::<Vec<_>>().join("|")))
    };
    let paths: Vec<String> = folders.into_iter().chain([BINARY.to_string()]).collect();
    let paths = serde_json::to_string(&paths).map_err(|_| Fail::Io)?;
    Ok(format!("\n[[allowlists]]\ndescription = \"Ignored folders and binary files\"\npaths = {paths}\n"))
}

fn scan_tree(ctx: &Ctx, config: String) -> Result<Vec<RawHit>, Fail> {
    let config = TempConfig::new(ctx.rules, &(config + &skip_ignored(ctx)?))?;
    let mut hits = gitleaks("dir", Some(ctx.repo), &config.0, None, &ctx.job)?;
    let known: HashSet<&str> = ctx.files.iter().map(String::as_str).collect();
    let root = ctx.repo.to_string_lossy().replace('\\', "/");
    let root = root.trim_end_matches('/');
    hits.retain_mut(|h| {
        let file = h.file.replace('\\', "/");
        match file.get(root.len() + 1..) {
            Some(rel) if known.contains(rel) => {
                h.file = rel.to_string();
                true
            }
            _ => false, // ignored by Git, so not exposed
        }
    });
    Ok(hits)
}

fn severity(rule: &str, in_tree: bool) -> Severity {
    match rule {
        // Rules that match on shape or entropy only: worth a look, often a false alarm.
        "generic-api-key" | "jwt" | "jwt-base64" | "curl-auth-header" | "curl-auth-user" | "kubernetes-secret-yaml" | "warden-url-credentials" => Severity::Medium,
        "warden-connection-string" => Severity::High,
        "config-password" => if in_tree { Severity::High } else { Severity::Medium },
        _ if in_tree => Severity::Critical,
        _ => Severity::High,
    }
}

/// Shows what matched with every secret of the same scan taken out.
fn masked(hit: &RawHit, all: &[&str]) -> String {
    let mark = format!("[REDACTED {}, {} chars]", hit.rule_id, hit.secret.chars().count());
    if hit.secret.is_empty() || !hit.matched.contains(&hit.secret) {
        return mark; // for example a secret gitleaks decoded from base64
    }
    let mut text = hit.matched.replace(&hit.secret, &mark);
    for other in all {
        if *other != hit.secret && !mark.contains(other) {
            text = text.replace(other, "[REDACTED]");
        }
    }
    text.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(200).collect()
}

/// One finding per distinct value, with all its places.
fn group(hits: &[RawHit], rules: &Rules, make: impl Fn(&RawHit, String) -> Finding) -> Vec<Finding> {
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut out: Vec<Finding> = Vec::new();
    for hit in hits {
        let fp = rules.fingerprint(&hit.secret);
        let place = Location { file: hit.file.clone(), line: hit.start_line, commit: hit.commit.clone() };
        let i = *index.entry(fp.clone()).or_insert_with(|| {
            out.push(make(hit, fp));
            out.len() - 1
        });
        let f = &mut out[i];
        f.count += 1;
        if f.locations.len() < MAX_LOCATIONS && !f.locations.contains(&place) {
            f.locations.push(place);
        }
    }
    out
}

pub fn scan_secrets_tree(ctx: &Ctx) -> Result<Vec<Finding>, Fail> {
    let hits = scan_tree(ctx, ctx.rules.read("secrets.toml")?)?;
    Ok(secret_findings(hits, ctx.rules, true))
}

pub fn scan_history(ctx: &Ctx) -> Result<Vec<Finding>, Fail> {
    if !ctx.is_git || git(ctx.repo, &["rev-list", "--all", "--max-count=1"], &ctx.job)?.is_empty() {
        return Ok(Vec::new());
    }
    let config = TempConfig::new(ctx.rules, &ctx.rules.read("secrets.toml")?)?;
    let hits = gitleaks("git", Some(ctx.repo), &config.0, None, &ctx.job)?;
    let mut found = secret_findings(hits, ctx.rules, false);
    // The tree scan skips big files, so it cannot say that a secret in one is gone.
    for f in &mut found {
        if f.locations.iter().any(|l| ctx.files.binary_search(&l.file).is_ok() && std::fs::metadata(ctx.repo.join(&l.file)).is_ok_and(|m| m.len() > MAX_MB * 1_000_000)) {
            f.in_tree = true;
            f.severity = severity(&f.rule, true);
        }
    }
    Ok(found)
}

fn secret_findings(mut hits: Vec<RawHit>, rules: &Rules, in_tree: bool) -> Vec<Finding> {
    // One value can match two rules: the more serious one names the finding. gitleaks has no fixed order.
    hits.sort_by(|a, b| {
        let key = |h: &RawHit| (std::cmp::Reverse(severity(&h.rule_id, in_tree)), h.rule_id == "config-password", h.rule_id.clone(), h.file.clone(), h.start_line);
        key(a).cmp(&key(b))
    });
    let all: Vec<&str> = hits.iter().map(|h| h.secret.as_str()).filter(|s| s.len() >= 6).collect::<HashSet<_>>().into_iter().collect();
    group(&hits, rules, |hit, fp| Finding {
        rule: hit.rule_id.clone(),
        step: Step::Secrets,
        severity: severity(&hit.rule_id, in_tree),
        cwe: if hit.rule_id == "config-password" { "CWE-260" } else { "CWE-798" }.into(),
        title: hit.description.clone(),
        evidence: masked(hit, &all),
        in_tree,
        count: 0,
        locations: Vec::new(),
        fingerprint: format!("secret|{fp}"),
    })
}

/// A secret found in both places is one finding: still in the code, with its commits listed too.
pub fn merge(tree: Vec<Finding>, history: Vec<Finding>) -> Vec<Finding> {
    let mut out = tree;
    let index: HashMap<String, usize> = out.iter().enumerate().map(|(i, f)| (f.fingerprint.clone(), i)).collect();
    for h in history {
        match index.get(&h.fingerprint) {
            Some(&i) => {
                out[i].count += h.count;
                let room = MAX_LOCATIONS.saturating_sub(out[i].locations.len());
                out[i].locations.extend(h.locations.into_iter().take(room));
            }
            None => out.push(h),
        }
    }
    out
}

/// Secrets and internal information in a text that is not a file, such as decoded code.
pub(crate) fn scan_text(ctx: &Ctx, text: &str) -> Result<Vec<Finding>, Fail> {
    let find = |config: String| {
        let config = TempConfig::new(ctx.rules, &config)?;
        gitleaks("stdin", None, &config.0, Some(text.as_bytes()), &ctx.job)
    };
    let mut out = secret_findings(find(ctx.rules.read("secrets.toml")?)?, ctx.rules, true);
    out.extend(internal_findings(find(ctx.rules.internal_config()?)?, ctx.rules));
    Ok(out)
}

pub fn scan_internal(ctx: &Ctx) -> Result<Vec<Finding>, Fail> {
    Ok(internal_findings(scan_tree(ctx, ctx.rules.internal_config()?)?, ctx.rules))
}

fn internal_findings(hits: Vec<RawHit>, rules: &Rules) -> Vec<Finding> {
    group(&hits, rules, |hit, fp| Finding {
        rule: hit.rule_id.clone(),
        step: Step::Internal,
        severity: if hit.rule_id == "internal-keyword" { Severity::Medium } else { Severity::Low },
        cwe: "CWE-538".into(),
        title: hit.description.clone(),
        evidence: if hit.rule_id == "internal-private-ip" { &hit.secret } else { hit.matched.trim() }.chars().take(200).collect(),
        in_tree: true,
        count: 0,
        locations: Vec::new(),
        fingerprint: format!("{}|{fp}", hit.rule_id),
    })
}

/// For text that leaves the machine: any value given to a secret-looking name, however simple it is.
/// Code that only looks a value up (`os.environ[...]`) stays readable.
const NAMED_VALUES: &str = r#"
[[rules]]
id = "named-value"
description = "Value of a secret-looking name."
regex = '''(?i)(?:passw(?:or)?d|passphrase|pwd|secret|token|api[_\-]?key|credentials?|private[_\-]?key|access[_\-]?key)[\w.\-]*["'\]]*(?:\s*(?:=>|:=|[:=])\s*|[ \t]+)["'`]?([^\s"'`,;]{3,})'''
secretGroup = 1
[[rules.allowlists]]
regexes = ['''^(?:os\.|process\.|env[.\[(]|getenv|config[.\[(]|settings[.\[(]|self\.|this\.|\$\{|\$\(|\$[A-Z_]+$|%[A-Z_]+%$|None|null|true|false|undefined|str(?:ing)?\b|=|\{|\(|\[REDACTED)''']
"#;

/// Takes secrets and internal information out of `text`, then checks the result. Line numbers stay
/// the same. Fails when something is still found, so the caller must not use the text.
/// Pass whole files: part of a private key is not recognized as one.
pub fn mask_text(rules: &Rules, text: &str, job: &Job) -> Result<String, Fail> {
    let secrets = TempConfig::new(rules, &rules.read("secrets.toml")?)?;
    let internal = TempConfig::new(rules, &(rules.internal_config()? + NAMED_VALUES))?;
    let mut hits = gitleaks("stdin", None, &secrets.0, Some(text.as_bytes()), job)?;
    hits.extend(gitleaks("stdin", None, &internal.0, Some(text.as_bytes()), job)?);
    hits.sort_by_key(|h| std::cmp::Reverse(h.secret.len())); // longest first: one may contain another
    let mut clean = text.to_string();
    for h in hits.iter().filter(|h| !h.secret.is_empty()) {
        let lines = "\n".repeat(h.secret.matches('\n').count());
        clean = clean.replace(&h.secret, &format!("[REDACTED {}]{lines}", h.rule_id));
    }
    let found = |text: &str| Ok(!gitleaks("stdin", None, &secrets.0, Some(text.as_bytes()), job)?.is_empty());
    if !found(&clean)? {
        return Ok(clean);
    }
    // What is left is encoded: gitleaks reads base64 and hex, and replacing the plain secret does not reach it.
    let clean = without_long_words(&clean);
    if found(&clean)? { Err(Fail::BadOutput) } else { Ok(clean) }
}

/// Takes what identifies this computer out of a text: absolute paths, the user name and the computer name.
pub fn mask_computer(text: &str) -> String {
    let mut out = mask_paths(text);
    for (key, mark) in [("USERNAME", "[user]"), ("COMPUTERNAME", "[computer]")] {
        if let Some(name) = std::env::var(key).ok().filter(|n| n.chars().count() >= 3) {
            out = replace_word(&out, &name, mark);
        }
    }
    out
}

fn replace_word(text: &str, word: &str, mark: &str) -> String {
    let (lower, word) = (text.to_ascii_lowercase(), word.to_ascii_lowercase()); // ASCII only, so positions stay the same
    let letter = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
    let (mut out, mut last) = (String::with_capacity(text.len()), 0);
    for (i, _) in lower.match_indices(&word) {
        let end = i + word.len();
        if !letter(lower[..i].chars().next_back()) && !letter(lower[end..].chars().next()) {
            out.push_str(&text[last..i]);
            out.push_str(mark);
            last = end;
        }
    }
    out + &text[last..]
}

fn mask_paths(text: &str) -> String {
    let stop = |c: char| c.is_whitespace() || "\"'`<>|*?;,()".contains(c);
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(':') {
        let before = rest[..i].char_indices().next_back();
        let alone = |at: usize| !rest[..at].chars().next_back().or(out.chars().next_back()).is_some_and(char::is_alphanumeric);
        let after = &rest[i + 1..];
        let slash = after.starts_with('\\') || after.starts_with('/') && !after.starts_with("//");
        let Some((at, _)) = before.filter(|(at, c)| c.is_ascii_alphabetic() && slash && alone(*at)) else {
            out.push_str(&rest[..=i]);
            rest = after;
            continue;
        };
        let mut end = after.find(stop).unwrap_or(after.len());
        // A folder name may hold a space: go on while another backslash follows.
        while let Some(more) = after[end..].strip_prefix(' ') {
            let len = more.find(stop).unwrap_or(more.len());
            if !more[..len].contains('\\') {
                break;
            }
            end += 1 + len;
        }
        out.push_str(&rest[..at]);
        out.push_str("[path]");
        rest = &after[end..];
    }
    out + rest
}

fn without_long_words(text: &str) -> String {
    let encoded = |c: char| c.is_ascii_alphanumeric() || "+/=_-%\\".contains(c);
    let mut out = String::with_capacity(text.len());
    let mut word = String::new();
    for c in text.chars().chain(['\n']) {
        if encoded(c) {
            word.push(c);
            continue;
        }
        out.push_str(if word.len() >= 24 { "[REDACTED encoded]" } else { &word });
        word.clear();
        out.push(c);
    }
    out.pop();
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn paths_and_names_are_taken_out() {
        let text = "a D:\\\\work\\\\x.txt b 'C:\\Program Files\\My App\\a.exe' c:/tmp/x https://a.b/c key: value d";
        assert_eq!(super::mask_paths(text), "a [path] b '[path]' [path] https://a.b/c key: value d");
        assert_eq!(super::replace_word("Alex alex-pc Alexs", "alex", "[user]"), "[user] [user]-pc Alexs");
    }
}
