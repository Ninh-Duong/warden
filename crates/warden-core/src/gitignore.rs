//! `.gitignore` in both directions, and sensitive files that are in Git already.
//! Git itself decides what is ignored; nothing here parses `.gitignore`.

use crate::proc::{Fail, git, git_raw, split_nul};
use crate::secrets::Ctx;
use crate::{Finding, Severity, Step};
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Config {
    stacks: Vec<Stack>,
    sensitive: Sensitive,
    sample_words: Vec<String>,
    important_files: Vec<String>,
    important_dirs: Vec<String>,
}

#[derive(Deserialize)]
struct Stack {
    markers: Vec<String>,
    /// Sample path that should be ignored -> pattern to add when it is not.
    expect: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Sensitive {
    high: Vec<String>,
    medium: Vec<String>,
    low: Vec<String>,
}

/// `name`, `*.ext` or `prefix*`, without case.
fn matches(pattern: &str, name: &str) -> bool {
    let (p, n) = (pattern.to_lowercase(), name.to_lowercase());
    match p.split_once('*') {
        Some((pre, post)) => n.len() > pre.len() + post.len() && n.starts_with(pre) && n.ends_with(post),
        None => p == n,
    }
}

fn name_of(path: &str) -> &str {
    path.trim_end_matches('/').rsplit('/').next().unwrap_or(path)
}

pub fn scan(ctx: &Ctx) -> Result<Vec<Finding>, Fail> {
    let config: Config = serde_json::from_str(&ctx.rules.read("gitignore.json")?).map_err(|_| Fail::BadOutput)?;
    let find = |rule: &str, sev, cwe, key: &str, evidence, places| Finding::at(rule, Step::Gitignore, sev, cwe, key, evidence, places);
    let mut out = Vec::new();

    let tracked = if ctx.is_git { split_nul(&git(ctx.repo, &["ls-files", "-z"], &ctx.job)?) } else { ctx.files.to_vec() };
    let sensitivity = |file: &str| {
        let name = name_of(file);
        let words: Vec<String> = name.to_lowercase().split(['.', '-', '_']).map(String::from).collect();
        if config.sample_words.iter().any(|w| words.contains(w)) {
            return None;
        }
        let hit = |list: &[String]| list.iter().any(|p| matches(p, name));
        [(&config.sensitive.high, Severity::High), (&config.sensitive.medium, Severity::Medium), (&config.sensitive.low, Severity::Low)]
            .into_iter()
            .find(|(list, _)| hit(list))
            .map(|(_, s)| s)
    };
    for file in &tracked {
        let Some(sev) = sensitivity(file) else { continue };
        let name = name_of(file);
        let rule = if ctx.is_git { "sensitive-file-tracked" } else { "sensitive-file-present" };
        out.push(find(rule, sev, "CWE-538", file, name.to_string(), vec![(file.clone(), 0)]));
    }
    if !ctx.is_git {
        return Ok(out);
    }

    // Deleted files stay in the history, also when their content does not look like a key.
    let specs: Vec<String> = config.sensitive.high.iter().chain(&config.sensitive.medium).map(|p| format!(":(glob,icase)**/{p}")).collect();
    let mut args = vec!["log", "--all", "--no-renames", "--diff-filter=A", "--format=%x01%H", "--name-only", "--"];
    args.extend(specs.iter().map(String::as_str));
    let log = String::from_utf8_lossy(&git(ctx.repo, &args, &ctx.job)?).into_owned();
    let mut gone: BTreeMap<&str, &str> = BTreeMap::new();
    let mut commit = "";
    for line in log.lines().filter(|l| !l.is_empty()) {
        match line.strip_prefix('\u{1}') {
            Some(c) => commit = c,
            None => drop(gone.insert(line, commit)), // the first commit wins: the log runs backwards
        }
    }
    let now: std::collections::HashSet<&str> = tracked.iter().map(String::as_str).collect();
    for (file, commit) in gone.into_iter().filter(|(f, _)| !now.contains(f)) {
        let sev = match sensitivity(file) {
            Some(Severity::High) => Severity::Medium,
            Some(Severity::Medium) => Severity::Low,
            _ => continue,
        };
        let mut f = find("sensitive-file-in-history", sev, "CWE-538", file, name_of(file).to_string(), vec![(file.to_string(), 0)]);
        f.in_tree = false;
        f.locations[0].commit = commit.into();
        out.push(f);
    }

    // Tracked although a rule ignores it: usually .gitignore came after the commit.
    let both = split_nul(&git(ctx.repo, &["ls-files", "-z", "--cached", "--ignored", "--exclude-standard"], &ctx.job)?);
    if !both.is_empty() {
        let places: Vec<_> = both.iter().map(|f| (f.clone(), 0)).collect();
        out.push(find("tracked-but-ignored", Severity::Low, "CWE-538", "", format!("{} files", both.len()), places));
    }

    let has = |marker: &str| ctx.files.iter().any(|f| if marker.starts_with('.') { f.ends_with(marker) } else { name_of(f) == marker });
    let expect: BTreeMap<&str, &str> = config
        .stacks
        .iter()
        .filter(|s| s.markers.is_empty() || s.markers.iter().any(|m| has(m)))
        .flat_map(|s| s.expect.iter().map(|(a, b)| (a.as_str(), b.as_str())))
        .collect();
    let input = expect.keys().copied().collect::<Vec<_>>().join("\0");
    // The user's global ignore file does not protect anyone else who clones the repository.
    let args = ["-c", "core.excludesFile=", "check-ignore", "--no-index", "--stdin", "-z"];
    let ignored = match git_raw(ctx.repo, &args, Some(input.as_bytes()), &ctx.job)? {
        (0 | 1, bytes) => split_nul(&bytes),
        (code, _) => return Err(Fail::Exit(code)),
    };
    let missing: Vec<&str> = expect.iter().filter(|(sample, _)| !ignored.iter().any(|i| i == *sample)).map(|(_, p)| *p).collect();
    if !missing.is_empty() {
        out.push(find("gitignore-missing", Severity::Low, "CWE-538", "", missing.join("  "), vec![(".gitignore".into(), 0)]));
    }

    // The other direction: something the project needs is ignored, so a clone would lack it.
    let hidden = split_nul(&git(ctx.repo, &["ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory"], &ctx.job)?);
    let lost: Vec<_> = hidden
        .into_iter()
        .filter(|p| {
            let in_output = p.split('/').rev().skip(1).any(|d| crate::discover::SKIP_DIRS.contains(&d));
            let list = if p.ends_with('/') { &config.important_dirs } else { &config.important_files };
            !in_output && list.iter().any(|i| matches(i, name_of(p)))
        })
        .map(|p| (p, 0))
        .collect();
    if !lost.is_empty() {
        let names = lost.iter().take(5).map(|(p, _)| p.as_str()).collect::<Vec<_>>().join("  ");
        out.push(find("important-file-ignored", Severity::Low, "", "", names, lost));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::matches;

    #[test]
    fn patterns() {
        assert!(matches("*.PFX", "a.pfx"));
        assert!(matches(".env.*", ".env.local"));
        assert!(!matches(".env.*", ".env"));
        assert!(!matches("*.key", ".key"));
        assert!(matches("id_rsa", "id_rsa"));
    }
}
