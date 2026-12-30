//! Problems in code, and data of this computer that code sends away. Opengrep follows the values.

use crate::hidden;
use crate::proc::{Fail, command, find_tool, run};
use crate::secrets::{Ctx, TempDir, ignored_dirs, mask_text, scan_text};
use crate::{Finding, Location, MAX_LOCATIONS, Severity, Step, local};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

/// Rule, severity, CWE, step.
const RULES: [(&str, Severity, &str, Step); 13] = [
    ("sql-injection", Severity::Medium, "CWE-89", Step::Code), // it cannot tell where the value comes from
    ("command-injection", Severity::High, "CWE-78", Step::Code),
    ("xss", Severity::High, "CWE-79", Step::Code),
    ("unsafe-html", Severity::Medium, "CWE-79", Step::Code),
    ("tls-check-off", Severity::High, "CWE-295", Step::Code),
    ("cors-open", Severity::High, "CWE-942", Step::Code),
    ("unsafe-deserialization", Severity::High, "CWE-502", Step::Code),
    ("debug-on", Severity::Medium, "CWE-489", Step::Code),
    ("private-store-sent", Severity::Critical, "CWE-497", Step::Local),
    ("local-data-sent", Severity::High, "CWE-497", Step::Local),
    ("local-data-maybe-sent", Severity::Medium, "CWE-497", Step::Local),
    ("local-path-in-response", Severity::Medium, "CWE-497", Step::Local),
    ("reads-local-data", Severity::Low, "", Step::Local),
];

const LANGUAGES: [&str; 10] = ["js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx", "py", "cs"];

pub struct Found {
    pub code: Vec<Finding>,
    pub local: Vec<Finding>,
}

/// Test code may do what production code must not. Data that leaves the computer counts there too.
fn is_test(file: &str) -> bool {
    let lower = file.to_lowercase();
    let mut parts = lower.split('/').rev();
    let name = parts.next().unwrap_or("");
    name.starts_with("test_") || [".test.", ".spec.", "_test.", "tests.cs"].iter().any(|w| name.contains(w))
        || parts.any(|d| matches!(d, "test" | "tests" | "__tests__" | "spec" | "fixtures") || d.ends_with(".tests"))
}

struct Hit {
    rule: usize,
    file: String,
    line: u32,
    code: String,
    decoded: bool,
}

/// `root` must hold all `targets`.
fn opengrep(ctx: &Ctx, root: &Path, targets: &[PathBuf], skip: &[String], across: bool) -> Result<Value, Fail> {
    let mut cmd = command(find_tool("opengrep")?);
    cmd.current_dir(root)
        .args(["scan", "--json", "--quiet", "-j", "4", "--no-rewrite-rule-ids", "--max-target-bytes=5000000", "--timeout=10"])
        // The repository does not decide what is looked at: no `nosem` comments, no ignore file, and
        // not Opengrep's own list either, which leaves out tests and `vendor`.
        .args(["--disable-nosem", "--no-git-ignore", "--x-ignore-semgrepignore-files", "--project-root"])
        .arg(root)
        .arg("--config")
        .arg(ctx.rules.path("code.yml"));
    if across {
        cmd.arg("--enable-interfile");
    }
    for id in ctx.rules.read("code.yml")?.lines().filter_map(|l| l.trim().strip_prefix("- id: ")) {
        let id = id.split(' ').next().unwrap_or("");
        if id.ends_with("-files") != across {
            cmd.arg(format!("--exclude-rule={id}"));
        }
    }
    // Only saves time: results are filtered by file afterwards. Windows limits the length of the line.
    let mut room = 16_000;
    for dir in skip {
        if dir.contains(['*', '?', '[', '\\', '!', '#']) || dir.len() + 14 > room {
            continue;
        }
        room -= dir.len() + 14;
        cmd.arg(format!("--exclude={}{dir}", if ctx.is_git { "/" } else { "" }));
    }
    cmd.args(targets);
    let (code, out) = run(cmd, None, &ctx.job)?;
    if !matches!(code, 0 | 1 | 3) {
        return Err(Fail::Exit(code));
    }
    serde_json::from_slice(&out).map_err(|_| Fail::BadOutput)
}

/// The code mentions a place where keys or passwords are kept.
fn names_a_store(ctx: &Ctx, file: &str) -> bool {
    LANGUAGES.contains(&hidden::extension(file).as_str())
        && std::fs::read_to_string(ctx.repo.join(file)).is_ok_and(|t| {
            let t = t.to_lowercase();
            local::STORES.iter().chain(&[".ssh", "id_rsa", "id_ed25519"]).any(|s| t.contains(s))
        })
}

/// Files that Opengrep could not read in full.
fn unread(report: &Value) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for e in report["errors"].as_array().into_iter().flatten() {
        let kind = e["type"].as_str().or_else(|| e["type"][0].as_str()).unwrap_or("");
        if ["PartialParsing", "Syntax error", "ParseError", "Lexical error", "Timeout", "Out of memory", "Fatal error"].iter().any(|k| kind.contains(k)) {
            let listed = e["type"][1].as_array().into_iter().flatten().filter_map(|p| p["path"].as_str());
            out.extend(e["path"].as_str().into_iter().chain(listed).map(|p| p.replace('\\', "/")));
        }
    }
    out
}

pub fn scan(ctx: &Ctx) -> Result<Found, Fail> {
    let mut hidden = hidden::scan(ctx)?;
    let (mut code, mut local) = (Vec::new(), local::scan(ctx));

    // Decoded code is checked like the rest. Only a masked copy touches the disk, for as long as Opengrep runs.
    let temp = TempDir::new(ctx.rules)?;
    let mut from: HashMap<String, (String, u32)> = HashMap::new();
    for (i, h) in hidden.iter_mut().enumerate().filter(|(_, h)| !h.text.is_empty()) {
        // gitleaks reads simple base64 itself: what it saw in the file is not reported twice.
        let raw = std::fs::read(ctx.repo.join(&h.file)).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
        let known: BTreeSet<String> = scan_text(ctx, &raw)?.into_iter().map(|f| f.fingerprint).collect();
        for mut f in scan_text(ctx, &h.text)?.into_iter().filter(|f| !known.contains(&f.fingerprint)) {
            f.step = Step::Local;
            f.evidence = format!("[decoded] {}", f.evidence);
            f.fingerprint = format!("decoded|{}|{}", h.file, f.fingerprint);
            f.locations = vec![Location { file: h.file.clone(), line: h.line, commit: String::new() }];
            local.push(f);
        }
        let ext = hidden::extension(&h.file);
        let masked = match mask_text(ctx.rules, &h.text, &ctx.job) {
            Err(Fail::BadOutput) => {
                h.readable = false; // it holds a secret that cannot be taken out: a person must look
                continue;
            }
            other => other?,
        };
        if matches!(ext.as_str(), "ps1" | "psm1" | "bat" | "cmd" | "sh" | "vbs") {
            local.extend(local::script(&masked).into_iter().map(|(rule, sev, _)| {
                Finding::at(rule, Step::Local, sev, "CWE-497", &format!("decoded|{}", h.file), "[decoded]".into(), vec![(h.file.clone(), h.line)])
            }));
        } else {
            let name = format!("{i}.{ext}");
            temp.write(&name, &masked)?;
            from.insert(name, (h.file.clone(), h.line));
        }
    }
    local.extend(hidden.iter().map(hidden::finding));

    let mut targets = vec![ctx.repo.to_path_buf()];
    // Opengrep leaves these out of a folder, but reads them when they are named.
    targets.extend(ctx.files.iter().filter(|f| f.ends_with(".min.js")).take(50).map(|f| ctx.repo.join(f)));
    let skip = ignored_dirs(ctx)?;
    let report = opengrep(ctx, ctx.repo, &targets, &skip, false)?;
    let decoded = if from.is_empty() { Value::Null } else { opengrep(ctx, &temp.0, std::slice::from_ref(&temp.0), &[], false)? };
    // Following values from file to file is slow, and only matters where something of the computer is read.
    let reads = report["results"].as_array().into_iter().flatten().any(|r| r["check_id"].as_str().is_some_and(|i| i.starts_with("reads-local-data")));
    let across = if reads || ctx.files.iter().any(|f| names_a_store(ctx, f)) { opengrep(ctx, ctx.repo, &targets, &skip, true)? } else { Value::Null };

    let slashes = |p: &Path| p.to_string_lossy().replace('\\', "/").trim_end_matches('/').to_string() + "/";
    let (root, extra) = (slashes(ctx.repo), slashes(&temp.0));
    // Path in the report -> file of the repository, and whether it was decoded
    let file_of = |path: &str| -> Option<(String, Option<u32>)> {
        let path = path.replace('\\', "/");
        if let Some(h) = path.strip_prefix(&extra).and_then(|n| from.get(n)) {
            return Some((h.0.clone(), Some(h.1)));
        }
        let rel = path.strip_prefix(&root).unwrap_or(&path).to_string();
        ctx.files.binary_search(&rel).is_ok().then_some((rel, None))
    };

    let mut hits: Vec<Hit> = Vec::new();
    for r in report["results"].as_array().ok_or(Fail::BadOutput)?.iter().chain([&decoded, &across].into_iter().filter_map(|r| r["results"].as_array()).flatten()) {
        let id = r["check_id"].as_str().unwrap_or("").split('.').next().unwrap_or("");
        let Some(rule) = RULES.iter().position(|x| x.0 == id) else { continue };
        let Some((file, decoded)) = r["path"].as_str().and_then(file_of) else { continue };
        // Test frameworks pass everything through one object, so across files every request looks like local data.
        let guess = r["check_id"].as_str().is_some_and(|i| i.starts_with("local-data-sent") && i.ends_with("-files"));
        if (RULES[rule].3 == Step::Code || guess) && is_test(&file) {
            continue;
        }
        let line = decoded.unwrap_or(r["start"]["line"].as_u64().unwrap_or(0) as u32);
        let code = r["extra"]["lines"].as_str().unwrap_or("").split_whitespace().collect::<Vec<_>>().join(" ");
        // Two rules look for the same thing in two ways.
        if !hits.iter().any(|h| h.rule == rule && h.file == file && h.line == line) {
            hits.push(Hit { rule, file, line, code, decoded: decoded.is_some() });
        }
    }
    // Sent keys are also sent local data: the worse one is enough.
    let worse: BTreeSet<(String, u32)> = hits.iter().filter(|h| RULES[h.rule].0 == "private-store-sent").map(|h| (h.file.clone(), h.line)).collect();
    hits.retain(|h| RULES[h.rule].0 != "local-data-sent" || !worse.contains(&(h.file.clone(), h.line)));

    // The code goes into the database, so it is masked first, as whole lines. A line that is too long is not shown.
    let shown: Vec<&str> = hits.iter().map(|h| if h.code.len() > 2000 { "" } else { h.code.as_str() }).collect();
    let masked = if hits.is_empty() { String::new() } else { mask_text(ctx.rules, &shown.join("\n"), &ctx.job).unwrap_or_default() };
    let lines: Vec<&str> = masked.split('\n').collect();
    let mut merged: BTreeMap<String, Finding> = BTreeMap::new();
    for (i, h) in hits.iter().enumerate() {
        let (rule, severity, cwe, step) = RULES[h.rule];
        let text = if lines.len() == hits.len() { lines[i] } else { "" };
        let mut evidence: String = text.chars().take(200).collect();
        if evidence.is_empty() {
            evidence = format!("line {}", h.line);
        }
        if h.decoded {
            evidence = format!("[decoded] {evidence}");
        }
        // Reading alone is normal: one line for the whole repository.
        let one = rule == "reads-local-data";
        let key = if one { String::new() } else { format!("{}|{}", h.file, ctx.rules.fingerprint(&h.code)) };
        let new = Finding::at(rule, step, severity, cwe, &key, if one { String::new() } else { evidence }, vec![(h.file.clone(), h.line)]);
        match merged.get_mut(&new.fingerprint) {
            Some(f) => {
                f.count += 1;
                if f.locations.len() < MAX_LOCATIONS {
                    f.locations.extend(new.locations);
                }
            }
            None => drop(merged.insert(new.fingerprint.clone(), new)),
        }
    }
    for mut f in merged.into_values() {
        if f.rule == "reads-local-data" {
            f.evidence = format!("places: {}", f.count);
        }
        if f.step == Step::Code { code.push(f) } else { local.push(f) }
    }

    // Broken files, and files that were left out: too large, for example.
    let seen: BTreeSet<String> = report["paths"]["scanned"].as_array().into_iter().flatten().filter_map(|p| file_of(p.as_str()?)).map(|f| f.0).collect();
    let mut missed: BTreeSet<String> = unread(&report).iter().filter_map(|p| file_of(p)).filter(|f| f.1.is_none()).map(|f| f.0).collect();
    missed.extend(ctx.files.iter().filter(|f| LANGUAGES.contains(&hidden::extension(f).as_str()) && !seen.contains(*f)).cloned());
    let unread: Vec<(String, u32)> = missed.into_iter().filter(|f| !is_test(f) && std::fs::metadata(ctx.repo.join(f)).is_ok_and(|m| m.len() > 0)).map(|f| (f, 0)).collect();
    if !unread.is_empty() {
        code.push(Finding::at("code-not-checked", Step::Code, Severity::Low, "", "", format!("files: {}", unread.len()), unread));
    }
    Ok(Found { code, local })
}

#[cfg(test)]
mod tests {
    use super::is_test;

    #[test]
    fn test_files() {
        for t in ["tests/a.py", "src/a.test.ts", "pkg/test_x.py", "src/App.Tests/A.cs", "a/__tests__/b.js"] {
            assert!(is_test(t), "{t}");
        }
        for t in ["src/latest/a.py", "src/contest.js", "attest.cs", "src/testimonials.tsx"] {
            assert!(!is_test(t), "{t}");
        }
    }
}
