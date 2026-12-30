//! Known vulnerabilities in dependencies (osv-scanner), missing lockfiles, and dependencies nobody can check.
//! osv-scanner sends package names and versions to OSV.dev, never code.

use crate::proc::{Fail, command, find_tool, run};
use crate::secrets::{Ctx, TempDir};
use crate::{Finding, Location, MAX_LOCATIONS, Severity, Step};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;

const LOCKFILES: [&str; 19] = [
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock",
    "requirements.txt", "Cargo.lock", "go.mod", "packages.lock.json", "packages.config", "composer.lock", "Gemfile.lock",
    "pom.xml", "gradle.lockfile", "buildscript-gradle.lockfile", "verification-metadata.xml",
];

/// Manifest -> lockfiles that would pin it.
const MANIFESTS: [(&str, &[&str]); 3] = [
    ("package.json", &["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "npm-shrinkwrap.json"]),
    ("pyproject.toml", &["uv.lock", "poetry.lock", "pdm.lock", "requirements.txt"]),
    ("Cargo.toml", &["Cargo.lock"]),
];

fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

fn missing_locks(ctx: &Ctx) -> Vec<Finding> {
    let mut out = Vec::new();
    for file in ctx.files {
        let (dir, name) = split(file);
        let Some((_, locks)) = MANIFESTS.iter().find(|(m, _)| *m == name) else { continue };
        let text = std::fs::read_to_string(ctx.repo.join(file)).unwrap_or_default();
        if !text.to_lowercase().contains("dependencies") {
            continue;
        }
        // A workspace keeps one lockfile in a parent folder.
        let locked = std::iter::successors(Some(dir), |d| (!d.is_empty()).then(|| split(d).0)).any(|d| {
            locks.iter().any(|l| ctx.files.binary_search(&if d.is_empty() { l.to_string() } else { format!("{d}/{l}") }).is_ok())
        });
        if !locked {
            out.push(Finding::at("lockfile-missing", Step::Deps, Severity::Low, "", file, name.into(), vec![(file.clone(), 0)]));
        }
    }
    out
}

fn not_checked(file: &str, evidence: String) -> Finding {
    Finding::at("dependencies-not-checked", Step::Deps, Severity::Medium, "", file, evidence, vec![(file.into(), 0)])
}

/// Declared dependencies in a form that no tool here can read. Silence would look like "no problems".
fn unreadable(ctx: &Ctx) -> Vec<Finding> {
    let beside = |dir: &str, name: &str| ctx.files.binary_search(&if dir.is_empty() { name.into() } else { format!("{dir}/{name}") }).is_ok();
    let above = |dir: &str, names: &[&str]| {
        std::iter::successors(Some(dir), |d| (!d.is_empty()).then(|| split(d).0)).any(|d| names.iter().any(|n| beside(d, n)))
    };
    let mut out = Vec::new();
    for file in ctx.files {
        let (dir, name) = split(file);
        let blind = match name {
            "build.gradle" | "build.gradle.kts" => {
                !above(dir, &["gradle.lockfile", "gradle/verification-metadata.xml"])
                    && std::fs::read_to_string(ctx.repo.join(file)).unwrap_or_default().lines().any(|l| l.trim_start().starts_with("dependencies"))
            }
            "bun.lockb" => !LOCKFILES[..4].iter().any(|l| beside(dir, l)),
            _ => false,
        };
        if blind {
            out.push(not_checked(file, name.into()));
        }
    }
    out
}

/// Every `<name ...>` element with its content. Enough for project files, which are flat.
// ponytail: text search, not an XML parser; conditions (`Condition="..."`) are ignored, so all variants count.
fn elements<'a>(xml: &'a str, name: &str) -> Vec<&'a str> {
    let (open, close) = (format!("<{name}"), format!("</{name}>"));
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find(&open) {
        rest = &rest[i + open.len()..];
        if !rest.starts_with(|c: char| c.is_whitespace()) {
            continue; // a longer name
        }
        let Some(head) = rest.find('>') else { break };
        let end = if rest[..head].ends_with('/') { head } else { rest.find(&close).unwrap_or(head) };
        out.push(&rest[..end]);
        rest = &rest[end..];
    }
    out
}

/// An attribute, or a child element of the same name.
fn value<'a>(element: &'a str, name: &str) -> Option<&'a str> {
    let head = element.split('>').next().unwrap_or("");
    for quote in ['"', '\''] {
        if let Some((_, v)) = head.split_once(&format!(" {name}={quote}")) {
            return v.split(quote).next();
        }
    }
    element.split_once(&format!("<{name}>"))?.1.split('<').next().map(str::trim)
}

fn without_comments(xml: &str) -> String {
    let mut parts = xml.split("<!--");
    let first = parts.next().unwrap_or("").to_string();
    first + &parts.map(|p| p.split_once("-->").map_or("", |(_, after)| after)).collect::<String>()
}

/// `1.2.3` or `[1.2.3]`. A range or a variable is not a version.
fn exact(version: &str) -> Option<&str> {
    let v = version.trim().trim_start_matches('[').trim_end_matches(']');
    (v.starts_with(|c: char| c.is_ascii_digit()) && v.chars().all(|c| c.is_ascii_alphanumeric() || ".-+".contains(c))).then_some(v)
}

fn package_name(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

type Packages = BTreeSet<(String, String)>;
/// Name and version -> project files.
type UsedBy = BTreeMap<(String, String), Vec<String>>;

/// Packages of one .NET project, and the names whose version is unknown.
/// The restored list has the indirect packages too. It is ignored by Git, so a fresh clone has only the direct ones.
fn dotnet_packages(project: &str, central: &str, restored: Option<&Value>) -> (Packages, Vec<String>) {
    let mut found: Packages = restored
        .and_then(|r| r["libraries"].as_object())
        .into_iter()
        .flatten()
        .filter(|(_, v)| v["type"].as_str() == Some("package"))
        .filter_map(|(k, _)| k.split_once('/'))
        .filter(|(n, v)| package_name(n) && exact(v).is_some())
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect();
    let known: BTreeSet<String> = found.iter().map(|(n, _)| n.to_lowercase()).collect();
    let (project, central) = (without_comments(project), without_comments(central));
    let pinned: HashMap<String, &str> = elements(&central, "PackageVersion")
        .into_iter()
        .filter_map(|e| Some((value(e, "Include")?.to_lowercase(), value(e, "Version")?)))
        .collect();
    let mut unknown = Vec::new();
    for e in elements(&project, "PackageReference") {
        let Some(name) = value(e, "Include").filter(|n| package_name(n)) else { continue };
        if known.contains(&name.to_lowercase()) {
            continue;
        }
        let version = value(e, "VersionOverride").or_else(|| value(e, "Version")).or_else(|| pinned.get(&name.to_lowercase()).copied());
        match version.and_then(exact) {
            Some(v) => drop(found.insert((name.into(), v.into()))),
            None => unknown.push(name.to_string()),
        }
    }
    (found, unknown)
}

/// Writes the packages of every .NET project as `packages.config`, a format osv-scanner reads. Running
/// `dotnet` instead would run the build code of the repository.
fn dotnet(ctx: &Ctx, out: &mut Vec<Finding>) -> Result<Option<(TempDir, PathBuf, UsedBy)>, Fail> {
    let mut used = UsedBy::new();
    let read = |file: &str| std::fs::read_to_string(ctx.repo.join(file)).unwrap_or_default();
    for file in ctx.files {
        let (dir, name) = split(file);
        let is_project = [".csproj", ".fsproj", ".vbproj"].iter().any(|e| name.ends_with(e));
        if !is_project && name != "Directory.Build.props" {
            continue;
        }
        let near = |other: &str| {
            std::iter::successors(Some(dir), |d| (!d.is_empty()).then(|| split(d).0))
                .map(|d| if d.is_empty() { other.to_string() } else { format!("{d}/{other}") })
                .find(|f| ctx.files.binary_search(f).is_ok())
        };
        if is_project && ctx.files.binary_search(&if dir.is_empty() { "packages.lock.json".into() } else { format!("{dir}/packages.lock.json") }).is_ok() {
            continue; // osv-scanner reads that one itself
        }
        let restored = std::fs::read(ctx.repo.join(dir).join("obj/project.assets.json")).ok().filter(|_| is_project);
        let restored: Option<Value> = restored.and_then(|b| serde_json::from_slice(&b).ok());
        let central = near("Directory.Packages.props").map(|f| read(&f)).unwrap_or_default();
        let (packages, unknown) = dotnet_packages(&read(file), &central, restored.as_ref());
        for p in packages {
            used.entry(p).or_default().push(file.clone());
        }
        if !unknown.is_empty() {
            out.push(not_checked(file, unknown.into_iter().take(10).collect::<Vec<_>>().join(", ")));
        }
    }
    if used.is_empty() {
        return Ok(None);
    }
    let rows: String = used.keys().map(|(n, v)| format!("<package id=\"{n}\" version=\"{v}\" />\n")).collect();
    let temp = TempDir::new(ctx.rules)?;
    let list = temp.write("packages.config", &format!("<?xml version=\"1.0\"?>\n<packages>\n{rows}</packages>\n"))?;
    Ok(Some((temp, list, used)))
}

fn severity(ids: &[&str], cvss: &str) -> Severity {
    if ids.iter().any(|i| i.starts_with("MAL-")) {
        return Severity::Critical; // the package itself is malware
    }
    match cvss.parse::<f32>() {
        Ok(s) if s >= 9.0 => Severity::High,
        Ok(s) if s < 7.0 => Severity::Low,
        _ => Severity::Medium,
    }
}

fn parse(report: &Value, repo: &str) -> Option<Vec<Finding>> {
    let mut out = Vec::new();
    for result in report.get("results")?.as_array()? {
        let path = result["source"]["path"].as_str()?.replace('\\', "/");
        let file = path.strip_prefix(repo).unwrap_or(&path).trim_start_matches('/').to_string();
        for pkg in result["packages"].as_array()? {
            let (name, version) = (pkg["package"]["name"].as_str()?, pkg["package"]["version"].as_str().unwrap_or("?"));
            let vulns = pkg["vulnerabilities"].as_array().map(Vec::as_slice).unwrap_or_default();
            if vulns.is_empty() {
                continue;
            }
            let ids: Vec<&str> = vulns.iter().filter_map(|v| v["id"].as_str()).collect();
            let worst = pkg["groups"].as_array().into_iter().flatten().filter_map(|g| g["max_severity"].as_str()).max_by(|a, b| {
                let n = |s: &str| s.parse::<f32>().unwrap_or(0.0);
                n(a).total_cmp(&n(b))
            });
            let fixed: BTreeSet<&str> = vulns
                .iter()
                .flat_map(|v| v["affected"].as_array().into_iter().flatten())
                .filter(|a| a["package"]["name"].as_str() == Some(name))
                .flat_map(|a| a["ranges"].as_array().into_iter().flatten())
                .filter(|r| r["type"].as_str() != Some("GIT"))
                .flat_map(|r| r["events"].as_array().into_iter().flatten())
                .filter_map(|e| e["fixed"].as_str())
                .collect();
            let list = |items: Vec<&str>| {
                let more = items.len().saturating_sub(5);
                items[..items.len() - more].join(", ") + &if more > 0 { format!(" (+{more})") } else { String::new() }
            };
            let mut evidence = format!("{name} {version}: {}", list(ids.clone()));
            if !fixed.is_empty() {
                evidence += &format!("; fixed in {}", list(fixed.into_iter().collect()));
            }
            let mut f = Finding::at(
                "vulnerable-dependency",
                Step::Deps,
                severity(&ids, worst.unwrap_or("")),
                "CWE-1395",
                &format!("{file}|{name}|{version}"),
                evidence,
                vec![(file.clone(), 0)],
            );
            f.title = vulns.iter().find_map(|v| v["summary"].as_str()).unwrap_or("").chars().take(160).collect();
            out.push(f);
        }
    }
    Some(out)
}

pub fn scan(ctx: &Ctx) -> Result<Vec<Finding>, Fail> {
    let mut out = missing_locks(ctx);
    out.extend(unreadable(ctx));
    let net = dotnet(ctx, &mut out)?;
    let mut locks: Vec<String> = ctx.files.iter().filter(|f| LOCKFILES.contains(&split(f).1) && ctx.repo.join(f).is_file()).cloned().collect();
    locks.extend(net.iter().map(|(_, list, _)| list.to_string_lossy().into_owned()));
    // In chunks, because Windows limits the length of a command line.
    for chunk in locks.chunks(100) {
        let mut cmd = command(find_tool("osv-scanner")?);
        cmd.current_dir(ctx.repo).args(["scan", "source", "--format=json", "--verbosity=error", "--no-resolve", "--allow-no-lockfiles"]);
        for l in chunk {
            cmd.arg("-L").arg(l);
        }
        // 0: nothing found, 1: vulnerabilities found
        let (code, json) = run(cmd, None, &ctx.job)?;
        if !matches!(code, 0 | 1) {
            return Err(Fail::Exit(code));
        }
        let report = serde_json::from_slice(&json).map_err(|_| Fail::BadOutput)?;
        out.extend(parse(&report, &ctx.repo.to_string_lossy().replace('\\', "/")).ok_or(Fail::BadOutput)?);
    }
    // The temporary list stands for the project files. One package in ten projects is one thing to fix.
    if let Some((_, list, used)) = &net {
        let list = list.to_string_lossy().replace('\\', "/");
        for f in out.iter_mut().filter(|f| f.locations.first().is_some_and(|l| l.file == list)) {
            let package = f.evidence.split(": ").next().and_then(|p| p.rsplit_once(' ')).map(|(n, v)| (n.to_string(), v.to_string()));
            let projects = package.as_ref().and_then(|p| used.get(p)).cloned().unwrap_or_default();
            f.fingerprint = format!("{}|dotnet|{package:?}", f.rule);
            f.count = projects.len().max(1) as u32;
            f.locations = projects.into_iter().take(MAX_LOCATIONS).map(|file| Location { file, line: 0, commit: String::new() }).collect();
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotnet_project_files() {
        let project = r#"<Project><!-- <PackageReference Include="Old" Version="1.0.0" /> --><ItemGroup>
            <PackageReference Include="A.B" Version="1.2.3" />
            <PackageReference Include='C'><Version>[2.0.0]</Version></PackageReference>
            <PackageReference Include="Central" />
            <PackageReference Include="Range" Version="3.*" />
            <PackageReference Include="Prop" Version="$(V)" />
            <PackageReferenceX Include="No" Version="1.0.0" /></ItemGroup></Project>"#;
        let central = r#"<PackageVersion Include="central" Version="4.5.6" />"#;
        let show = |(p, u): (Packages, Vec<String>)| (p.into_iter().map(|(n, v)| format!("{n} {v}")).collect::<Vec<_>>(), u);
        assert_eq!(show(dotnet_packages(project, central, None)), (vec!["A.B 1.2.3".into(), "C 2.0.0".into(), "Central 4.5.6".into()], vec!["Range".into(), "Prop".into()]));
        let restored = serde_json::json!({"libraries": {"Range/3.4.0": {"type": "package"}, "Deep/1.0.0": {"type": "package"}, "Own/1.0.0": {"type": "project"}}});
        let (found, unknown) = show(dotnet_packages(project, central, Some(&restored)));
        assert_eq!(found, ["A.B 1.2.3", "C 2.0.0", "Central 4.5.6", "Deep 1.0.0", "Range 3.4.0"]);
        assert_eq!(unknown, ["Prop"]);
    }

    #[test]
    fn severities() {
        assert_eq!(severity(&["GHSA-1"], "9.8"), Severity::High);
        assert_eq!(severity(&["GHSA-1"], "7.0"), Severity::Medium);
        assert_eq!(severity(&["GHSA-1"], "5.3"), Severity::Low);
        assert_eq!(severity(&["GHSA-1"], ""), Severity::Medium); // unknown is not harmless
        assert_eq!(severity(&["MAL-2026-1"], ""), Severity::Critical);
    }
}
