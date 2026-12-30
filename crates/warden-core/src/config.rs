//! Docker and CI: Dockerfile, Compose, GitHub Actions and other pipelines.
// ponytail: reads lines, not a YAML or Dockerfile syntax tree; use real parsers if odd formatting causes misses.

use crate::proc::Fail;
use crate::secrets::Ctx;
use crate::{Finding, Severity, Step};

type Hit = (&'static str, Severity, &'static str, u32, String);

const DOWNLOADS: [&str; 6] = ["curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod"];
const SHELLS: [&str; 9] = ["sh", "bash", "zsh", "ash", "python", "python3", "node", "iex", "invoke-expression"];

/// A download that is run without looking at it: `curl ... | sh`, `bash <(curl ...)`, `iex (irm ...)`.
/// Returns a text without the address, which may carry a token.
pub(crate) fn runs_download(line: &str) -> Option<String> {
    let lower = line.to_lowercase();
    let word = |w: &str| w.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-').rsplit(['/', '\\']).next().unwrap_or("").trim_end_matches(".exe").to_string();
    let words: Vec<String> = lower.split_whitespace().map(word).collect();
    let tool = DOWNLOADS.iter().find(|d| words.iter().any(|w| w == *d))?;
    let mut parts = lower.split('|').skip_while(|p| !DOWNLOADS.iter().any(|d| p.split_whitespace().any(|w| word(w) == *d))).skip(1);
    let piped = parts.find_map(|p| {
        let first = p.split_whitespace().map(word).find(|w| !matches!(w.as_str(), "" | "sudo" | "env" | "-e"))?;
        SHELLS.iter().find(|s| **s == first)
    });
    if let Some(shell) = piped {
        return Some(format!("{tool} … | {shell}"));
    }
    let wrapped = ["<(curl", "<(wget", "\"$(curl", "\"$(wget", "iex (", "iex(", "iex \"", "iex $("].iter().any(|w| lower.contains(w));
    (wrapped && SHELLS.iter().any(|s| words.iter().any(|w| w == s) || lower.contains("iex"))).then(|| format!("run {tool} …"))
}

/// An image without a version, or with `latest`, can change at any build.
fn floating(image: &str) -> bool {
    let image = image.trim().trim_matches(['"', '\'']);
    let last = image.rsplit('/').next().unwrap_or(image);
    !image.is_empty() && !image.contains(['$', '{', '@']) && image != "scratch" && last.split_once(':').is_none_or(|(_, tag)| tag == "latest")
}

/// Joins lines that end with a backslash. Each result keeps the number of its first line.
fn joined(text: &str) -> Vec<(u32, String)> {
    let mut out: Vec<(u32, String)> = Vec::new();
    let mut open = false;
    for (i, line) in text.lines().enumerate() {
        let comment = line.trim_start().starts_with('#');
        if open && comment {
            continue; // Docker allows comments between the lines
        }
        let part = line.trim_end();
        let (part, more) = part.strip_suffix('\\').map_or((part, false), |p| (p, true));
        match out.last_mut() {
            Some((_, l)) if open => l.push_str(&format!(" {}", part.trim_start())),
            _ => out.push((i as u32 + 1, part.to_string())),
        }
        open = more && !comment;
    }
    out
}

/// The hits, and whether the whole folder is copied into the image.
fn dockerfile(text: &str) -> (Vec<Hit>, bool) {
    let mut out: Vec<Hit> = Vec::new();
    let mut user = None;
    let mut from = 0;
    let mut copies_all = false;
    let mut stages: Vec<String> = Vec::new();
    for (n, line) in joined(text) {
        let (word, rest) = line.trim().split_once(char::is_whitespace).unwrap_or(("", ""));
        let rest = rest.trim();
        match word.to_uppercase().as_str() {
            "FROM" => {
                (user, from) = (None, n);
                let words: Vec<&str> = rest.split_whitespace().filter(|w| !w.starts_with("--")).collect();
                let image = words.first().copied().unwrap_or("");
                if floating(image) && !stages.contains(&image.to_lowercase()) {
                    out.push(("image-unpinned", Severity::Low, "", n, image.to_string()));
                }
                stages.extend(words.get(2).map(|s| s.to_lowercase()));
            }
            "USER" => user = Some(rest.to_string()),
            "COPY" | "ADD" => copies_all |= rest.split_whitespace().find(|w| !w.starts_with("--")).is_some_and(|s| matches!(s, "." | "./")),
            "RUN" => out.extend(runs_download(rest).map(|e| ("remote-script", Severity::Medium, "CWE-494", n, e))),
            kind @ ("ENV" | "ARG") => {
                // `ENV A=1 B=2`, `ARG A=1` or the old `ENV A value`
                let pairs: Vec<(&str, &str)> = if rest.contains('=') {
                    rest.split_whitespace().filter_map(|p| p.split_once('=')).collect()
                } else {
                    rest.split_once(char::is_whitespace).into_iter().collect()
                };
                for (name, value) in pairs {
                    let value = value.trim().trim_matches(['"', '\'']);
                    let upper = name.to_uppercase();
                    let secret = ["PASSWORD", "PASSWD", "SECRET", "TOKEN", "API_KEY", "APIKEY", "PRIVATE_KEY"].iter().any(|k| upper.contains(k));
                    let path = value.starts_with('/') || upper.ends_with("_FILE");
                    if secret && !path && !value.is_empty() && !value.starts_with('$') {
                        out.push(("docker-secret-env", Severity::High, "CWE-798", n, format!("{kind} {name}=[REDACTED]")));
                    }
                }
            }
            _ => {}
        }
    }
    let root = user.as_deref().is_none_or(|u| matches!(u.split(':').next(), Some("root" | "0")));
    if from > 0 && root {
        out.push(("docker-root", Severity::Low, "CWE-250", from, user.map_or("no USER".into(), |u| format!("USER {u}"))));
    }
    (out, copies_all)
}

/// What a `.dockerignore` leaves out of `.env` and `.git`.
fn dockerignore_gaps(text: &str) -> Vec<&'static str> {
    let lines: Vec<&str> = text.lines().map(|l| l.trim().trim_start_matches("**/").trim_start_matches('/').trim_end_matches('/')).collect();
    let covered = |names: &[&str]| lines.iter().any(|l| names.contains(l) || matches!(*l, "*" | "**" | ".*"));
    [(".env", &[".env", ".env*", "*.env"][..]), (".git", &[".git", ".git*"][..])].into_iter().filter(|(_, n)| !covered(n)).map(|(name, _)| name).collect()
}

const DATABASE_PORTS: [&str; 9] = ["1433", "1521", "3306", "5432", "5984", "6379", "9200", "11211", "27017"];

/// The container port of a published port that listens on every address: `5432:5432`, `0.0.0.0:5432:5432`.
// ponytail: the short form only; add `target:`/`published:` when a real file uses it for a database.
fn open_database_port(item: &str) -> Option<&'static str> {
    let mut text = String::new();
    let mut depth = 0;
    for c in item.trim().trim_matches(['"', '\'']).chars() {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ if depth == 0 => text.push(c),
            _ => {}
        }
    }
    let parts: Vec<&str> = text.split('/').next()?.split(':').collect();
    let host = if parts.len() >= 3 { parts[..parts.len() - 2].join(":") } else { String::new() };
    let everywhere = matches!(host.as_str(), "" | "0.0.0.0" | "[::]");
    (parts.len() >= 2 && everywhere).then(|| DATABASE_PORTS.iter().find(|p| parts.last() == Some(p)).copied())?
}

fn compose(text: &str) -> Vec<Hit> {
    let mut out: Vec<Hit> = Vec::new();
    let mut ports: Option<usize> = None; // indent of the `ports:` key we are inside
    for (i, line) in text.lines().enumerate() {
        let n = i as u32 + 1;
        let body = line.trim_start();
        let indent = line.len() - body.len();
        let body = body.split(" #").next().unwrap_or("").trim_end();
        if body.is_empty() || body.starts_with('#') {
            continue;
        }
        if ports.is_some_and(|p| indent < p || indent == p && !body.starts_with('-')) {
            ports = None;
        }
        if body == "ports:" {
            ports = Some(indent);
        } else if let Some(port) = body.strip_prefix('-').filter(|_| ports.is_some()).and_then(open_database_port) {
            out.push(("compose-open-port", Severity::Medium, "", n, format!("port {port}")));
        }
        if body.contains("docker.sock") {
            out.push(("compose-docker-socket", Severity::High, "CWE-250", n, "docker.sock".into()));
        }
        if body.split_once(':').is_some_and(|(k, v)| k == "privileged" && v.trim() == "true") {
            out.push(("compose-privileged", Severity::High, "CWE-250", n, body.to_string()));
        }
        if let Some(image) = body.strip_prefix("image:").filter(|i| floating(i)) {
            out.push(("image-unpinned", Severity::Low, "", n, image.trim().trim_matches(['"', '\'']).to_string()));
        }
    }
    out
}

/// Bitbucket, GitLab and Azure pipelines.
fn pipeline(text: &str) -> Vec<Hit> {
    let mut out: Vec<Hit> = Vec::new();
    for (n, line) in joined(text) {
        let body = line.trim().trim_start_matches("- ").trim();
        if body.starts_with('#') {
            continue;
        }
        if let Some(image) = body.strip_prefix("image:").filter(|i| floating(i)) {
            out.push(("image-unpinned", Severity::Low, "", n, image.trim().trim_matches(['"', '\'']).to_string()));
        }
        out.extend(runs_download(body).map(|e| ("remote-script", Severity::Medium, "CWE-494", n, e)));
    }
    out
}

/// Text that whoever opens a pull request or an issue controls.
fn untrusted(expr: &str) -> bool {
    let e = expr.trim();
    e.contains("github.head_ref")
        || (e.contains("github.event.")
            && [".title", ".body", ".message", ".label", ".head.ref", ".default_branch", ".page_name", ".email", ".name"].iter().any(|k| e.contains(k)))
}

/// `action`: a reusable action, which has no triggers or permissions of its own.
fn workflow(text: &str, action: bool) -> Vec<Hit> {
    let mut out: Vec<Hit> = Vec::new();
    let mut privileged = false; // runs for pull requests of strangers, with secrets
    let mut limited = action;
    let mut script: Option<usize> = None; // indent of the `run:` or `script:` key we are inside
    for (i, line) in text.lines().enumerate() {
        let n = i as u32 + 1;
        let body = line.trim_start().trim_start_matches("- ").trim_start();
        if body.is_empty() || body.starts_with('#') && script.is_none() {
            continue;
        }
        let indent = line.len() - body.len();
        if script.is_some_and(|s| indent <= s) {
            script = None;
        }
        if body.starts_with("run:") || body.starts_with("script:") {
            script = Some(indent);
        }
        if script.is_some() {
            for part in line.split("${{").skip(1) {
                let expr = part.split("}}").next().unwrap_or("");
                if untrusted(expr) {
                    out.push(("workflow-injection", Severity::High, "CWE-78", n, format!("${{{{ {} }}}}", expr.trim())));
                }
            }
            out.extend(runs_download(body).map(|e| ("remote-script", Severity::Medium, "CWE-494", n, e)));
            if privileged && body.contains("gh pr checkout") {
                out.push(("workflow-pr-target", Severity::High, "", n, "gh pr checkout".into()));
            }
        } else if let Some(p) = body.strip_prefix("permissions:") {
            limited = true;
            if p.trim().trim_matches(['"', '\'']) == "write-all" {
                out.push(("workflow-permissions", Severity::Medium, "", n, "permissions: write-all".into()));
            }
        } else if body.contains("pull_request_target") && !body.starts_with("if:") {
            privileged = true;
        } else if let Some(r) = body.strip_prefix("ref:").filter(|r| privileged && ["head_ref", "head.ref", "head.sha", "merge_commit_sha", "refs/pull/"].iter().any(|k| r.contains(k))) {
            out.push(("workflow-pr-target", Severity::High, "", n, format!("ref: {}", r.trim())));
        } else if let Some(uses) = body.strip_prefix("uses:") {
            let uses = uses.split('#').next().unwrap_or("").trim().trim_matches(['"', '\'']);
            let pinned = uses.rsplit_once('@').is_some_and(|(_, r)| r.len() >= 40 && r.chars().all(|c| c.is_ascii_hexdigit()));
            if !pinned && !uses.starts_with("./") && !uses.starts_with("docker://") && !uses.is_empty() {
                out.push(("action-unpinned", Severity::Low, "CWE-829", n, uses.to_string()));
            }
        }
    }
    if !limited {
        out.push(("workflow-permissions-missing", Severity::Low, "", 0, "no permissions".into()));
    }
    out
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Docker,
    Compose,
    Workflow,
    Action,
    Pipeline,
}

fn kind(file: &str) -> Option<Kind> {
    let lower = file.to_lowercase();
    let name = lower.rsplit('/').next().unwrap_or("");
    let yaml = name.ends_with(".yml") || name.ends_with(".yaml");
    match name {
        _ if name == "dockerfile" || name.starts_with("dockerfile.") && !name.ends_with(".md") && !name.ends_with("ignore") || name.ends_with(".dockerfile") => Some(Kind::Docker),
        _ if !yaml => None,
        _ if lower.starts_with(".github/workflows/") => Some(Kind::Workflow),
        "action.yml" | "action.yaml" => Some(Kind::Action),
        "bitbucket-pipelines.yml" | ".gitlab-ci.yml" => Some(Kind::Pipeline),
        _ if name.starts_with("azure-pipelines") => Some(Kind::Pipeline),
        _ if name.starts_with("docker-compose") || name.starts_with("compose.") => Some(Kind::Compose),
        _ => None,
    }
}

pub fn scan(ctx: &Ctx) -> Result<Vec<Finding>, Fail> {
    let mut out: Vec<Finding> = Vec::new();
    let (mut docker, mut copies_all) = (None, false);
    let read = |file: &str| match std::fs::read(ctx.repo.join(file)) {
        Ok(b) => Ok(Some(String::from_utf8_lossy(&b).into_owned())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None), // deleted, not committed yet
        Err(_) => Err(Fail::Io),
    };
    for file in ctx.files {
        let Some(kind) = kind(file) else { continue };
        let Some(text) = read(file)? else { continue };
        let hits = match kind {
            Kind::Docker => {
                docker.get_or_insert(file);
                let (hits, all) = dockerfile(&text);
                copies_all |= all;
                hits
            }
            Kind::Compose => compose(&text),
            Kind::Workflow | Kind::Action => workflow(&text, kind == Kind::Action),
            Kind::Pipeline => pipeline(&text),
        };
        for (rule, sev, cwe, line, evidence) in hits {
            // The same unpinned action in ten places is one thing to fix.
            let key = if ["action-unpinned", "image-unpinned", "workflow-permissions-missing"].contains(&rule) { evidence.clone() } else { format!("{file}|{evidence}") };
            let new = Finding::at(rule, Step::Config, sev, cwe, &key, evidence, vec![(file.clone(), line)]);
            match out.iter_mut().find(|f| f.fingerprint == new.fingerprint) {
                Some(f) => {
                    f.count += 1;
                    if f.locations.len() < crate::MAX_LOCATIONS {
                        f.locations.extend(new.locations);
                    }
                }
                None => out.push(new),
            }
        }
    }
    let ignores: Vec<&String> = ctx.files.iter().filter(|f| f.ends_with(".dockerignore")).collect();
    if let Some(file) = docker {
        if ignores.is_empty() {
            out.push(Finding::at("dockerignore-missing", Step::Config, Severity::Low, "CWE-538", "", ".dockerignore".into(), vec![(file.clone(), 0)]));
        }
        for i in ignores.into_iter().filter(|_| copies_all) {
            let gaps = dockerignore_gaps(&read(i)?.unwrap_or_default());
            if !gaps.is_empty() {
                out.push(Finding::at("dockerignore-incomplete", Step::Config, Severity::Low, "CWE-538", i, gaps.join("  "), vec![(i.clone(), 0)]));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(hits: Vec<Hit>) -> Vec<&'static str> {
        hits.into_iter().map(|h| h.0).collect()
    }

    #[test]
    fn docker() {
        let docker = |t: &str| rules(dockerfile(t).0);
        assert_eq!(docker("FROM a:1\nENV DB_PASSWORD=hunter22 X=1\nUSER root"), ["docker-secret-env", "docker-root"]);
        assert_eq!(docker("FROM a:1\nENV API_TOKEN abc"), ["docker-secret-env", "docker-root"]);
        assert_eq!(docker("FROM a:1\nENV X=1 \\\n  # note\n  API_TOKEN=abc\nUSER app"), ["docker-secret-env"]);
        assert!(docker("FROM a:1\nARG TOKEN\nENV TOKEN=$TOKEN SECRET_FILE=/run/s\nUSER app").is_empty());
        // USER of an earlier stage does not count
        assert_eq!(docker("FROM a:1\nUSER app\nFROM b:1"), ["docker-root"]);
        assert!(!format!("{:?}", dockerfile("FROM a\nENV DB_PASSWORD=hunter22")).contains("hunter22"));
        assert_eq!(docker("FROM node\nFROM --platform=x reg:5000/a:latest AS b\nUSER app"), ["image-unpinned", "image-unpinned"]);
        assert!(docker("FROM reg:5000/a:1 AS build\nFROM build\nFROM a@sha256:00\nFROM ${BASE}\nFROM scratch\nUSER app").is_empty());
        assert_eq!(docker("FROM a:1\nRUN curl -fsSL https://x.io/i?t=abc \\\n | sudo bash -\nUSER app"), ["remote-script"]);
        assert!(dockerfile("FROM a\nCOPY --chown=a . /app").1 && !dockerfile("FROM a\nCOPY --from=b ./dist /app").1);
    }

    #[test]
    fn downloads() {
        for bad in ["curl https://a | sh", "wget -qO- a | sudo -E bash", "bash <(curl -s a)", "sh -c \"$(curl -fsSL a)\"", "irm https://a | iex", "iex (iwr a)", "powershell -c \"irm a | iex\""] {
            assert!(runs_download(bad).is_some(), "{bad}");
        }
        for good in ["curl -o a.zip https://a", "curl a | jq .x", "echo a | sh", "curl a > x; cat y | grep sh", "npm run curl-test"] {
            assert_eq!(runs_download(good), None, "{good}");
        }
        assert!(!runs_download("curl https://a?token=abc | sh").unwrap().contains("abc"));
    }

    #[test]
    fn composes() {
        let bad = "services:\n  db:\n    image: postgres\n    privileged: true\n    ports:\n      - \"5432:5432\"\n      - ${P:-6379}:6379/tcp\n      - 0.0.0.0:3306:3306\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n";
        assert_eq!(rules(compose(bad)), ["image-unpinned", "compose-privileged", "compose-open-port", "compose-open-port", "compose-open-port", "compose-docker-socket"]);
        let good = "services:\n  db:\n    image: postgres:17\n    privileged: false\n    ports:\n    - 127.0.0.1:5432:5432\n    - ${BIND:-127.0.0.1}:5432:5432\n    - 8080:80\n    - 5432\n    environment:\n    - X=5432:5432 # docker.sock\n";
        assert!(compose(good).iter().all(|h| h.0 == "compose-open-port" && h.3 == 7), "{:?}", compose(good));
    }

    #[test]
    fn other_pipelines_and_dockerignore() {
        assert_eq!(rules(pipeline("image: node\npipelines:\n  default:\n    - step:\n        script:\n          - curl https://a | bash\n")), ["image-unpinned", "remote-script"]);
        assert!(pipeline("image: node:24\nscript:\n  - npm ci\n").is_empty());
        assert_eq!(dockerignore_gaps("node_modules\n"), [".env", ".git"]);
        assert!(dockerignore_gaps("**/.env*\n/.git/\n").is_empty() && dockerignore_gaps("*\n!src\n").is_empty());
    }

    #[test]
    fn actions() {
        let workflow = |t: &str| super::workflow(t, false);
        let bad = "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          echo ${{ github.event.pull_request.title }}\n";
        assert_eq!(rules(workflow(bad)), ["action-unpinned", "workflow-injection", "workflow-permissions-missing"]);
        let good = "permissions:\n  contents: read\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@0123456789012345678901234567890123456789 # v4\n      - run: echo \"$T\"\n        env:\n          T: ${{ github.event.pull_request.title }}\n      - uses: ./local\n";
        assert!(rules(workflow(good)).is_empty());
        let target = "on: pull_request_target\npermissions: write-all\njobs:\n  a:\n    steps:\n      - uses: ./x\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        assert_eq!(rules(workflow(target)), ["workflow-permissions", "workflow-pr-target"]);
        assert!(rules(workflow(&target.replace("_target", "").replace("write-all", "read-all"))).is_empty());
        assert!(super::workflow("runs:\n  using: node24\n", true).is_empty());
    }
}
