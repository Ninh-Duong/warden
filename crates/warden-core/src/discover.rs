//! Finds repositories and lists the files of one.

use crate::proc::{Fail, Job, git, split_nul};
use std::path::{Path, PathBuf};

/// Build output and dependencies: never searched for repositories, and skipped in folders without Git.
pub const SKIP_DIRS: [&str; 15] = [
    "node_modules", "bin", "obj", ".venv", "venv", "dist", "target", ".next", "__pycache__", ".git", ".vs", ".gradle",
    ".tox", ".cache", "site-packages",
];

#[derive(Clone, Debug, PartialEq)]
pub struct Found {
    pub path: PathBuf,
    pub is_git: bool,
}

fn skipped(name: &str) -> bool {
    SKIP_DIRS.iter().any(|d| d.eq_ignore_ascii_case(name))
}

/// Subfolders worth entering (no links, so no loops) and whether the folder has files of its own.
fn children(dir: &Path) -> (Vec<PathBuf>, bool) {
    let mut dirs = Vec::new();
    let mut files = false;
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        match entry.file_type() {
            Ok(t) if t.is_dir() => {
                if !skipped(&entry.file_name().to_string_lossy()) {
                    dirs.push(entry.path());
                }
            }
            Ok(t) if t.is_file() => files = true,
            _ => {}
        }
    }
    dirs.sort();
    (dirs, files)
}

/// A second checkout (`git worktree`) of a repository. Its commits are scanned with that repository.
fn is_linked_worktree(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join(".git")).is_ok_and(|t| t.replace('\\', "/").contains("/worktrees/"))
}

/// Adds the repositories in `dir` and returns true if `dir` has files outside of them.
fn walk(dir: &Path, depth: u32, inside_git: bool, out: &mut Vec<Found>) -> bool {
    let is_git = dir.join(".git").exists();
    if inside_git && is_git && is_linked_worktree(dir) {
        return false;
    }
    if is_git {
        out.push(Found { path: dir.into(), is_git: true });
    }
    let (dirs, mut files) = children(dir);
    // ponytail: repositories nested deeper than 8 folders are not found; raise the limit if one is missed.
    if depth < 8 {
        for d in dirs {
            files |= walk(&d, depth + 1, inside_git || is_git, out);
        }
    }
    files && !is_git
}

/// Every Git repository under `root`, plus each top-level folder that has files outside Git.
pub fn discover(root: &Path) -> Vec<Found> {
    let mut out = Vec::new();
    let root_is_git = root.join(".git").exists();
    if root_is_git {
        out.push(Found { path: root.into(), is_git: true });
    }
    let walked = crate::scan::parallel(8, children(root).0, |dir| {
        let mut found = Vec::new();
        if walk(&dir, 1, root_is_git, &mut found) && !root_is_git {
            found.push(Found { path: dir, is_git: false });
        }
        found
    });
    out.extend(walked.into_iter().flatten());
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// What the user can add from `folder`. Without any Git repository inside, a folder with files is one project,
/// not a list of its subfolders.
pub fn candidates(folder: &Path) -> Vec<Found> {
    let found = discover(folder);
    if !found.iter().any(|f| f.is_git) && children(folder).1 {
        return vec![Found { path: folder.into(), is_git: false }];
    }
    found
}

/// Files that belong to the project, relative with forward slashes: tracked or not ignored
/// for Git, everything except build output and nested repositories otherwise.
pub fn list_files(repo: &Path, is_git: bool, job: &Job) -> Result<Vec<String>, Fail> {
    if is_git {
        let out = git(repo, &["ls-files", "-z", "--cached", "--others", "--exclude-standard"], job)?;
        let mut files = split_nul(&out);
        files.retain(|f| !f.ends_with('/')); // a nested repository
        files.sort();
        files.dedup();
        return Ok(files);
    }
    let mut files = Vec::new();
    let mut stack = vec![repo.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            match entry.file_type() {
                Ok(t) if t.is_dir() => {
                    if !skipped(&entry.file_name().to_string_lossy()) && !path.join(".git").exists() {
                        stack.push(path);
                    }
                }
                Ok(t) if t.is_file() => {
                    if let Ok(rel) = path.strip_prefix(repo) {
                        files.push(rel.to_string_lossy().replace('\\', "/"));
                    }
                }
                _ => {}
            }
        }
    }
    files.sort();
    Ok(files)
}
