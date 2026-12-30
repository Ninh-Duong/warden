//! The scan engine. It is complete on its own and knows nothing about AI (constitution, rule 1).

pub mod code;
pub mod config;
pub mod deps;
pub mod discover;
pub mod gitignore;
pub mod hidden;
pub mod local;
pub mod proc;
pub mod scan;
pub mod secrets;
pub mod store;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Step {
    Secrets,
    History,
    Internal,
    Gitignore,
    Config,
    Deps,
    Code,
    Local,
}

impl Step {
    pub const ALL: [Step; 8] =
        [Step::Secrets, Step::History, Step::Internal, Step::Gitignore, Step::Config, Step::Deps, Step::Code, Step::Local];

    pub fn as_str(self) -> &'static str {
        match self {
            Step::Secrets => "secrets",
            Step::History => "history",
            Step::Internal => "internal",
            Step::Gitignore => "gitignore",
            Step::Config => "config",
            Step::Deps => "deps",
            Step::Code => "code",
            Step::Local => "local",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Location {
    pub file: String,
    pub line: u32,
    /// Empty when the location is the current working tree.
    pub commit: String,
}

/// What a scanner reports. `evidence` is already masked: raw secrets never get this far.
#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    pub rule: String,
    pub step: Step,
    pub severity: Severity,
    pub cwe: String,
    /// English description from the tool, used when the UI has no translation for `rule`.
    pub title: String,
    pub evidence: String,
    pub in_tree: bool,
    pub count: u32,
    pub locations: Vec<Location>,
    pub fingerprint: String,
}

pub const MAX_LOCATIONS: usize = 20;

impl Finding {
    /// A finding about files as they are now, identified by rule and `key`.
    pub fn at(rule: &str, step: Step, severity: Severity, cwe: &str, key: &str, evidence: String, places: Vec<(String, u32)>) -> Self {
        Finding {
            rule: rule.into(),
            step,
            severity,
            cwe: cwe.into(),
            title: String::new(),
            evidence,
            in_tree: true,
            count: places.len().max(1) as u32,
            locations: places
                .into_iter()
                .take(MAX_LOCATIONS)
                .map(|(file, line)| Location { file, line, commit: String::new() })
                .collect(),
            fingerprint: format!("{rule}|{key}"),
        }
    }
}

/// 100 minus the open findings. Low ones cost 20 at most together, so that a pile of
/// hints never looks as bad as a leaked key. An open critical caps the score at 49.
pub fn score(open: &[Severity]) -> u32 {
    let n = |s| open.iter().filter(|x| **x == s).count() as i64;
    let raw = 100 - 25 * n(Severity::Critical) - 10 * n(Severity::High) - 4 * n(Severity::Medium) - n(Severity::Low).min(20);
    let cap = if n(Severity::Critical) > 0 { 49 } else { 100 };
    raw.clamp(0, cap) as u32
}

/// No open finding of medium severity or above.
pub fn is_safe(open: &[Severity]) -> bool {
    open.iter().all(|s| *s < Severity::Medium)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Severity::*;

    #[test]
    fn scoring() {
        assert_eq!(score(&[]), 100);
        assert_eq!(score(&[Critical]), 49);
        assert_eq!(score(&[High, Medium, Low]), 85);
        assert_eq!(score(&[Low; 500]), 80);
        assert_eq!(score(&[Critical; 9]), 0);
        assert!(is_safe(&[Low, Low]));
        assert!(!is_safe(&[Low, Medium]));
    }
}
