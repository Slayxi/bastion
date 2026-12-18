mod rules;

use std::fs;
use std::path::{Path, PathBuf};

use clap::Args;
use rayon::prelude::*;
use walkdir::{DirEntry, WalkDir};

use rules::{entropy, Rule};

#[derive(Args)]
pub struct SecretsArgs {
    /// Files or directories to scan
    #[arg(default_value = ".")]
    paths: Vec<PathBuf>,

    /// Skip files larger than this many bytes
    #[arg(long, default_value_t = 2 * 1024 * 1024)]
    max_size: u64,

    /// Print secrets in full instead of redacting them
    #[arg(long)]
    no_redact: bool,
}

struct Finding {
    rule: &'static str,
    description: &'static str,
    path: PathBuf,
    line: usize,
    secret: String,
}

const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", "vendor", ".venv", "dist", "build"];

fn skipped_dir(entry: &DirEntry) -> bool {
    entry.depth() > 0
        && entry.file_type().is_dir()
        && entry
            .file_name()
            .to_str()
            .is_some_and(|n| SKIP_DIRS.contains(&n))
}

fn scan_file(path: &Path, rules: &[Rule]) -> Vec<Finding> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    if bytes.iter().take(8000).any(|&b| b == 0) {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.contains("bastion:allow") {
            continue;
        }
        for rule in rules {
            for caps in rule.regex.captures_iter(line) {
                let Some(m) = caps.get(1) else { continue };
                if entropy(m.as_str()) < rule.min_entropy {
                    continue;
                }
                out.push(Finding {
                    rule: rule.id,
                    description: rule.description,
                    path: path.to_path_buf(),
                    line: i + 1,
                    secret: m.as_str().to_string(),
                });
            }
        }
    }
    out
}

fn redact(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 8 {
        return "*".repeat(chars.len());
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 2..].iter().collect();
    format!("{head}{}{tail}", "*".repeat(chars.len() - 6))
}

pub fn run(args: SecretsArgs) -> i32 {
    let rules = rules::builtin();

    let files: Vec<PathBuf> = args
        .paths
        .iter()
        .flat_map(|root| {
            WalkDir::new(root)
                .into_iter()
                .filter_entry(|e| !skipped_dir(e))
                .filter_map(Result::ok)
                .filter(|e| e.file_type().is_file())
                .filter(|e| e.metadata().is_ok_and(|m| m.len() <= args.max_size))
                .map(DirEntry::into_path)
        })
        .collect();

    let mut findings: Vec<Finding> = files.par_iter().flat_map(|p| scan_file(p, &rules)).collect();
    findings.sort_by(|a, b| a.path.cmp(&b.path).then(a.line.cmp(&b.line)));

    for f in &findings {
        let shown = if args.no_redact { f.secret.clone() } else { redact(&f.secret) };
        println!(
            "{}:{}  [{}] {}  {}",
            f.path.display(),
            f.line,
            f.rule,
            f.description,
            shown
        );
    }
    eprintln!("{} files scanned, {} findings", files.len(), findings.len());
    i32::from(!findings.is_empty())
}

#[cfg(test)]
mod tests {
    use super::redact;

    #[test]
    fn redacts_middle() {
        assert_eq!(redact("abcdefghij"), "abcd****ij");
        assert_eq!(redact("short"), "*****");
    }
}
