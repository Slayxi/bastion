use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

#[derive(Args)]
pub struct IntegrityArgs {
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Record a baseline of every file under a directory
    Init {
        dir: PathBuf,
        /// Where to write the baseline
        #[arg(short, long, default_value = "baseline.json")]
        output: PathBuf,
    },
    /// Compare a directory against a recorded baseline
    Check {
        dir: PathBuf,
        /// Baseline to compare against
        #[arg(short, long, default_value = "baseline.json")]
        baseline: PathBuf,
    },
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct Entry {
    size: u64,
    blake3: String,
}

#[derive(Serialize, Deserialize)]
struct Baseline {
    version: u32,
    files: BTreeMap<String, Entry>,
}

fn snapshot(dir: &Path, exclude: Option<&Path>) -> BTreeMap<String, Entry> {
    let exclude = exclude.and_then(|p| fs::canonicalize(p).ok());
    let files: Vec<PathBuf> = WalkDir::new(dir)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .filter(|p| exclude.is_none() || fs::canonicalize(p).ok() != exclude)
        .collect();

    files
        .par_iter()
        .filter_map(|path| {
            let mut file = File::open(path).ok()?;
            let mut hasher = blake3::Hasher::new();
            let size = std::io::copy(&mut file, &mut hasher).ok()?;
            let rel = path.strip_prefix(dir).unwrap_or(path).to_string_lossy().replace('\\', "/");
            Some((rel, Entry { size, blake3: hasher.finalize().to_hex().to_string() }))
        })
        .collect()
}

pub fn run(args: IntegrityArgs) -> i32 {
    match args.action {
        Action::Init { dir, output } => {
            let files = snapshot(&dir, Some(&output));
            let count = files.len();
            let json = serde_json::to_string_pretty(&Baseline { version: 1, files }).unwrap();
            if let Err(e) = fs::write(&output, json) {
                eprintln!("cannot write {}: {e}", output.display());
                return 2;
            }
            println!("Recorded {count} files in {}", output.display());
            0
        }
        Action::Check { dir, baseline } => {
            let old: Baseline = match fs::read_to_string(&baseline)
                .map_err(|e| e.to_string())
                .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
            {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("cannot read baseline {}: {e}", baseline.display());
                    return 2;
                }
            };
            let new = snapshot(&dir, Some(&baseline));

            let mut changes = 0;
            for (path, entry) in &new {
                match old.files.get(path) {
                    None => {
                        println!("  + {path}");
                        changes += 1;
                    }
                    Some(prev) if prev != entry => {
                        println!("  ~ {path}");
                        changes += 1;
                    }
                    _ => {}
                }
            }
            for path in old.files.keys().filter(|p| !new.contains_key(*p)) {
                println!("  - {path}");
                changes += 1;
            }
            if changes == 0 {
                println!("No changes in {} files", new.len());
            } else {
                println!("{changes} changes");
            }
            i32::from(changes > 0)
        }
    }
}
