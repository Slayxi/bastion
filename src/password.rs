use std::io::{self, BufRead};
use std::time::Duration;

use clap::Args;
use sha1::{Digest, Sha1};

#[derive(Args)]
pub struct PasswordArgs {
    /// Read passwords from stdin, one per line, instead of prompting
    #[arg(long)]
    stdin: bool,

    /// Skip the Have I Been Pwned breach lookup
    #[arg(long)]
    offline: bool,
}

const COMMON: &[&str] = &[
    "password", "123456", "12345678", "qwerty", "azerty", "abc123", "111111", "123123",
    "admin", "letmein", "welcome", "monkey", "dragon", "football", "iloveyou", "master",
    "sunshine", "princess", "soleil", "bonjour", "motdepasse", "doudou", "loulou", "chouchou",
    "000000", "654321", "superman", "batman", "starwars", "passw0rd", "trustno1",
];

const SEQUENCES: &[&str] = &["0123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "azertyuiop", "asdfghjkl", "qsdfghjklm", "zxcvbnm", "wxcvbn"];

struct Strength {
    bits: f64,
    notes: Vec<String>,
}

fn strength(pw: &str) -> Strength {
    let mut notes = Vec::new();
    let len = pw.chars().count();
    let lower = pw.to_lowercase();

    let mut pool = 0u32;
    if pw.chars().any(|c| c.is_ascii_lowercase()) {
        pool += 26;
    }
    if pw.chars().any(|c| c.is_ascii_uppercase()) {
        pool += 26;
    }
    if pw.chars().any(|c| c.is_ascii_digit()) {
        pool += 10;
    }
    if pw.chars().any(|c| c.is_ascii_punctuation() || c == ' ') {
        pool += 33;
    }
    if pw.chars().any(|c| !c.is_ascii()) {
        pool += 100;
    }
    let mut bits = len as f64 * f64::from(pool.max(1)).log2();

    let leet: String = lower
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' | '!' => 'i',
            '3' => 'e',
            '4' | '@' => 'a',
            '5' | '$' => 's',
            '7' => 't',
            _ => c,
        })
        .collect();
    if let Some(word) = COMMON.iter().find(|w| lower.contains(*w) || leet.contains(*w)) {
        notes.push(format!("contains the common password \"{word}\""));
        bits -= word.len() as f64 * 3.5;
    }

    for seq in SEQUENCES {
        let found = (0..seq.len().saturating_sub(3)).any(|i| lower.contains(&seq[i..i + 4]));
        if found {
            notes.push("contains a keyboard or alphabet sequence".into());
            bits -= 10.0;
            break;
        }
    }

    let chars: Vec<char> = pw.chars().collect();
    if chars.windows(3).any(|w| w[0] == w[1] && w[1] == w[2]) {
        notes.push("repeats the same character".into());
        bits -= 8.0;
    }

    let year = chars.windows(4).any(|w| {
        let s: String = w.iter().collect();
        s.parse::<u32>().is_ok_and(|y| (1950..=2035).contains(&y))
    });
    if year {
        notes.push("contains a year".into());
        bits -= 6.0;
    }

    if len < 12 {
        notes.push(format!("only {len} characters, use at least 12"));
    }
    if pool <= 26 && len < 16 {
        notes.push("uses a single character class".into());
    }

    Strength { bits: bits.max(0.0), notes }
}

fn crack_time(bits: f64) -> String {
    let seconds = 2f64.powf(bits) / 2.0 / 1e10;
    let units = [
        (31_557_600.0 * 1e9, "billion years"),
        (31_557_600.0 * 1e6, "million years"),
        (31_557_600.0, "years"),
        (86_400.0, "days"),
        (3_600.0, "hours"),
        (60.0, "minutes"),
        (1.0, "seconds"),
    ];
    for (size, name) in units {
        if seconds >= size {
            return format!("{:.0} {name}", seconds / size);
        }
    }
    "instantly".into()
}

fn verdict(bits: f64) -> &'static str {
    match bits as u32 {
        0..=34 => "very weak",
        35..=54 => "weak",
        55..=74 => "fair",
        75..=99 => "strong",
        _ => "very strong",
    }
}

fn pwned_count(pw: &str) -> Result<u64, String> {
    let hash: String = Sha1::digest(pw.as_bytes()).iter().map(|b| format!("{b:02X}")).collect();
    let (prefix, suffix) = hash.split_at(5);
    let body = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(10))
        .user_agent(concat!("bastion/", env!("CARGO_PKG_VERSION")))
        .build()
        .get(&format!("https://api.pwnedpasswords.com/range/{prefix}"))
        .set("Add-Padding", "true")
        .call()
        .map_err(|e| e.to_string())?
        .into_string()
        .map_err(|e| e.to_string())?;
    Ok(body
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(s, _)| s.eq_ignore_ascii_case(suffix))
        .and_then(|(_, n)| n.trim().parse().ok())
        .unwrap_or(0))
}

fn check(pw: &str, offline: bool, label: &str) -> bool {
    let s = strength(pw);
    let mut weak = s.bits < 55.0;
    println!("{label}");
    println!("  Strength     {} (~{:.0} bits)", verdict(s.bits), s.bits);
    println!("  Offline crack at 10^10 guesses/s: {}", crack_time(s.bits));
    if !offline {
        match pwned_count(pw) {
            Ok(0) => println!("  Breaches     not found in known breaches"),
            Ok(n) => {
                println!("  Breaches     FOUND {n} times in known breaches, do not use it");
                weak = true;
            }
            Err(e) => println!("  Breaches     lookup failed: {e}"),
        }
    }
    for n in &s.notes {
        println!("  - {n}");
    }
    println!();
    weak
}

pub fn run(args: PasswordArgs) -> i32 {
    let mut any_weak = false;
    if args.stdin {
        for (i, line) in io::stdin().lock().lines().map_while(Result::ok).enumerate() {
            if !line.is_empty() {
                any_weak |= check(&line, args.offline, &format!("Password #{}", i + 1));
            }
        }
    } else {
        let pw = match rpassword::prompt_password("Password: ") {
            Ok(p) => p,
            Err(e) => {
                eprintln!("cannot read password: {e}");
                return 2;
            }
        };
        any_weak = check(&pw, args.offline, "Result");
    }
    i32::from(any_weak)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_password_is_weak() {
        assert!(strength("P@ssw0rd2024").bits < 55.0);
    }

    #[test]
    fn long_random_password_is_strong() {
        assert!(strength("t7#Qv9!mZr2$Lp4&Xw8").bits >= 100.0);
    }

    #[test]
    fn sequences_are_flagged() {
        assert!(strength("abcd1234").notes.iter().any(|n| n.contains("sequence")));
    }
}
