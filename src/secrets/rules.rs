use regex::Regex;

pub struct Rule {
    pub id: &'static str,
    pub description: &'static str,
    pub regex: Regex,
    pub min_entropy: f64,
}

fn rule(id: &'static str, description: &'static str, pattern: &str, min_entropy: f64) -> Rule {
    Rule {
        id,
        description,
        regex: Regex::new(pattern).expect("invalid rule pattern"),
        min_entropy,
    }
}

pub fn builtin() -> Vec<Rule> {
    vec![
        rule("aws-access-key", "AWS access key ID", r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b", 3.0),
        rule("github-token", "GitHub token", r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36})\b", 3.5),
        rule("github-fine-grained", "GitHub fine-grained token", r"\b(github_pat_[A-Za-z0-9_]{82})\b", 3.5),
        rule("gitlab-token", "GitLab personal access token", r"\b(glpat-[A-Za-z0-9_\-]{20})\b", 3.0),
        rule("slack-token", "Slack token", r"\b(xox[baprs]-[A-Za-z0-9\-]{10,72})\b", 3.0),
        rule("slack-webhook", "Slack webhook URL", r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{24})", 3.0),
        rule("discord-token", "Discord bot token", r"\b([MNO][A-Za-z0-9_\-]{23,25}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38})\b", 4.0),
        rule("discord-webhook", "Discord webhook URL", r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{60,})", 3.0),
        rule("stripe-key", "Stripe secret key", r"\b((?:sk|rk)_live_[A-Za-z0-9]{24,99})\b", 3.0),
        rule("google-api-key", "Google API key", r"\b(AIza[0-9A-Za-z_\-]{35})\b", 3.5),
        rule("openai-key", "OpenAI API key", r"\b(sk-(?:proj-)?[A-Za-z0-9_\-]{40,})\b", 4.0),
        rule("anthropic-key", "Anthropic API key", r"\b(sk-ant-[A-Za-z0-9_\-]{80,})\b", 4.0),
        rule("sendgrid-key", "SendGrid API key", r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b", 4.0),
        rule("npm-token", "npm access token", r"\b(npm_[A-Za-z0-9]{36})\b", 3.5),
        rule("private-key", "Private key block", r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)", 0.0),
        rule("jwt", "JSON Web Token", r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b", 4.0),
        rule("db-url", "Database URL with password", r#"((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:@/"']+:[^\s@/"']{3,}@[^\s"']+)"#, 3.0),
        rule(
            "generic-secret",
            "Hardcoded secret assignment",
            r#"(?i)(?:api[_-]?key|secret|passw(?:or)?d|token|auth[_-]?key|client[_-]?secret)["']?\s*[:=]\s*["']([^"'\s]{12,})["']"#,
            3.8,
        ),
    ]
}

pub fn entropy(s: &str) -> f64 {
    let mut counts = [0usize; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let len = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hits(text: &str) -> Vec<&'static str> {
        builtin()
            .into_iter()
            .filter(|r| {
                r.regex
                    .captures(text)
                    .and_then(|c| c.get(1))
                    .is_some_and(|m| entropy(m.as_str()) >= r.min_entropy)
            })
            .map(|r| r.id)
            .collect()
    }

    #[test]
    fn detects_github_token() {
        let token = format!("gh{}_{}", "p", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5");
        assert_eq!(hits(&format!("token = {token}")), vec!["github-token"]);
    }

    #[test]
    fn detects_private_key() {
        let header = format!("-----BEGIN RSA {} KEY-----", "PRIVATE");
        assert!(hits(&header).contains(&"private-key"));
    }

    #[test]
    fn ignores_low_entropy_placeholder() {
        assert!(hits(r#"password = "xxxxxxxxxxxxxxxx""#).is_empty());
    }

    #[test]
    fn entropy_bounds() {
        assert_eq!(entropy("aaaa"), 0.0);
        assert!((entropy("ab") - 1.0).abs() < 1e-9);
    }
}
