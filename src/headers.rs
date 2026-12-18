use std::time::Duration;

use clap::Args;

#[derive(Args)]
pub struct HeadersArgs {
    /// URL to audit (https:// is assumed when no scheme is given)
    url: String,

    /// Request timeout in seconds
    #[arg(long, default_value_t = 10)]
    timeout: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
        }
    }

    fn penalty(self) -> i32 {
        match self {
            Severity::Info => 0,
            Severity::Low => 5,
            Severity::Medium => 10,
            Severity::High => 20,
        }
    }
}

struct Issue {
    severity: Severity,
    message: String,
}

struct Headers(Vec<(String, String)>);

impl Headers {
    fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn all(&self, name: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

fn audit(h: &Headers, https: bool) -> Vec<Issue> {
    let mut issues = Vec::new();
    let mut add = |severity, message: String| issues.push(Issue { severity, message });

    if https {
        match h.get("strict-transport-security") {
            None => add(Severity::High, "Strict-Transport-Security is missing".into()),
            Some(v) => {
                let max_age = v
                    .split(';')
                    .find_map(|p| p.trim().strip_prefix("max-age="))
                    .and_then(|n| n.trim_matches('"').parse::<u64>().ok())
                    .unwrap_or(0);
                if max_age < 15_552_000 {
                    add(Severity::Medium, format!("HSTS max-age is {max_age}s, use at least 15552000 (180 days)"));
                }
                if !v.to_ascii_lowercase().contains("includesubdomains") {
                    add(Severity::Low, "HSTS does not include subdomains".into());
                }
            }
        }
    } else {
        add(Severity::High, "Site is served over plain HTTP".into());
    }

    let csp = h.get("content-security-policy");
    match csp {
        None => add(Severity::High, "Content-Security-Policy is missing".into()),
        Some(v) => {
            let lower = v.to_ascii_lowercase();
            if lower.contains("'unsafe-inline'") && !lower.contains("'nonce-") && !lower.contains("'strict-dynamic'") {
                add(Severity::Medium, "CSP allows 'unsafe-inline' scripts or styles".into());
            }
            if lower.contains("'unsafe-eval'") {
                add(Severity::Medium, "CSP allows 'unsafe-eval'".into());
            }
            if !lower.contains("default-src") && !lower.contains("script-src") {
                add(Severity::Medium, "CSP has neither default-src nor script-src".into());
            }
            if lower.split(';').any(|d| {
                let d = d.trim();
                (d.starts_with("script-src") || d.starts_with("default-src")) && d.split_whitespace().any(|s| s == "*")
            }) {
                add(Severity::High, "CSP allows scripts from any origin (*)".into());
            }
        }
    }

    if !h.get("x-content-type-options").is_some_and(|v| v.eq_ignore_ascii_case("nosniff")) {
        add(Severity::Medium, "X-Content-Type-Options: nosniff is missing".into());
    }

    let frame_ancestors = csp.is_some_and(|v| v.to_ascii_lowercase().contains("frame-ancestors"));
    let xfo = h.get("x-frame-options").map(str::to_ascii_uppercase);
    if !frame_ancestors && !matches!(xfo.as_deref(), Some("DENY") | Some("SAMEORIGIN")) {
        add(Severity::Medium, "No clickjacking protection (X-Frame-Options or CSP frame-ancestors)".into());
    }

    match h.get("referrer-policy").map(str::to_ascii_lowercase) {
        None => add(Severity::Low, "Referrer-Policy is missing".into()),
        Some(v) if v.contains("unsafe-url") => add(Severity::Medium, "Referrer-Policy is unsafe-url".into()),
        _ => {}
    }

    if h.get("permissions-policy").is_none() {
        add(Severity::Low, "Permissions-Policy is missing".into());
    }
    if h.get("cross-origin-opener-policy").is_none() {
        add(Severity::Info, "Cross-Origin-Opener-Policy is not set".into());
    }

    if let Some(server) = h.get("server") {
        if server.chars().any(|c| c.is_ascii_digit()) {
            add(Severity::Low, format!("Server header discloses a version: {server}"));
        }
    }
    for name in ["x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"] {
        if let Some(v) = h.get(name) {
            add(Severity::Low, format!("{name} discloses technology: {v}"));
        }
    }

    for cookie in h.all("set-cookie") {
        let name = cookie.split('=').next().unwrap_or("?").trim();
        let lower = cookie.to_ascii_lowercase();
        let attrs: Vec<&str> = lower.split(';').map(str::trim).collect();
        let mut missing = Vec::new();
        if https && !attrs.contains(&"secure") {
            missing.push("Secure");
        }
        if !attrs.contains(&"httponly") {
            missing.push("HttpOnly");
        }
        if !attrs.iter().any(|a| a.starts_with("samesite")) {
            missing.push("SameSite");
        }
        if !missing.is_empty() {
            add(Severity::Low, format!("Cookie {name} lacks {}", missing.join(", ")));
        }
    }

    if h.get("access-control-allow-origin") == Some("*")
        && h.get("access-control-allow-credentials").is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        add(Severity::High, "CORS allows any origin with credentials".into());
    }

    issues
}

fn grade(score: i32) -> &'static str {
    match score {
        90.. => "A",
        75..=89 => "B",
        60..=74 => "C",
        40..=59 => "D",
        _ => "F",
    }
}

fn fetch(agent: &ureq::Agent, url: &str) -> Result<(String, Headers), String> {
    let resp = match agent.get(url).call() {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => return Err(e.to_string()),
    };
    let final_url = resp.get_url().to_string();
    let headers = resp
        .headers_names()
        .into_iter()
        .flat_map(|n| resp.all(&n).into_iter().map(move |v| (n.clone(), v.to_string())).collect::<Vec<_>>())
        .collect();
    Ok((final_url, Headers(headers)))
}

pub fn run(args: HeadersArgs) -> i32 {
    let url = if args.url.contains("://") { args.url.clone() } else { format!("https://{}", args.url) };
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(args.timeout))
        .redirects(5)
        .user_agent(concat!("bastion/", env!("CARGO_PKG_VERSION")))
        .build();

    let (final_url, headers) = match fetch(&agent, &url) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("request failed: {e}");
            return 2;
        }
    };

    let https = final_url.starts_with("https://");
    let mut issues = audit(&headers, https);

    if https {
        let plain = final_url.replacen("https://", "http://", 1);
        let no_redirect = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(args.timeout))
            .redirects(0)
            .build();
        if let Ok(r) | Err(ureq::Error::Status(_, r)) = no_redirect.get(&plain).call() {
            let to_https = r.header("location").is_some_and(|l| l.starts_with("https://"));
            if !(300..400).contains(&r.status()) || !to_https {
                issues.push(Issue {
                    severity: Severity::Medium,
                    message: "HTTP does not redirect to HTTPS".into(),
                });
            }
        }
    }

    issues.sort_by_key(|i| std::cmp::Reverse(i.severity));
    let score = (100 - issues.iter().map(|i| i.severity.penalty()).sum::<i32>()).max(0);

    println!("{final_url}");
    println!("Grade {} ({score}/100)\n", grade(score));
    for i in &issues {
        println!("  [{:<6}] {}", i.severity.label(), i.message);
    }
    if issues.is_empty() {
        println!("  No issues found");
    }
    i32::from(issues.iter().any(|i| i.severity >= Severity::Medium))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&str, &str)]) -> Headers {
        Headers(pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect())
    }

    #[test]
    fn hardened_site_is_clean() {
        let headers = h(&[
            ("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"),
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "strict-origin-when-cross-origin"),
            ("Permissions-Policy", "camera=()"),
            ("Cross-Origin-Opener-Policy", "same-origin"),
        ]);
        assert!(audit(&headers, true).is_empty());
    }

    #[test]
    fn bare_site_fails() {
        let issues = audit(&h(&[("Server", "nginx/1.18.0"), ("X-Powered-By", "PHP/8.1")]), true);
        let score = 100 - issues.iter().map(|i| i.severity.penalty()).sum::<i32>();
        assert_eq!(grade(score.max(0)), "F");
    }
}
