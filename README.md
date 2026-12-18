# bastion

[![CI](https://github.com/Slayxi/bastion/actions/workflows/ci.yml/badge.svg)](https://github.com/Slayxi/bastion/actions/workflows/ci.yml)

Defensive security toolkit in a single fast Rust binary. Every command exits with `0` when
everything is fine and `1` when it finds a problem, so each one can gate a CI pipeline or a
scheduled job.

| Command | What it does |
|---|---|
| `bastion secrets` | Finds leaked API keys, tokens, private keys and passwords in source trees |
| `bastion headers` | Grades the HTTP security headers of a website |
| `bastion tls` | Checks a TLS certificate and the negotiated protocol |
| `bastion integrity` | Records a file baseline and reports added, removed and modified files |
| `bastion password` | Rates password strength and checks it against known breaches |

## Install

```
cargo install --git https://github.com/Slayxi/bastion
```

or build from source with `cargo build --release`.

## secrets

```
bastion secrets [PATHS]... [--max-size BYTES] [--no-redact]
```

Detects AWS, GitHub, GitLab, Slack, Discord, Stripe, Google, OpenAI, Anthropic, SendGrid and
npm credentials, private key blocks, JWTs, database URLs with passwords and hardcoded secret
assignments. Matches are filtered by Shannon entropy to skip placeholders, scanned in parallel,
and redacted in the output. `.git`, `node_modules`, `target`, `vendor`, `dist` and `build` are
skipped. Add `bastion:allow` to a line to ignore it.

```
src/config.js:12  [github-token] GitHub token  ghp_**********************************A5
```

## headers

```
bastion headers <URL> [--timeout SECONDS]
```

Checks HSTS, Content-Security-Policy, X-Content-Type-Options, clickjacking protection,
Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy, version disclosure, CORS with
credentials, cookie flags and the HTTP to HTTPS redirect, then prints a grade from A to F.

## tls

```
bastion tls <HOST[:PORT]> [--warn-days DAYS] [--timeout SECONDS]
```

Validates the chain against the Mozilla root store and reports protocol, cipher, subject,
issuer, names, expiry, key and signature. Fails on invalid chains, expired or self-signed
certificates, weak keys and SHA-1 signatures; warns before expiry (30 days by default).

## integrity

```
bastion integrity init  <DIR> [-o baseline.json]
bastion integrity check <DIR> [-b baseline.json]
```

Hashes every file with BLAKE3 in parallel. `check` lists `+` added, `-` removed and `~`
modified files.

## password

```
bastion password [--stdin] [--offline]
```

Prompts without echo, or reads one password per line from stdin. Strength accounts for common
passwords (including leetspeak), keyboard sequences, repeated characters and years. The breach
check uses the Have I Been Pwned range API with padding: only the first 5 characters of the
SHA-1 hash are sent.

## License

MIT
