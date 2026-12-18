mod headers;
mod integrity;
mod password;
mod secrets;
mod tls;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(version, about = "Defensive security toolkit")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan files for leaked secrets and credentials
    Secrets(secrets::SecretsArgs),
    /// Audit the HTTP security headers of a website
    Headers(headers::HeadersArgs),
    /// Check a TLS certificate and the negotiated protocol
    Tls(tls::TlsArgs),
    /// Record and verify file integrity baselines
    Integrity(integrity::IntegrityArgs),
    /// Rate password strength and check it against known breaches
    Password(password::PasswordArgs),
}

fn main() {
    let code = match Cli::parse().command {
        Command::Secrets(a) => secrets::run(a),
        Command::Headers(a) => headers::run(a),
        Command::Tls(a) => tls::run(a),
        Command::Integrity(a) => integrity::run(a),
        Command::Password(a) => password::run(a),
    };
    std::process::exit(code);
}
