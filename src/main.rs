mod secrets;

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
}

fn main() {
    let code = match Cli::parse().command {
        Command::Secrets(a) => secrets::run(a),
    };
    std::process::exit(code);
}
