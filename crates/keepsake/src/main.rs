use std::process::ExitCode;

use clap::Parser;

/// Encrypted, deduplicated backups to a local folder, SFTP or S3-compatible storage.
#[derive(Debug, Parser)]
#[command(name = "keepsake", version, about)]
struct Cli {}

fn main() -> ExitCode {
    let _cli = Cli::parse();
    ExitCode::SUCCESS
}
