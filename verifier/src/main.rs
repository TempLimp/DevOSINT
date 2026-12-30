//! Standalone verifier and read-only viewer for cases made by Python evault.

mod case;
mod exif;
mod timestamp;
mod web;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Result;
use clap::Parser;

use case::Problems;
use timestamp::Roots;

#[derive(Parser)]
#[command(version, about)]
enum Cli {
    /// Re-hash every artifact and check timestamps, offline.
    Verify {
        #[arg(value_parser = existing_case)]
        case_dir: PathBuf,
        /// PEM file of extra trusted TSA roots, e.g. FreeTSA's.
        #[arg(long, value_name = "PEM", value_parser = pem_bundle)]
        ca_bundle: Option<Roots>,
    },
    /// Browse the case in a read-only local web viewer.
    Serve {
        #[arg(value_parser = existing_case)]
        case_dir: PathBuf,
        #[arg(long, default_value_t = 8765, value_parser = clap::value_parser!(u16).range(1..))]
        port: u16,
        /// Any other address shows the case to your network, without a login.
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// PEM file of extra trusted TSA roots, e.g. FreeTSA's.
        #[arg(long, value_name = "PEM", value_parser = pem_bundle)]
        ca_bundle: Option<Roots>,
    },
}

fn existing_case(path: &str) -> Result<PathBuf, String> {
    let case_dir = PathBuf::from(path);
    let database = case_dir.join("case.db");
    if case::is_link(&database) || !database.is_file() {
        return Err(format!("no case.db in {path}"));
    }
    Ok(case_dir)
}

fn pem_bundle(path: &str) -> Result<Roots, String> {
    Roots::load(Some(Path::new(path))).map_err(|e| format!("{e:#}"))
}

fn verify(case_dir: &Path, roots: &Roots) -> Result<ExitCode> {
    let verdicts = case::verify_case(case_dir, &case::read_index(case_dir)?, roots);
    let mut problems = Problems::default();
    let mut timestamped = 0;
    for verdict in &verdicts {
        if let Some(signed_at) = verdict.signed_at {
            timestamped += 1;
            // Shown because a forger can always get a fresh timestamp, just not an old one.
            println!(
                "TIMESTAMPED {} {}",
                signed_at.to_rfc3339(),
                verdict.folder.display()
            );
        }
        if let Some(error) = &verdict.timestamp_error {
            eprintln!("{}: {error}", verdict.folder.join(case::TSR).display());
        }
        for (path, problem) in verdict.problems.iter() {
            problems.set(path.clone(), problem);
        }
    }
    for (path, problem) in problems.iter() {
        println!("{problem} {}", path.display());
    }
    if problems.is_empty() {
        println!(
            "OK: {} artifact(s) verified, {timestamped} timestamped",
            verdicts.len()
        );
        return Ok(ExitCode::SUCCESS);
    }
    println!("FAILED: {} problem(s)", problems.iter().count());
    Ok(ExitCode::FAILURE)
}

fn main() -> Result<ExitCode> {
    let or_mozilla = |bundle: Option<Roots>| bundle.map_or_else(|| Roots::load(None), Ok);
    match Cli::parse() {
        Cli::Verify {
            case_dir,
            ca_bundle,
        } => verify(&case_dir, &or_mozilla(ca_bundle)?),
        Cli::Serve {
            case_dir,
            port,
            host,
            ca_bundle,
        } => {
            web::serve(&case_dir, &host, port, or_mozilla(ca_bundle)?)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}
