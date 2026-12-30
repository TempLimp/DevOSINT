//! Standalone verifier and read-only viewer for cases made by Python evault.

mod case;
mod exif;
mod gui;
mod timestamp;
mod web;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand};

use case::Problems;
use timestamp::Roots;

#[derive(Parser)]
#[command(version, about, args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    /// Case to show in a window of its own. Without one, the program asks for a folder.
    case_dir: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Command {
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
    case::check_case(Path::new(path)).map(|()| path.into())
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
    let cli = Cli::parse();
    match cli.command {
        None => Ok(gui::run(cli.case_dir)),
        Some(Command::Verify {
            case_dir,
            ca_bundle,
        }) => verify(&case_dir, &or_mozilla(ca_bundle)?),
        Some(Command::Serve {
            case_dir,
            port,
            host,
            ca_bundle,
        }) => {
            web::serve(&case_dir, &host, port, or_mozilla(ca_bundle)?, false)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dragged_folder_opens_the_window_and_commands_stay_commands() {
        let parse = |args: &[&str]| Cli::try_parse_from([&["evault-verify"], args].concat());

        let double_click = parse(&[]).unwrap();
        assert!(double_click.command.is_none() && double_click.case_dir.is_none());
        let dragged = parse(&[r"D:\cases\قضية 7"]).unwrap();
        assert!(dragged.command.is_none());
        assert_eq!(dragged.case_dir.unwrap(), Path::new(r"D:\cases\قضية 7"));

        for command in ["verify", "serve"] {
            assert!(parse(&[command]).is_err(), "{command} needs a folder");
            let error = parse(&[command, "no such case"]).err().unwrap().to_string();
            assert!(error.contains("no case.db in no such case"), "{error}");
        }
        assert!(parse(&["one folder", "another folder"]).is_err());
    }
}
