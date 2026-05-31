use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

mod engine;
mod finding;
mod profile;
mod report;
mod rules;

use profile::Target;

#[derive(Parser, Debug)]
#[command(
    name = "pen-tester",
    version,
    about = "Deterministic penetration tester, security control auditor, and source code reviewer"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,

    /// Output directory for reports
    #[arg(long, global = true, default_value = "reports")]
    out: PathBuf,

    /// Report formats to emit
    #[arg(long, global = true, value_enum, default_value_t = Format::Both)]
    format: Format,

    /// Frameworks to map findings against (display-only)
    #[arg(long, global = true, default_value = "OWASP,NIST,ISO")]
    framework: String,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Assess a live website by URL
    Website {
        /// Target URL (e.g. https://example.com)
        url: String,
        #[arg(long)]
        scope: Option<String>,
    },
    /// Assess a Claude skill (path to folder containing SKILL.md)
    Skill {
        path: PathBuf,
        #[arg(long)]
        scope: Option<String>,
    },
    /// Review a source-code target (file or directory)
    Code {
        path: PathBuf,
        #[arg(long)]
        scope: Option<String>,
    },
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum Format {
    Html,
    Md,
    Both,
    Json,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    std::fs::create_dir_all(&cli.out)?;

    let (target, target_name, scope_str) = match &cli.cmd {
        Cmd::Website { url, scope } => {
            eprintln!("[1/3] Profiling website: {url}");
            let p = profile::website::profile(url).await?;
            (
                Target::Website(p),
                url.clone(),
                scope.clone().unwrap_or_else(|| "Single GET + passive scan".to_string()),
            )
        }
        Cmd::Skill { path, scope } => {
            eprintln!("[1/3] Profiling Claude skill: {}", path.display());
            let p = profile::skill::profile(path)?;
            let name = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            (
                Target::Skill(p),
                name,
                scope.clone().unwrap_or_else(|| "SKILL.md + bundled assets".to_string()),
            )
        }
        Cmd::Code { path, scope } => {
            eprintln!("[1/3] Profiling source code: {}", path.display());
            if !path.exists() {
                return Err(anyhow!(
                    "code path does not exist: {}",
                    path.display()
                ));
            }
            let p = profile::code::profile(path)?;
            let name = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            (
                Target::Code(p),
                name,
                scope.clone().unwrap_or_else(|| "Full ruleset".to_string()),
            )
        }
    };

    eprintln!("[2/3] Evaluating rules");
    let assessment = engine::evaluate(&target);
    eprintln!(
        "      {} compliant, {} non-compliant, {} partial, {} not-applicable",
        assessment.summary.compliant,
        assessment.summary.non_compliant,
        assessment.summary.partial,
        assessment.summary.na,
    );

    eprintln!("[3/3] Rendering reports");
    let ctx = report::ReportContext {
        target_kind: target.kind(),
        target_name: target_name.clone(),
        framework: cli.framework.clone(),
        scope: scope_str,
        out_dir: cli.out.clone(),
    };

    match cli.format {
        Format::Html => {
            let p = report::html::write(&ctx, &assessment)?;
            println!("HTML report:     {}", p.display());
        }
        Format::Md => {
            let p = report::markdown::write(&ctx, &assessment)?;
            println!("Markdown report: {}", p.display());
        }
        Format::Json => {
            let p = report::json::write(&ctx, &assessment)?;
            println!("JSON report:     {}", p.display());
        }
        Format::Both => {
            let h = report::html::write(&ctx, &assessment)?;
            let m = report::markdown::write(&ctx, &assessment)?;
            let j = report::json::write(&ctx, &assessment)?;
            println!("HTML report:     {}", h.display());
            println!("Markdown report: {}", m.display());
            println!("JSON report:     {}", j.display());
        }
    }

    Ok(())
}
