use std::sync::Arc;

use anyhow::{bail, Result};

use crate::{
    config::AppConfig,
    rules::RuleSet,
    scanner::{scan_target, ScanOptions},
};

pub async fn run_cli(args: &[String], config: AppConfig, rules: Arc<RuleSet>) -> Result<()> {
    let Some(target) = args.first() else {
        bail!(
            "usage: rulescan-backend scan <url> [--max-pages N] [--active --authorized] [--json]"
        );
    };

    let mut max_pages = 10usize;
    let mut active_checks = false;
    let mut authorized = false;
    let mut json = false;
    let mut index = 1usize;

    while index < args.len() {
        match args[index].as_str() {
            "--max-pages" => {
                let Some(value) = args.get(index + 1) else {
                    bail!("--max-pages requires a value");
                };
                max_pages = value.parse()?;
                index += 2;
            }
            "--active" => {
                active_checks = true;
                index += 1;
            }
            "--authorized" => {
                authorized = true;
                index += 1;
            }
            "--json" => {
                json = true;
                index += 1;
            }
            other => bail!("unknown option: {other}"),
        }
    }

    if active_checks && !authorized {
        bail!("--active requires --authorized");
    }

    let options = ScanOptions {
        max_pages: config.clamp_pages(Some(max_pages)),
        active_checks,
        engine: "rulescan".to_string(),
        custom_headers: Default::default(),
        login: None,
        secondary_login: None,
    };
    let report = scan_target(target, options, &rules, &config).await?;

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("Target: {}", report.target);
        println!("Pages: {}", report.pages.len());
        println!("Findings: {}", report.findings.len());
        for finding in report.findings {
            println!(
                "- [{}] {} ({}) {}",
                finding.severity, finding.title, finding.confidence, finding.url
            );
        }
    }

    Ok(())
}
