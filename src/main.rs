use std::env;
use std::path::PathBuf;
use std::process;

use ai_app_prod_rescue::{format_json_report, format_markdown_report, scan_repository};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut target: Option<PathBuf> = None;
    let mut json_out = false;

    for arg in &args {
        match arg.as_str() {
            "--json" => json_out = true,
            "-h" | "--help" => {
                println!("Usage: ai-app-prod-rescue [target_dir] [--json]");
                process::exit(0);
            }
            s if s.starts_with('-') => {
                eprintln!("Unknown flag: {s}");
                eprintln!("Usage: ai-app-prod-rescue [target_dir] [--json]");
                process::exit(2);
            }
            path => {
                if target.is_some() {
                    eprintln!("Too many positional arguments: '{path}'");
                    eprintln!("Usage: ai-app-prod-rescue [target_dir] [--json]");
                    process::exit(2);
                }
                target = Some(PathBuf::from(path));
            }
        }
    }

    let raw_target = target.unwrap_or_else(|| PathBuf::from("."));
    let resolved = raw_target.canonicalize().unwrap_or_else(|e| {
        eprintln!("Invalid target path '{}': {e}", raw_target.display());
        process::exit(2);
    });

    let report = scan_repository(&resolved).unwrap_or_else(|e| {
        eprintln!("Scan failed: {e}");
        process::exit(2);
    });

    if json_out {
        print!("{}", format_json_report(&report));
    } else {
        print!("{}", format_markdown_report(&report));
    }

    process::exit(if report.p0_count > 0 { 1 } else { 0 });
}
