mod analyzer;
mod app;
mod selftest;
mod ui;

use std::fs;
use std::io::IsTerminal;
use std::path::PathBuf;

pub const DEFAULT_LOG_PATH: &str = "data/security_logs.txt";
pub const REPORT_PATH: &str = "reports/security_report.txt";

/// Analyze raw log content and return the plain-text security report.
///
/// The parsing/detection logic lives in `analyzer::analyze`; this function
/// keeps the original signature and output format used by the CLI and tests.
fn analyze_logs(content: &str) -> String {
    analyzer::format_report(&analyzer::analyze(content))
}

/// Original command-line behaviour: print the report and save it to disk.
fn run_cli(log_path: &PathBuf) {
    let content = fs::read_to_string(log_path).expect("Failed to read security log file");

    let report = analyze_logs(&content);

    println!("{}", report);

    fs::write(REPORT_PATH, &report).expect("Failed to generate security report");

    println!("Report saved to {}", REPORT_PATH);
}

fn print_usage() {
    println!(
        "Rust Security Log Analyzer

USAGE:
    cargo run [-- OPTIONS]

OPTIONS:
    --tui            Launch the interactive terminal dashboard (default in a terminal)
    --cli            Print the classic text report and save it to {REPORT_PATH}
    --file <PATH>    Log file to analyze (default: {DEFAULT_LOG_PATH})
    -h, --help       Show this help"
    );
}

enum Mode {
    Auto,
    Tui,
    Cli,
}

fn main() {
    let mut mode = Mode::Auto;
    let mut log_path = PathBuf::from(DEFAULT_LOG_PATH);

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--cli" => mode = Mode::Cli,
            "--tui" => mode = Mode::Tui,
            "--file" | "-f" => match args.next() {
                Some(path) => log_path = PathBuf::from(path),
                None => {
                    eprintln!("error: --file requires a path");
                    std::process::exit(2);
                }
            },
            "-h" | "--help" => {
                print_usage();
                return;
            }
            other => {
                eprintln!("error: unknown argument '{other}'\n");
                print_usage();
                std::process::exit(2);
            }
        }
    }

    let use_tui = match mode {
        Mode::Tui => true,
        Mode::Cli => false,
        // Fall back to the classic report when output is piped/redirected.
        Mode::Auto => std::io::stdout().is_terminal(),
    };

    if use_tui {
        if let Err(err) = app::run(log_path) {
            eprintln!("TUI error: {err}");
            std::process::exit(1);
        }
    } else {
        run_cli(&log_path);
    }
}

#[cfg(test)]
mod tests {
    use super::analyze_logs;

    #[test]
    fn detects_failed_login_attempts() {
        let logs = "\
2026-12-06 08:00:00,192.168.1.10,SUCCESS
2026-12-06 08:01:00,192.168.1.15,FAILED
2026-12-06 08:02:00,192.168.1.15,FAILED";

        let report = analyze_logs(logs);

        assert!(report.contains("Total Login Attempts: 3"));
        assert!(report.contains("Successful Logins: 1"));
        assert!(report.contains("Failed Logins: 2"));
    }

    #[test]
    fn detects_suspicious_ip() {
        let logs = "\
2026-12-06 08:00:00,192.168.1.15,FAILED
2026-12-06 08:01:00,192.168.1.15,FAILED
2026-12-06 08:02:00,192.168.1.15,FAILED";

        let report = analyze_logs(logs);

        assert!(report.contains("192.168.1.15 - 3 failed attempts"));
        assert!(report.contains("Security Status: WARNING"));
    }

    #[test]
    fn detects_normal_security_status() {
        let logs = "\
2026-12-06 08:00:00,192.168.1.10,SUCCESS
2026-12-06 08:01:00,192.168.1.15,FAILED";

        let report = analyze_logs(logs);

        assert!(report.contains("Security Status: NORMAL"));
    }
}
