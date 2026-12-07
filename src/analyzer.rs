//! Core security log analysis.
//!
//! This module contains the parsing and detection logic that was originally
//! embedded in `analyze_logs`. It produces a structured [`AnalysisResult`]
//! that is shared by both the CLI report and the interactive TUI, so both
//! front-ends always show the same, real results.

use std::collections::HashMap;

/// An IP address is flagged as suspicious at this many failed attempts.
pub const SUSPICIOUS_THRESHOLD: u32 = 3;

/// Outcome of a single login attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginStatus {
    Success,
    Failed,
}

impl LoginStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            LoginStatus::Success => "SUCCESS",
            LoginStatus::Failed => "FAILED",
        }
    }
}

/// One valid login record parsed from the log file.
#[derive(Debug, Clone)]
pub struct LogRecord {
    pub timestamp: String,
    pub ip: String,
    pub status: LoginStatus,
}

/// Overall security status of the analyzed log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityStatus {
    Normal,
    Warning,
}

impl SecurityStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            SecurityStatus::Normal => "NORMAL",
            SecurityStatus::Warning => "WARNING",
        }
    }
}

/// Structured result of analyzing a log file.
#[derive(Debug, Clone, Default)]
pub struct AnalysisResult {
    /// Every valid record, in file order.
    pub records: Vec<LogRecord>,
    /// Number of non-empty lines that were ignored (malformed / unknown status).
    pub skipped_lines: usize,
    pub total: u32,
    pub successful: u32,
    pub failed: u32,
    /// Failed attempts per IP, sorted by IP address.
    pub failed_by_ip: Vec<(String, u32)>,
    /// IPs with `>= SUSPICIOUS_THRESHOLD` failed attempts, sorted by IP address.
    pub suspicious: Vec<(String, u32)>,
}

impl AnalysisResult {
    pub fn security_status(&self) -> SecurityStatus {
        if self.suspicious.is_empty() {
            SecurityStatus::Normal
        } else {
            SecurityStatus::Warning
        }
    }

    /// Failed logins as a ratio of all attempts (0.0 when there are none).
    pub fn failure_rate(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.failed as f64 / self.total as f64
        }
    }

    /// Number of distinct IP addresses seen in valid records.
    pub fn unique_ips(&self) -> usize {
        let mut ips: Vec<&str> = self.records.iter().map(|r| r.ip.as_str()).collect();
        ips.sort_unstable();
        ips.dedup();
        ips.len()
    }

    pub fn is_suspicious(&self, ip: &str) -> bool {
        self.suspicious.iter().any(|(s, _)| s == ip)
    }
}

/// Render the plain-text security report (the original CLI output format).
pub fn format_report(result: &AnalysisResult) -> String {
    let mut report = String::new();

    report.push_str("SECURITY LOG ANALYSIS REPORT\n");
    report.push_str("============================\n\n");
    report.push_str(&format!("Total Login Attempts: {}\n", result.total));
    report.push_str(&format!("Successful Logins: {}\n", result.successful));
    report.push_str(&format!("Failed Logins: {}\n\n", result.failed));
    report.push_str("Suspicious IP Addresses:\n");

    if result.suspicious.is_empty() {
        report.push_str("No suspicious activity detected.\n");
    } else {
        for (ip, count) in &result.suspicious {
            report.push_str(&format!("{} - {} failed attempts\n", ip, count));
        }
    }

    report.push_str(&format!(
        "\nSecurity Status: {}\n",
        result.security_status().as_str()
    ));

    report
}

/// Parse and analyze raw log content.
///
/// Each line must have the form `timestamp,ip,STATUS` where STATUS is
/// `SUCCESS` or `FAILED`. Empty lines are ignored; malformed lines and
/// unknown statuses are skipped (and counted in `skipped_lines`).
pub fn analyze(content: &str) -> AnalysisResult {
    let mut result = AnalysisResult::default();
    let mut failed_by_ip: HashMap<String, u32> = HashMap::new();

    for line in content.lines() {
        if line.trim().is_empty() {
            continue;
        }

        let fields: Vec<&str> = line.split(',').collect();

        if fields.len() != 3 {
            result.skipped_lines += 1;
            continue;
        }

        let timestamp = fields[0].trim();
        let ip = fields[1].trim();
        let status = fields[2].trim();

        let status = match status {
            "SUCCESS" => {
                result.total += 1;
                result.successful += 1;
                LoginStatus::Success
            }
            "FAILED" => {
                result.total += 1;
                result.failed += 1;
                *failed_by_ip.entry(ip.to_string()).or_insert(0) += 1;
                LoginStatus::Failed
            }
            _ => {
                result.skipped_lines += 1;
                continue;
            }
        };

        result.records.push(LogRecord {
            timestamp: timestamp.to_string(),
            ip: ip.to_string(),
            status,
        });
    }

    let mut failed_by_ip: Vec<(String, u32)> = failed_by_ip.into_iter().collect();
    failed_by_ip.sort_by(|a, b| a.0.cmp(&b.0));

    result.suspicious = failed_by_ip
        .iter()
        .filter(|(_, count)| *count >= SUSPICIOUS_THRESHOLD)
        .cloned()
        .collect();
    result.failed_by_ip = failed_by_ip;

    result
}
