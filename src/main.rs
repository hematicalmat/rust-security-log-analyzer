use std::collections::HashMap;
use std::fs;

fn analyze_logs(content: &str) -> String {
    let mut total = 0;
    let mut successful = 0;
    let mut failed = 0;
    let mut failed_by_ip: HashMap<String, u32> = HashMap::new();

    for line in content.lines() {
        if line.trim().is_empty() {
            continue;
        }

        let fields: Vec<&str> = line.split(',').collect();

        if fields.len() != 3 {
            continue;
        }

        let ip = fields[1].trim();
        let status = fields[2].trim();

        match status {
            "SUCCESS" => {
                total += 1;
                successful += 1;
            }
            "FAILED" => {
                total += 1;
                failed += 1;
                *failed_by_ip.entry(ip.to_string()).or_insert(0) += 1;
            }
            _ => continue,
        }
    }

    let mut suspicious: Vec<_> = failed_by_ip
        .iter()
        .filter(|(_, count)| **count >= 3)
        .collect();

    suspicious.sort_by(|a, b| a.0.cmp(b.0));

    let mut report = String::new();

    report.push_str("SECURITY LOG ANALYSIS REPORT\n");
    report.push_str("============================\n\n");
    report.push_str(&format!("Total Login Attempts: {}\n", total));
    report.push_str(&format!("Successful Logins: {}\n", successful));
    report.push_str(&format!("Failed Logins: {}\n\n", failed));
    report.push_str("Suspicious IP Addresses:\n");

    if suspicious.is_empty() {
        report.push_str("No suspicious activity detected.\n");
    } else {
        for (ip, count) in &suspicious {
            report.push_str(&format!("{} - {} failed attempts\n", ip, count));
        }
    }

    let security_status = if suspicious.is_empty() {
        "NORMAL"
    } else {
        "WARNING"
    };

    report.push_str(&format!("\nSecurity Status: {}\n", security_status));

    report
}

fn main() {
    let content =
        fs::read_to_string("data/security_logs.txt").expect("Failed to read security log file");

    let report = analyze_logs(&content);

    println!("{}", report);

    fs::write("reports/security_report.txt", &report).expect("Failed to generate security report");

    println!("Report saved to reports/security_report.txt");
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
