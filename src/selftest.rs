//! In-app test runner for the Testing panel.
//!
//! These cases mirror the three `#[test]` functions in `main.rs` one-to-one
//! (same input logs, same assertions) and execute them against the real
//! `analyze_logs` function, so the TUI can show live PASS/FAIL results
//! without needing `cargo test`. The original unit tests are untouched and
//! still run with `cargo test`.

use crate::analyze_logs;

pub struct SelfTest {
    pub name: &'static str,
    pub description: &'static str,
    pub input: &'static str,
    pub expected: &'static [&'static str],
}

pub struct AssertionResult {
    pub expected: &'static str,
    pub passed: bool,
}

pub struct TestOutcome {
    pub passed: bool,
    pub assertions: Vec<AssertionResult>,
}

pub const SELF_TESTS: &[SelfTest] = &[
    SelfTest {
        name: "detects_failed_login_attempts",
        description: "Counts total, successful and failed logins",
        input: "\
2026-12-06 08:00:00,192.168.1.10,SUCCESS
2026-12-06 08:01:00,192.168.1.15,FAILED
2026-12-06 08:02:00,192.168.1.15,FAILED",
        expected: &[
            "Total Login Attempts: 3",
            "Successful Logins: 1",
            "Failed Logins: 2",
        ],
    },
    SelfTest {
        name: "detects_suspicious_ip",
        description: "Flags an IP with 3 failed attempts and raises WARNING",
        input: "\
2026-12-06 08:00:00,192.168.1.15,FAILED
2026-12-06 08:01:00,192.168.1.15,FAILED
2026-12-06 08:02:00,192.168.1.15,FAILED",
        expected: &[
            "192.168.1.15 - 3 failed attempts",
            "Security Status: WARNING",
        ],
    },
    SelfTest {
        name: "detects_normal_security_status",
        description: "Reports NORMAL when no IP reaches the threshold",
        input: "\
2026-12-06 08:00:00,192.168.1.10,SUCCESS
2026-12-06 08:01:00,192.168.1.15,FAILED",
        expected: &["Security Status: NORMAL"],
    },
];

impl SelfTest {
    pub fn run(&self) -> TestOutcome {
        let report = analyze_logs(self.input);
        let assertions: Vec<AssertionResult> = self
            .expected
            .iter()
            .map(|expected| AssertionResult {
                expected,
                passed: report.contains(expected),
            })
            .collect();
        TestOutcome {
            passed: assertions.iter().all(|a| a.passed),
            assertions,
        }
    }
}

pub fn run_all() -> Vec<TestOutcome> {
    SELF_TESTS.iter().map(SelfTest::run).collect()
}
