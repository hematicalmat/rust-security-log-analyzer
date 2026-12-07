//! Interactive TUI application state and event loop.

use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::widgets::TableState;

use crate::analyzer::{self, AnalysisResult, LoginStatus};
use crate::selftest::{self, SELF_TESTS, TestOutcome};
use crate::{REPORT_PATH, ui};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Dashboard,
    LogAnalysis,
    SuspiciousIps,
    Testing,
}

impl Tab {
    pub const ALL: [Tab; 4] = [
        Tab::Dashboard,
        Tab::LogAnalysis,
        Tab::SuspiciousIps,
        Tab::Testing,
    ];

    pub fn title(&self) -> &'static str {
        match self {
            Tab::Dashboard => "Dashboard",
            Tab::LogAnalysis => "Log Analysis",
            Tab::SuspiciousIps => "Suspicious IPs",
            Tab::Testing => "Testing",
        }
    }

    pub fn index(&self) -> usize {
        Tab::ALL.iter().position(|t| t == self).unwrap_or(0)
    }

    fn next(self) -> Tab {
        Tab::ALL[(self.index() + 1) % Tab::ALL.len()]
    }

    fn prev(self) -> Tab {
        Tab::ALL[(self.index() + Tab::ALL.len() - 1) % Tab::ALL.len()]
    }
}

/// Which records are shown in the Log Analysis table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordFilter {
    All,
    Success,
    Failed,
    Suspicious,
}

impl RecordFilter {
    pub fn label(&self) -> &'static str {
        match self {
            RecordFilter::All => "ALL",
            RecordFilter::Success => "SUCCESS",
            RecordFilter::Failed => "FAILED",
            RecordFilter::Suspicious => "SUSPICIOUS IPs",
        }
    }

    fn next(self) -> RecordFilter {
        match self {
            RecordFilter::All => RecordFilter::Success,
            RecordFilter::Success => RecordFilter::Failed,
            RecordFilter::Failed => RecordFilter::Suspicious,
            RecordFilter::Suspicious => RecordFilter::All,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    Info,
    Success,
    Error,
}

/// State of the background `cargo test` run.
pub enum CargoTestState {
    Idle,
    Running { started: Instant },
    Finished { success: bool, output: Vec<String>, elapsed: Duration },
}

/// Metadata about the currently loaded file.
pub struct LoadInfo {
    pub bytes: usize,
    pub lines: usize,
    pub load_count: u32,
}

pub struct App {
    pub running: bool,
    pub tab: Tab,
    pub log_path: PathBuf,
    pub analysis: Option<AnalysisResult>,
    pub load_info: Option<LoadInfo>,
    pub message: Option<(String, MessageKind)>,
    pub show_help: bool,
    pub tick: u64,

    pub filter: RecordFilter,
    pub records_state: TableState,
    pub suspicious_state: TableState,
    pub tests_state: TableState,

    pub self_test_results: Option<Vec<TestOutcome>>,
    pub cargo_test: CargoTestState,
    pub cargo_scroll: u16,
    cargo_rx: Option<Receiver<(bool, Vec<String>)>>,
}

impl App {
    pub fn new(log_path: PathBuf) -> Self {
        let mut tests_state = TableState::default();
        tests_state.select(Some(0));
        let mut app = App {
            running: true,
            tab: Tab::Dashboard,
            log_path,
            analysis: None,
            load_info: None,
            message: Some((
                "Press [L] to load/reload the security log.".into(),
                MessageKind::Info,
            )),
            show_help: false,
            tick: 0,
            filter: RecordFilter::All,
            records_state: TableState::default(),
            suspicious_state: TableState::default(),
            tests_state,
            self_test_results: Some(selftest::run_all()),
            cargo_test: CargoTestState::Idle,
            cargo_scroll: 0,
            cargo_rx: None,
        };
        app.load_logs();
        app
    }

    fn set_message(&mut self, text: impl Into<String>, kind: MessageKind) {
        self.message = Some((text.into(), kind));
    }

    /// Read the log file from disk and run the real analysis on it.
    pub fn load_logs(&mut self) {
        match fs::read_to_string(&self.log_path) {
            Ok(content) => {
                let result = analyzer::analyze(&content);
                let load_count = self.load_info.as_ref().map_or(0, |l| l.load_count) + 1;
                self.load_info = Some(LoadInfo {
                    bytes: content.len(),
                    lines: content.lines().count(),
                    load_count,
                });
                let msg = format!(
                    "Loaded {} — {} attempts analyzed, {} suspicious IP(s), status {}.",
                    self.log_path.display(),
                    result.total,
                    result.suspicious.len(),
                    result.security_status().as_str()
                );
                self.records_state
                    .select(if result.records.is_empty() { None } else { Some(0) });
                self.suspicious_state
                    .select(if result.suspicious.is_empty() { None } else { Some(0) });
                self.analysis = Some(result);
                self.set_message(msg, MessageKind::Success);
            }
            Err(err) => {
                self.set_message(
                    format!("Failed to read {}: {err}", self.log_path.display()),
                    MessageKind::Error,
                );
            }
        }
    }

    /// Write the classic text report (same format as the CLI).
    fn export_report(&mut self) {
        let Some(result) = &self.analysis else {
            self.set_message("Nothing to export — load the log file first [L].", MessageKind::Error);
            return;
        };
        let report = analyzer::format_report(result);
        let outcome = std::path::Path::new(REPORT_PATH)
            .parent()
            .map_or(Ok(()), fs::create_dir_all)
            .and_then(|_| fs::write(REPORT_PATH, report));
        match outcome {
            Ok(()) => self.set_message(format!("Report saved to {REPORT_PATH}"), MessageKind::Success),
            Err(err) => self.set_message(format!("Failed to write report: {err}"), MessageKind::Error),
        }
    }

    pub fn filtered_records(&self) -> Vec<&analyzer::LogRecord> {
        let Some(result) = &self.analysis else {
            return Vec::new();
        };
        result
            .records
            .iter()
            .filter(|r| match self.filter {
                RecordFilter::All => true,
                RecordFilter::Success => r.status == LoginStatus::Success,
                RecordFilter::Failed => r.status == LoginStatus::Failed,
                RecordFilter::Suspicious => result.is_suspicious(&r.ip),
            })
            .collect()
    }

    /// Suspicious IPs ranked by failed attempts (desc), then IP.
    pub fn ranked_suspicious(&self) -> Vec<(String, u32)> {
        let mut list = self
            .analysis
            .as_ref()
            .map(|a| a.suspicious.clone())
            .unwrap_or_default();
        list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        list
    }

    fn run_self_tests(&mut self) {
        let results = selftest::run_all();
        let passed = results.iter().filter(|r| r.passed).count();
        let total = results.len();
        let kind = if passed == total {
            MessageKind::Success
        } else {
            MessageKind::Error
        };
        self.self_test_results = Some(results);
        self.set_message(format!("Built-in tests: {passed}/{total} passed."), kind);
    }

    /// Run the real `cargo test` suite in a background thread.
    fn run_cargo_test(&mut self) {
        if matches!(self.cargo_test, CargoTestState::Running { .. }) {
            self.set_message("cargo test is already running…", MessageKind::Info);
            return;
        }
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let result = Command::new("cargo")
                .args(["test", "--color", "never"])
                .output();
            let message = match result {
                Ok(out) => {
                    let mut lines: Vec<String> = String::from_utf8_lossy(&out.stderr)
                        .lines()
                        .chain(String::from_utf8_lossy(&out.stdout).lines())
                        .map(str::to_owned)
                        .filter(|l| !l.trim().is_empty())
                        .collect();
                    if lines.is_empty() {
                        lines.push("(no output)".into());
                    }
                    (out.status.success(), lines)
                }
                Err(err) => (false, vec![format!("Could not launch cargo: {err}")]),
            };
            let _ = tx.send(message);
        });
        self.cargo_rx = Some(rx);
        self.cargo_scroll = 0;
        self.cargo_test = CargoTestState::Running { started: Instant::now() };
        self.set_message("Running `cargo test` in the background…", MessageKind::Info);
    }

    fn poll_background(&mut self) {
        let Some(rx) = &self.cargo_rx else { return };
        match rx.try_recv() {
            Ok((success, output)) => {
                let elapsed = match self.cargo_test {
                    CargoTestState::Running { started } => started.elapsed(),
                    _ => Duration::ZERO,
                };
                self.cargo_test = CargoTestState::Finished { success, output, elapsed };
                self.cargo_rx = None;
                if success {
                    self.set_message("cargo test finished: all tests passed.", MessageKind::Success);
                } else {
                    self.set_message("cargo test finished with failures.", MessageKind::Error);
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.cargo_rx = None;
                self.cargo_test = CargoTestState::Idle;
                self.set_message("cargo test worker stopped unexpectedly.", MessageKind::Error);
            }
        }
    }

    fn handle_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.running = false;
            return;
        }
        if self.show_help {
            // Any key closes the help overlay; q still quits.
            match key.code {
                KeyCode::Char('q') | KeyCode::Char('Q') => self.running = false,
                _ => self.show_help = false,
            }
            return;
        }

        match key.code {
            KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => self.running = false,
            KeyCode::Char('?') | KeyCode::Char('h') | KeyCode::F(1) => self.show_help = true,
            KeyCode::Tab | KeyCode::Right => self.tab = self.tab.next(),
            KeyCode::BackTab | KeyCode::Left => self.tab = self.tab.prev(),
            KeyCode::Char('1') => self.tab = Tab::Dashboard,
            KeyCode::Char('2') => self.tab = Tab::LogAnalysis,
            KeyCode::Char('3') => self.tab = Tab::SuspiciousIps,
            KeyCode::Char('4') => self.tab = Tab::Testing,
            KeyCode::Char('l') | KeyCode::Char('L') => self.load_logs(),
            KeyCode::Char('e') | KeyCode::Char('E') => self.export_report(),
            KeyCode::Char('f') | KeyCode::Char('F') if self.tab == Tab::LogAnalysis => {
                self.filter = self.filter.next();
                let empty = self.filtered_records().is_empty();
                self.records_state.select(if empty { None } else { Some(0) });
            }
            KeyCode::Char('r') | KeyCode::Char('R') if self.tab == Tab::Testing => {
                self.run_self_tests()
            }
            KeyCode::Char('c') | KeyCode::Char('C') if self.tab == Tab::Testing => {
                self.run_cargo_test()
            }
            KeyCode::Down | KeyCode::Char('j') => self.scroll(1),
            KeyCode::Up | KeyCode::Char('k') => self.scroll(-1),
            KeyCode::PageDown => self.scroll(10),
            KeyCode::PageUp => self.scroll(-10),
            KeyCode::Home | KeyCode::Char('g') => self.scroll(i32::MIN / 2),
            KeyCode::End | KeyCode::Char('G') => self.scroll(i32::MAX / 2),
            _ => {}
        }
    }

    fn scroll(&mut self, delta: i32) {
        fn move_sel(state: &mut TableState, len: usize, delta: i32) {
            if len == 0 {
                state.select(None);
                return;
            }
            let cur = state.selected().unwrap_or(0) as i64;
            let next = (cur + delta as i64).clamp(0, len as i64 - 1);
            state.select(Some(next as usize));
        }
        match self.tab {
            Tab::Dashboard => {}
            Tab::LogAnalysis => {
                let len = self.filtered_records().len();
                move_sel(&mut self.records_state, len, delta);
            }
            Tab::SuspiciousIps => {
                let len = self.analysis.as_ref().map_or(0, |a| a.suspicious.len());
                move_sel(&mut self.suspicious_state, len, delta);
            }
            Tab::Testing => {
                // Up/Down select a test case; PageUp/PageDown scroll cargo output.
                if delta.abs() == 1 {
                    move_sel(&mut self.tests_state, SELF_TESTS.len(), delta);
                } else {
                    let max = match &self.cargo_test {
                        CargoTestState::Finished { output, .. } => output.len() as i64,
                        _ => 0,
                    };
                    let next = (self.cargo_scroll as i64 + delta as i64).clamp(0, max.max(0));
                    self.cargo_scroll = next as u16;
                }
            }
        }
    }
}

/// Launch the TUI. The terminal is always restored, even on error or panic.
pub fn run(log_path: PathBuf) -> io::Result<()> {
    let mut terminal = ratatui::init();
    let result = event_loop(&mut terminal, App::new(log_path));
    ratatui::restore();
    result
}

fn event_loop(terminal: &mut DefaultTerminal, mut app: App) -> io::Result<()> {
    let tick_rate = Duration::from_millis(200);
    while app.running {
        terminal.draw(|frame| ui::draw(frame, &mut app))?;
        if event::poll(tick_rate)? {
            if let Event::Key(key) = event::read()? {
                app.handle_key(key);
            }
        }
        app.poll_background();
        app.tick = app.tick.wrapping_add(1);
    }
    Ok(())
}
