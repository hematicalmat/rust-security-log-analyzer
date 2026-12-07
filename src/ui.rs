//! Minimalist Ratatui rendering for the Rust Security Log Analyzer TUI.
//!
//! Clean dark terminal theme with muted borders, generous spacing,
//! and restrained accent colors reserved for status and active selection.

use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Clear, Padding, Paragraph, Row, Table, Tabs, Wrap,
};

use crate::analyzer::{LoginStatus, SUSPICIOUS_THRESHOLD, SecurityStatus};
use crate::app::{App, CargoTestState, MessageKind, Tab};
use crate::selftest::SELF_TESTS;

// Restrained dark palette
const BG: Color = Color::Rgb(13, 17, 23);
const BG_SELECT: Color = Color::Rgb(28, 35, 45);
const BORDER: Color = Color::Rgb(48, 54, 61);
const TEXT: Color = Color::Rgb(230, 237, 243);
const MUTED: Color = Color::Rgb(125, 133, 144);
const ACCENT: Color = Color::Rgb(88, 166, 255);
const OK: Color = Color::Rgb(63, 185, 80);
const WARN: Color = Color::Rgb(210, 153, 34);
const ALERT: Color = Color::Rgb(248, 81, 73);

pub fn draw(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    frame.render_widget(Block::default().style(Style::default().bg(BG)), area);

    let root = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([
            Constraint::Length(1), // Title + status
            Constraint::Length(2), // Tabs + divider
            Constraint::Min(8),    // Active view
            Constraint::Length(1), // Status message
            Constraint::Length(1), // Minimal key hints
        ])
        .split(area);

    render_header(frame, app, root[0]);
    render_tabs(frame, app, root[1]);

    match app.tab {
        Tab::Dashboard => render_dashboard(frame, app, root[2]),
        Tab::LogAnalysis => render_log_analysis(frame, app, root[2]),
        Tab::SuspiciousIps => render_suspicious_ips(frame, app, root[2]),
        Tab::Testing => render_testing(frame, app, root[2]),
    }

    render_status_bar(frame, app, root[3]);
    render_footer(frame, app, root[4]);

    if app.show_help {
        render_help_overlay(frame, area);
    }
}

fn minimal_block<'a>(title: impl Into<String>) -> Block<'a> {
    Block::default()
        .title(Span::styled(
            format!(" {} ", title.into()),
            Style::default().fg(MUTED),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Plain)
        .border_style(Style::default().fg(BORDER))
        .padding(Padding::horizontal(1))
        .style(Style::default().bg(BG).fg(TEXT))
}

fn render_header(frame: &mut Frame, app: &App, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(28), Constraint::Length(20)])
        .split(area);

    let title = Paragraph::new(Line::from(vec![
        Span::styled(
            "RUST SECURITY LOG ANALYZER",
            Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("   {}", app.log_path.display()),
            Style::default().fg(MUTED),
        ),
    ]));

    let (status_text, status_color) = match &app.analysis {
        Some(a) => match a.security_status() {
            SecurityStatus::Normal => ("NORMAL", OK),
            SecurityStatus::Warning => ("WARNING", ALERT),
        },
        None => ("UNLOADED", MUTED),
    };

    let status = Paragraph::new(Line::from(vec![
        Span::styled("STATUS  ", Style::default().fg(MUTED)),
        Span::styled(
            status_text,
            Style::default()
                .fg(status_color)
                .add_modifier(Modifier::BOLD),
        ),
    ]))
    .alignment(Alignment::Right);

    frame.render_widget(title, cols[0]);
    frame.render_widget(status, cols[1]);
}

fn render_tabs(frame: &mut Frame, app: &App, area: Rect) {
    let titles: Vec<Line> = Tab::ALL
        .iter()
        .enumerate()
        .map(|(i, t)| {
            Line::from(vec![
                Span::styled(format!("{} ", i + 1), Style::default().fg(MUTED)),
                Span::styled(t.title(), Style::default().fg(TEXT)),
            ])
        })
        .collect();

    let tabs = Tabs::new(titles)
        .block(
            Block::default()
                .borders(Borders::BOTTOM)
                .border_style(Style::default().fg(BORDER))
                .style(Style::default().bg(BG)),
        )
        .select(app.tab.index())
        .highlight_style(
            Style::default()
                .fg(ACCENT)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        )
        .divider(Span::styled("   ", Style::default().fg(BORDER)));

    frame.render_widget(tabs, area);
}

fn render_dashboard(frame: &mut Frame, app: &App, area: Rect) {
    let Some(analysis) = &app.analysis else {
        let empty = Paragraph::new("No log loaded. Press [l] to load data/security_logs.txt.")
            .alignment(Alignment::Center)
            .style(Style::default().fg(MUTED))
            .block(minimal_block("Dashboard"));
        frame.render_widget(empty, area);
        return;
    };

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // breathing room
            Constraint::Length(5), // clean KPI row
            Constraint::Min(8),    // IP breakdown + summary
        ])
        .split(area);

    // 1. Minimal KPI metrics inside subtle uniform boxes
    let cards = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
        ])
        .split(rows[1]);

    render_stat(
        frame,
        cards[0],
        "LOGIN ATTEMPTS",
        &analysis.total.to_string(),
        &format!("{} unique IPs", analysis.unique_ips()),
        TEXT,
    );
    render_stat(
        frame,
        cards[1],
        "SUCCESSFUL",
        &analysis.successful.to_string(),
        &format!(
            "{:.0}% of total",
            if analysis.total == 0 {
                0.0
            } else {
                (analysis.successful as f64 / analysis.total as f64) * 100.0
            }
        ),
        OK,
    );
    render_stat(
        frame,
        cards[2],
        "FAILED LOGINS",
        &analysis.failed.to_string(),
        &format!("{:.0}% failure rate", analysis.failure_rate() * 100.0),
        if analysis.failed > 0 { WARN } else { MUTED },
    );

    let (status_val, status_sub, status_color) = match analysis.security_status() {
        SecurityStatus::Normal => ("NORMAL", "no threats".to_string(), OK),
        SecurityStatus::Warning => (
            "WARNING",
            format!("{} flagged IP(s)", analysis.suspicious.len()),
            ALERT,
        ),
    };
    render_stat(
        frame,
        cards[3],
        "SECURITY STATUS",
        status_val,
        &status_sub,
        status_color,
    );

    // 2. Clean two-column overview: Failed attempts by IP | Summary
    let bottom = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(rows[2]);

    // Left: compact failed attempts table with subtle text bar
    let ip_header = Row::new(vec!["IP ADDRESS", "FAILED", "STATUS"]).style(
        Style::default().fg(MUTED).add_modifier(Modifier::BOLD),
    );
    let ip_rows: Vec<Row> = analysis
        .failed_by_ip
        .iter()
        .map(|(ip, count)| {
            let flagged = *count >= SUSPICIOUS_THRESHOLD;
            let bar = "▪".repeat((*count as usize).min(12));
            Row::new(vec![
                Cell::from(ip.as_str()).style(Style::default().fg(TEXT)),
                Cell::from(format!("{count:>2}  {bar}")).style(Style::default().fg(if flagged {
                    ALERT
                } else {
                    MUTED
                })),
                Cell::from(if flagged { "SUSPICIOUS" } else { "normal" }).style(
                    Style::default().fg(if flagged { ALERT } else { MUTED }),
                ),
            ])
        })
        .collect();

    let ip_table = Table::new(
        ip_rows,
        [
            Constraint::Length(17),
            Constraint::Min(14),
            Constraint::Length(12),
        ],
    )
    .header(ip_header)
    .block(minimal_block("Failed Attempts by IP"));
    frame.render_widget(ip_table, bottom[0]);

    // Right: concise summary
    let mut summary_lines = vec![
        kv_line("Source", &app.log_path.display().to_string(), TEXT),
        kv_line(
            "Rule",
            &format!(">= {} failed attempts", SUSPICIOUS_THRESHOLD),
            MUTED,
        ),
    ];
    if let Some(info) = &app.load_info {
        summary_lines.push(kv_line(
            "File",
            &format!("{} lines ({} B)", info.lines, info.bytes),
            MUTED,
        ));
    }
    if analysis.skipped_lines > 0 {
        summary_lines.push(kv_line(
            "Skipped",
            &analysis.skipped_lines.to_string(),
            MUTED,
        ));
    }
    summary_lines.push(Line::from(""));
    summary_lines.push(Line::from(Span::styled(
        "Flagged IPs",
        Style::default().fg(MUTED).add_modifier(Modifier::BOLD),
    )));

    if analysis.suspicious.is_empty() {
        summary_lines.push(Line::from(Span::styled(
            "None detected",
            Style::default().fg(OK),
        )));
    } else {
        for (ip, count) in &analysis.suspicious {
            summary_lines.push(Line::from(vec![
                Span::styled(format!("{ip:<16}"), Style::default().fg(TEXT)),
                Span::styled(format!("{count} failed"), Style::default().fg(ALERT)),
            ]));
        }
    }

    let summary = Paragraph::new(summary_lines)
        .wrap(Wrap { trim: false })
        .block(minimal_block("Summary"));
    frame.render_widget(summary, bottom[1]);
}

fn render_stat(
    frame: &mut Frame,
    area: Rect,
    label: &str,
    value: &str,
    sub: &str,
    color: Color,
) {
    let lines = vec![
        Line::from(Span::styled(
            value,
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(sub, Style::default().fg(MUTED))),
    ];
    let widget = Paragraph::new(lines)
        .alignment(Alignment::Left)
        .block(minimal_block(label));
    frame.render_widget(widget, area);
}

fn kv_line(k: &str, v: &str, color: Color) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{k:<10}"), Style::default().fg(MUTED)),
        Span::styled(v.to_string(), Style::default().fg(color)),
    ])
}

fn render_log_analysis(frame: &mut Frame, app: &mut App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(2), Constraint::Min(6)])
        .split(area);

    let filtered = app.filtered_records();
    let total_records = app.analysis.as_ref().map_or(0, |a| a.records.len());

    let subheader = Paragraph::new(Line::from(vec![
        Span::styled("Filter: ", Style::default().fg(MUTED)),
        Span::styled(
            app.filter.label(),
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("   ({} of {} records)", filtered.len(), total_records),
            Style::default().fg(MUTED),
        ),
    ]))
    .block(Block::default().padding(Padding::new(1, 0, 1, 0)));
    frame.render_widget(subheader, chunks[0]);

    let rows: Vec<Row> = {
        let Some(analysis) = &app.analysis else {
            let empty = Paragraph::new("No records loaded. Press [l] to load logs.")
                .alignment(Alignment::Center)
                .style(Style::default().fg(MUTED))
                .block(minimal_block("LOGIN RECORDS"));
            frame.render_widget(empty, chunks[1]);
            return;
        };

        filtered
            .iter()
            .enumerate()
            .map(|(i, rec)| {
                let status_color = match rec.status {
                    LoginStatus::Success => OK,
                    LoginStatus::Failed => ALERT,
                };
                let is_susp = analysis.is_suspicious(&rec.ip);
                Row::new(vec![
                    Cell::from(format!("{:>3}", i + 1)).style(Style::default().fg(MUTED)),
                    Cell::from(rec.timestamp.clone()).style(Style::default().fg(TEXT)),
                    Cell::from(rec.ip.clone()).style(Style::default().fg(TEXT)),
                    Cell::from(rec.status.as_str()).style(Style::default().fg(status_color)),
                    Cell::from(if is_susp { "SUSPICIOUS" } else { "-" }).style(
                        Style::default().fg(if is_susp { ALERT } else { MUTED }),
                    ),
                ])
            })
            .collect()
    };

    let header = Row::new(vec!["#", "TIMESTAMP", "IP ADDRESS", "STATUS", "FLAG"]).style(
        Style::default().fg(MUTED).add_modifier(Modifier::BOLD),
    );

    let table = Table::new(
        rows,
        [
            Constraint::Length(4),
            Constraint::Length(21),
            Constraint::Length(17),
            Constraint::Length(9),
            Constraint::Min(11),
        ],
    )
    .header(header)
    .block(minimal_block("LOGIN RECORDS"))
    .row_highlight_style(Style::default().bg(BG_SELECT).add_modifier(Modifier::BOLD));

    frame.render_stateful_widget(table, chunks[1], &mut app.records_state);
}

fn render_suspicious_ips(frame: &mut Frame, app: &mut App, area: Rect) {
    let Some(analysis) = &app.analysis else {
        let empty = Paragraph::new("No analysis yet. Press [l] to load logs.")
            .alignment(Alignment::Center)
            .style(Style::default().fg(MUTED))
            .block(minimal_block("FLAGGED SUSPICIOUS IPs"));
        frame.render_widget(empty, area);
        return;
    };

    let rows_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(6)])
        .split(area);

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(rows_layout[1]);

    // Left: Flagged Suspicious IPs (>= 3)
    let ranked = app.ranked_suspicious();
    if ranked.is_empty() {
        let ok = Paragraph::new("No suspicious IP addresses detected.")
            .alignment(Alignment::Center)
            .style(Style::default().fg(OK))
            .block(minimal_block("FLAGGED SUSPICIOUS IPs"));
        frame.render_widget(ok, cols[0]);
    } else {
        let header = Row::new(vec!["IP ADDRESS", "FAILED", "SEVERITY"]).style(
            Style::default().fg(MUTED).add_modifier(Modifier::BOLD),
        );

        let rows: Vec<Row> = ranked
            .iter()
            .map(|(ip, count)| {
                let (sev, sev_color) = if *count >= 5 {
                    ("CRITICAL", ALERT)
                } else {
                    ("HIGH", WARN)
                };
                Row::new(vec![
                    Cell::from(ip.as_str()).style(Style::default().fg(TEXT)),
                    Cell::from(format!("{count} attempts")).style(Style::default().fg(ALERT)),
                    Cell::from(sev).style(Style::default().fg(sev_color)),
                ])
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Length(18),
                Constraint::Length(14),
                Constraint::Min(10),
            ],
        )
        .header(header)
        .block(minimal_block(format!(
            "FLAGGED SUSPICIOUS IPs ({})",
            ranked.len()
        )))
        .row_highlight_style(Style::default().bg(BG_SELECT).add_modifier(Modifier::BOLD));

        frame.render_stateful_widget(table, cols[0], &mut app.suspicious_state);
    }

    // Right: All IPs with failed attempts
    let all_header = Row::new(vec!["IP ADDRESS", "FAILED", "STATE"]).style(
        Style::default().fg(MUTED).add_modifier(Modifier::BOLD),
    );
    let all_rows: Vec<Row> = analysis
        .failed_by_ip
        .iter()
        .map(|(ip, count)| {
            let flagged = *count >= SUSPICIOUS_THRESHOLD;
            Row::new(vec![
                Cell::from(ip.as_str()).style(Style::default().fg(TEXT)),
                Cell::from(count.to_string()).style(Style::default().fg(if flagged {
                    ALERT
                } else {
                    MUTED
                })),
                Cell::from(if flagged { "flagged" } else { "monitor" }).style(
                    Style::default().fg(if flagged { ALERT } else { MUTED }),
                ),
            ])
        })
        .collect();

    let all_table = Table::new(
        all_rows,
        [
            Constraint::Min(16),
            Constraint::Length(8),
            Constraint::Length(10),
        ],
    )
    .header(all_header)
    .block(minimal_block("All Failed by IP"));
    frame.render_widget(all_table, cols[1]);
}

fn render_testing(frame: &mut Frame, app: &mut App, area: Rect) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // spacing
            Constraint::Length(6), // 3 unit tests table (2 border + 1 header + 3 rows)
            Constraint::Min(5),    // Details + cargo test output
        ])
        .split(area);

    let header = Row::new(vec!["#", "UNIT TEST", "DESCRIPTION", "RESULT"]).style(
        Style::default().fg(MUTED).add_modifier(Modifier::BOLD),
    );

    let table_rows: Vec<Row> = SELF_TESTS
        .iter()
        .enumerate()
        .map(|(i, test)| {
            let (status_str, status_color) = match &app.self_test_results {
                Some(results) => match results.get(i) {
                    Some(res) if res.passed => ("PASS", OK),
                    Some(_) => ("FAIL", ALERT),
                    None => ("-", MUTED),
                },
                None => ("READY", MUTED),
            };

            Row::new(vec![
                Cell::from(format!("{}", i + 1)).style(Style::default().fg(MUTED)),
                Cell::from(test.name).style(Style::default().fg(TEXT)),
                Cell::from(test.description).style(Style::default().fg(MUTED)),
                Cell::from(status_str).style(
                    Style::default()
                        .fg(status_color)
                        .add_modifier(Modifier::BOLD),
                ),
            ])
        })
        .collect();

    let table = Table::new(
        table_rows,
        [
            Constraint::Length(3),
            Constraint::Length(31),
            Constraint::Min(24),
            Constraint::Length(8),
        ],
    )
    .header(header)
    .block(minimal_block("Unit Tests (src/main.rs)"))
    .row_highlight_style(Style::default().bg(BG_SELECT).add_modifier(Modifier::BOLD));

    frame.render_stateful_widget(table, rows[1], &mut app.tests_state);

    let bottom = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[2]);

    // Selected test assertions
    let selected = app.tests_state.selected().unwrap_or(0).min(SELF_TESTS.len() - 1);
    let test = &SELF_TESTS[selected];
    let mut detail_lines = vec![
        Line::from(Span::styled(
            test.name,
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
    ];

    if let Some(outcome) = app.self_test_results.as_ref().and_then(|r| r.get(selected)) {
        for a in &outcome.assertions {
            let (mark, color) = if a.passed { ("✓ ", OK) } else { ("✗ ", ALERT) };
            detail_lines.push(Line::from(vec![
                Span::styled(mark, Style::default().fg(color)),
                Span::styled(a.expected, Style::default().fg(TEXT)),
            ]));
        }
    } else {
        for exp in test.expected {
            detail_lines.push(Line::from(Span::styled(*exp, Style::default().fg(MUTED))));
        }
    }

    let details = Paragraph::new(detail_lines)
        .wrap(Wrap { trim: false })
        .block(minimal_block("Assertions"));
    frame.render_widget(details, bottom[0]);

    // Cargo test output
    let (cargo_title, cargo_lines) = match &app.cargo_test {
        CargoTestState::Idle => (
            "cargo test".to_string(),
            vec![
                Line::from(Span::styled(
                    "Press [r] to run in-app tests.",
                    Style::default().fg(MUTED),
                )),
                Line::from(Span::styled(
                    "Press [c] to run `cargo test`.",
                    Style::default().fg(MUTED),
                )),
            ],
        ),
        CargoTestState::Running { started } => (
            "cargo test (running)".to_string(),
            vec![Line::from(Span::styled(
                format!("Running ({:.1}s)...", started.elapsed().as_secs_f32()),
                Style::default().fg(ACCENT),
            ))],
        ),
        CargoTestState::Finished {
            success,
            output,
            elapsed,
        } => {
            let title = format!(
                "cargo test ({}, {:.2}s)",
                if *success { "passed" } else { "failed" },
                elapsed.as_secs_f32()
            );
            let lines = output
                .iter()
                .map(|l| Line::from(Span::styled(l.as_str(), Style::default().fg(TEXT))))
                .collect();
            (title, lines)
        }
    };

    let cargo_panel = Paragraph::new(cargo_lines)
        .scroll((app.cargo_scroll, 0))
        .wrap(Wrap { trim: false })
        .block(minimal_block(cargo_title));
    frame.render_widget(cargo_panel, bottom[1]);
}

fn render_status_bar(frame: &mut Frame, app: &App, area: Rect) {
    let (text, color) = match &app.message {
        Some((msg, MessageKind::Info)) => (msg.as_str(), MUTED),
        Some((msg, MessageKind::Success)) => (msg.as_str(), OK),
        Some((msg, MessageKind::Error)) => (msg.as_str(), ALERT),
        None => ("", MUTED),
    };
    let bar = Paragraph::new(Line::from(Span::styled(text, Style::default().fg(color))));
    frame.render_widget(bar, area);
}

fn render_footer(frame: &mut Frame, app: &App, area: Rect) {
    let mut keys = vec![("1-4/tab", "views"), ("l", "reload"), ("e", "export")];
    match app.tab {
        Tab::LogAnalysis => keys.push(("f", "filter")),
        Tab::Testing => {
            keys.push(("r", "test"));
            keys.push(("c", "cargo test"));
        }
        _ => {}
    }
    keys.push(("?", "help"));
    keys.push(("q", "quit"));

    let mut spans = Vec::new();
    for (k, label) in keys {
        spans.push(Span::styled(k, Style::default().fg(TEXT)));
        spans.push(Span::styled(format!(" {label}   "), Style::default().fg(MUTED)));
    }

    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn render_help_overlay(frame: &mut Frame, area: Rect) {
    let popup = centered_rect(58, 60, area);
    frame.render_widget(Clear, popup);

    let lines = vec![
        help_line("1-4 / tab / ← →", "Switch view"),
        help_line("l", "Load & analyze log file"),
        help_line("e", "Export report to reports/security_report.txt"),
        help_line("↑ ↓ / j k", "Navigate table rows"),
        help_line("f", "Cycle filter (Log Analysis)"),
        help_line("r / c", "Run in-app tests / cargo test (Testing)"),
        help_line("? / h", "Toggle help"),
        help_line("q / esc", "Quit"),
        Line::from(""),
        Line::from(Span::styled(
            "Press any key to close.",
            Style::default().fg(MUTED),
        )),
    ];

    let dialog = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(minimal_block("KEYBOARD CONTROLS").padding(Padding::new(2, 2, 1, 1)));
    frame.render_widget(dialog, popup);
}

fn help_line<'a>(key: &'a str, desc: &'a str) -> Line<'a> {
    Line::from(vec![
        Span::styled(format!("{key:<18}"), Style::default().fg(ACCENT)),
        Span::styled(desc, Style::default().fg(TEXT)),
    ])
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let v = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(v[1])[1]
}
