# Rust Security Log Analyzer

An interactive terminal dashboard (TUI) and command-line security log analyzer built with Rust and [Ratatui](https://ratatui.rs/). It analyzes login records from `data/security_logs.txt` to track login statistics, count failed attempts per IP address, and flag suspicious IP addresses.

## Features

1. **Main Dashboard**
   - Displays project header (`RUST SECURITY LOG ANALYZER`) and live security status (`NORMAL` or `WARNING`).
   - Shows total login attempts, successful logins, failed logins, failure rate gauge, failed attempts by IP bar chart, and threat summary.
2. **Log Input & Analysis**
   - Reads and analyzes login records from `data/security_logs.txt` (or a custom file via `--file`).
   - Reload and re-analyze logs on demand (`L`), filter records (`F`), and export the classic report to `reports/security_report.txt` (`E`).
3. **Suspicious IPs Panel**
   - Counts failed login attempts per IP address.
   - Flags IP addresses with **3 or more failed attempts** and displays severity and counts alongside all failed-login IPs.
4. **Testing Panel**
   - Displays all three existing Rust unit tests with live pass/fail status and assertion details.
   - Supports instant in-app verification (`R`) and running the full `cargo test` suite (`C`).
5. **CLI Compatibility**
   - Preserves the original CLI report output and `reports/security_report.txt` generation via `--cli` (or automatically when stdout is not a terminal).

## Technologies

- Rust (Edition 2024)
- Cargo
- Ratatui

## Project Structure

```text
rust-security-log-analyzer/
├── data/
│   └── security_logs.txt
├── reports/
│   └── security_report.txt
├── src/
│   ├── main.rs        # Entry point, CLI mode, and original unit tests
│   ├── analyzer.rs    # Core log parsing, counting, and report formatting
│   ├── app.rs         # TUI application state and keyboard event loop
│   ├── selftest.rs    # In-app runner mirroring the 3 unit tests
│   └── ui.rs          # Ratatui dark cybersecurity dashboard views
├── Cargo.toml
└── README.md
```

## How to Run

### Launch the Interactive TUI (default in a terminal)

```bash
cargo run
```

You can also explicitly request TUI mode or specify a custom log file:

```bash
cargo run -- --tui
cargo run -- --file data/security_logs.txt
```

### Run the Classic CLI Mode

```bash
cargo run -- --cli
```

This prints the plain-text security analysis report to stdout and writes it to `reports/security_report.txt`.

### Run Unit Tests

```bash
cargo test
```

## TUI Keyboard Controls

| Key | Action |
| --- | --- |
| `1`, `2`, `3`, `4` | Jump directly to **Dashboard**, **Log Analysis**, **Suspicious IPs**, or **Testing** |
| `Tab` / `←` / `→` | Cycle between panels |
| `L` | Load / reload and analyze `data/security_logs.txt` |
| `E` | Export the plain-text report to `reports/security_report.txt` |
| `↑` / `↓` or `j` / `k` | Navigate rows in tables |
| `F` | Cycle record filter (`ALL`, `SUCCESS`, `FAILED`, `SUSPICIOUS IPs`) in **Log Analysis** |
| `R` | Re-run the 3 unit tests in-app in **Testing** |
| `C` | Run `cargo test` in the background in **Testing** |
| `?` / `H` / `F1` | Toggle keyboard help overlay |
| `Q` / `Esc` / `Ctrl+C` | Exit the application |

## Detection Rule

An IP address is flagged as suspicious when it records **3 or more failed login attempts**. If any IP is flagged, the security status becomes `WARNING`; otherwise it is `NORMAL`.

## Disclaimer

This project uses simulated login data for educational purposes. It is not a production-grade security monitoring system.
