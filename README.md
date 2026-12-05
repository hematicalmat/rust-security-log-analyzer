# Security Log Analyzer Using Rust

## Project Overview
A simple command-line security log analyzer built using Rust. It analyzes simulated login records to identify failed login attempts and suspicious IP addresses.

## Features
1. Reads simulated security log files.
2. Identifies failed login attempts.
3. Counts suspicious login activity by IP address.
4. Generates a security analysis report.

## Technologies
- Rust
- Cargo

## Project Structure
rust-security-log-analyzer/
├── data/
│   └── security_logs.txt
├── reports/
│   └── security_report.txt
├── src/
│   └── main.rs
├── Cargo.toml
└── README.md

## How to Run

Clone the repository, navigate into the project folder, and run:

cargo run

## Detection Rule
An IP address is flagged as suspicious when it records 3 or more failed login attempts.

## Disclaimer
This project uses simulated login data for educational purposes. It is not a production-grade security monitoring system.
