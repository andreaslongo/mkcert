use anyhow::{Context, Result};
use assert_cmd::Command;
use predicates::prelude::*;

/// Helper to get a command for the mkcert binary.
fn cmd() -> Command {
    Command::cargo_bin("mkcert")
        .context("Failed to find binary")
        .unwrap()
}

#[test]
fn help() {
    cmd()
        .arg("--help")
        .assert()
        .success()
        .code(0)
        .stderr(predicate::str::is_empty())
        .stdout(predicate::str::contains(
            "A simple program to create X.509 certificates",
        ));
}

#[test]
fn version() -> Result<()> {
    cmd()
        .arg("--version")
        .assert()
        .success()
        .code(0)
        .stderr(predicate::str::is_empty())
        .stdout(predicate::str::is_match(r"^mkcert \d+\.\d+\.\d+\n$")?);
    Ok(())
}

#[test]
fn no_subcommand() {
    cmd()
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("Usage:"));
}

#[test]
fn create_help() {
    cmd()
        .arg("create")
        .arg("--help")
        .assert()
        .success()
        .stderr(predicate::str::is_empty())
        .stdout(predicate::str::contains("Create new certificates"));
}

#[test]
fn bundle_help() {
    cmd()
        .arg("bundle")
        .arg("--help")
        .assert()
        .success()
        .stderr(predicate::str::is_empty())
        .stdout(predicate::str::contains(
            "Bundle a private key and certificate",
        ));
}

#[test]
fn decrypt_help() {
    cmd()
        .arg("decrypt")
        .arg("--help")
        .assert()
        .success()
        .stderr(predicate::str::is_empty())
        .stdout(predicate::str::contains("Decrypt an encrypted private key"));
}

#[test]
fn extract_help() {
    cmd()
        .arg("extract")
        .arg("--help")
        .assert()
        .success()
        .stderr(predicate::str::is_empty())
        .stdout(predicate::str::contains(
            "Extract private key and certificates",
        ));
}

#[test]
fn create_missing_file_arg() {
    cmd()
        .arg("create")
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("required"));
}

#[test]
fn create_invalid_yaml() {
    cmd()
        .arg("create")
        .arg("--files")
        .arg("README.adoc")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Failed to parse"));
}

#[test]
fn create_nonexistent_file() {
    cmd()
        .arg("create")
        .arg("--files")
        .arg("nonexistent.yaml")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Failed to read template file"));
}

#[test]
fn create_empty_yaml() -> Result<()> {
    let temp = tempfile::TempDir::new()?;
    let yaml_path = temp.path().join("empty.yaml");
    std::fs::write(&yaml_path, "")?;

    cmd()
        .arg("create")
        .arg("--files")
        .arg(&yaml_path)
        .current_dir(temp.path())
        .assert()
        .success();

    Ok(())
}

#[test]
fn bundle_missing_args() {
    cmd()
        .arg("bundle")
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("required"));
}

#[test]
fn bundle_nonexistent_key() {
    cmd()
        .arg("bundle")
        .arg("--key")
        .arg("nonexistent.key")
        .arg("--cert")
        .arg("nonexistent.crt")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Failed to read key file"));
}

#[test]
fn decrypt_missing_args() {
    cmd()
        .arg("decrypt")
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("required"));
}

#[test]
fn extract_missing_args() {
    cmd()
        .arg("extract")
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("required"));
}

#[test]
fn extract_nonexistent_p12() {
    cmd()
        .arg("extract")
        .arg("--p12")
        .arg("nonexistent.p12")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Failed to read P12 file"));
}

#[test]
fn extract_nonexistent_directory() -> Result<()> {
    let temp = tempfile::TempDir::new()?;

    let p12_path = temp.path().join("test.p12");
    std::fs::write(&p12_path, b"invalid p12 data")?;

    let nonexistent_dir = temp.path().join("nonexistent");

    cmd()
        .arg("extract")
        .arg("--p12")
        .arg(&p12_path)
        .arg("--output-dir")
        .arg(&nonexistent_dir)
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Output directory does not exist"));

    Ok(())
}

#[test]
fn print_cert_help() {
    cmd()
        .arg("print-cert")
        .arg("--help")
        .assert()
        .success()
        .stderr(predicate::str::is_empty())
        .stdout(predicate::str::contains(
            "Print the content of a certificate",
        ));
}

#[test]
fn print_csr_help() {
    cmd()
        .arg("print-csr")
        .arg("--help")
        .assert()
        .success()
        .stderr(predicate::str::is_empty())
        .stdout(predicate::str::contains(
            "Print the content of a certificate signing request",
        ));
}

#[test]
fn print_cert_missing_args() {
    cmd()
        .arg("print-cert")
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("required"));
}

#[test]
fn print_csr_missing_args() {
    cmd()
        .arg("print-csr")
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("required"));
}

#[test]
fn print_cert_nonexistent_file() {
    cmd()
        .arg("print-cert")
        .arg("--cert")
        .arg("nonexistent.crt")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Failed to read certificate file"));
}

#[test]
fn print_csr_nonexistent_file() {
    cmd()
        .arg("print-csr")
        .arg("--csr")
        .arg("nonexistent.csr")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Failed to read CSR file"));
}

#[test]
fn print_cert_invalid_pem() -> Result<()> {
    let temp = tempfile::TempDir::new()?;
    let cert_path = temp.path().join("invalid.crt");
    std::fs::write(&cert_path, "invalid pem data")?;

    cmd()
        .arg("print-cert")
        .arg("--cert")
        .arg(&cert_path)
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Failed to parse certificate"));

    Ok(())
}

#[test]
fn print_csr_invalid_pem() -> Result<()> {
    let temp = tempfile::TempDir::new()?;
    let csr_path = temp.path().join("invalid.csr");
    std::fs::write(&csr_path, "invalid pem data")?;

    cmd()
        .arg("print-csr")
        .arg("--csr")
        .arg(&csr_path)
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Failed to parse CSR"));

    Ok(())
}
