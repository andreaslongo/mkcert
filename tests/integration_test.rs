use anyhow::Result;
use assert_cmd::{Command, cargo::cargo_bin_cmd};
use predicates::prelude::*;

/// Helper to get a command for the mkcert binary.
fn cmd() -> Command {
    cargo_bin_cmd!("mkcert")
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
        .arg("--yaml")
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
        .arg("--yaml")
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
        .arg("--yaml")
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
        .arg("--crt")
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
fn show_help() {
    cmd()
        .arg("show")
        .arg("--help")
        .assert()
        .success()
        .stderr(predicate::str::is_empty())
        .stdout(predicate::str::contains(
            "Show the content of a certificate or CSR",
        ));
}

#[test]
fn show_missing_args() {
    cmd()
        .arg("show")
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("Usage:"));
}

#[test]
fn show_crt_help() {
    cmd()
        .arg("show")
        .arg("crt")
        .arg("--help")
        .assert()
        .success()
        .stderr(predicate::str::is_empty())
        .stdout(predicate::str::contains(
            "Show the content of a certificate",
        ));
}

#[test]
fn show_csr_help() {
    cmd()
        .arg("show")
        .arg("csr")
        .arg("--help")
        .assert()
        .success()
        .stderr(predicate::str::is_empty())
        .stdout(predicate::str::contains(
            "Show the content of a certificate signing request",
        ));
}

#[test]
fn show_crt_nonexistent_file() {
    cmd()
        .arg("show")
        .arg("crt")
        .arg("nonexistent.crt")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Failed to read certificate file"));
}

#[test]
fn show_csr_nonexistent_file() {
    cmd()
        .arg("show")
        .arg("csr")
        .arg("nonexistent.csr")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Failed to read CSR file"));
}

#[test]
fn show_crt_invalid_pem() -> Result<()> {
    let temp = tempfile::TempDir::new()?;
    let cert_path = temp.path().join("invalid.crt");
    std::fs::write(&cert_path, "invalid pem data")?;

    cmd()
        .arg("show")
        .arg("crt")
        .arg(&cert_path)
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Failed to parse certificate"));

    Ok(())
}

#[test]
fn show_csr_invalid_pem() -> Result<()> {
    let temp = tempfile::TempDir::new()?;
    let csr_path = temp.path().join("invalid.csr");
    std::fs::write(&csr_path, "invalid pem data")?;

    cmd()
        .arg("show")
        .arg("csr")
        .arg(&csr_path)
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Failed to parse CSR"));

    Ok(())
}

#[test]
fn check_help() {
    cmd()
        .arg("check")
        .arg("--help")
        .assert()
        .success()
        .stderr(predicate::str::is_empty())
        .stdout(predicate::str::contains(
            "Check if a private key matches a certificate",
        ));
}

#[test]
fn check_missing_args() {
    cmd()
        .arg("check")
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("Usage:"));
}

#[test]
fn check_nonexistent_key() {
    cmd()
        .arg("check")
        .arg("crt")
        .arg("--key")
        .arg("nonexistent.key")
        .arg("--crt")
        .arg("nonexistent.crt")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Failed to read key file"));
}

#[test]
fn check_crt_help() {
    cmd()
        .arg("check")
        .arg("crt")
        .arg("--help")
        .assert()
        .success()
        .stderr(predicate::str::is_empty())
        .stdout(predicate::str::contains(
            "Check if a private key matches a certificate",
        ));
}

#[test]
fn check_csr_help() {
    cmd()
        .arg("check")
        .arg("csr")
        .arg("--help")
        .assert()
        .success()
        .stderr(predicate::str::is_empty())
        .stdout(predicate::str::contains(
            "Check if a private key matches a CSR",
        ));
}

#[test]
fn check_csr_missing_args() {
    cmd()
        .arg("check")
        .arg("csr")
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("required"));
}

#[test]
fn check_csr_nonexistent_key() {
    cmd()
        .arg("check")
        .arg("csr")
        .arg("--key")
        .arg("nonexistent.key")
        .arg("--csr")
        .arg("nonexistent.csr")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Failed to read key file"));
}
