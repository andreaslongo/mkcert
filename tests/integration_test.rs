use anyhow::Result;
use assert_cmd::cargo::cargo_bin_cmd;
use predicates::prelude::*;

#[test]
fn help() {
    let mut cmd = cargo_bin_cmd!("mkcert");
    cmd.arg("--help");
    cmd.assert()
        .success()
        .code(0)
        .stderr(predicate::str::is_empty())
        .stdout(predicate::str::contains(
            "A simple program to create X.509 certificates",
        ));
}

#[test]
fn version() -> Result<()> {
    let mut cmd = cargo_bin_cmd!("mkcert");
    cmd.arg("--version");
    cmd.assert()
        .success()
        .code(0)
        .stderr(predicate::str::is_empty())
        .stdout(predicate::str::is_match(r"^mkcert \d+\.\d+\.\d+\n$")?);
    Ok(())
}

#[test]
fn invalid_yaml_file() {
    let mut cmd = cargo_bin_cmd!("mkcert");
    cmd.arg("--file").arg("README.adoc");
    cmd.assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Failed to parse YAML"))
        .stdout(predicate::str::is_empty());
}
