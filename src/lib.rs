use anyhow::{Context, Result, anyhow, bail};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::{BigNum, MsbOption},
    error::ErrorStack,
    hash::MessageDigest,
    pkcs12::Pkcs12,
    pkey::{PKey, Private},
    rsa::Rsa,
    stack::Stack,
    symm::Cipher,
    x509::{
        X509, X509Name, X509NameBuilder, X509Req,
        extension::{
            AuthorityKeyIdentifier, BasicConstraints, SubjectAlternativeName, SubjectKeyIdentifier,
        },
    },
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Represents a certificate template with all required fields for X.509 certificate generation.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_field_names)]
struct Certificate {
    common_name: String,
    organization: String,
    locality: String,
    state: String,
    country: String,
    key_size_bits: u32,
    self_signed: bool,
    #[serde(default, alias = "san")]
    subject_alternative_names: Vec<String>,
}

/// Represents a passphrase obtained from user input.
struct Passphrase {
    value: String,
}

impl Passphrase {
    /// Prompts the user to enter a new passphrase with confirmation.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The passphrase prompt fails
    /// - The passphrases do not match
    /// - The passphrase is empty
    fn new_from_tty() -> Result<Self> {
        let value = dialoguer::Password::new()
            .with_prompt("Enter new passphrase")
            .with_confirmation("Confirm passphrase", "Passphrases do not match")
            .allow_empty_password(false)
            .interact()
            .context("Failed to get value from prompt")?;

        Ok(Self { value })
    }

    /// Prompts the user to enter an existing passphrase.
    ///
    /// # Errors
    ///
    /// Returns an error if the passphrase prompt fails.
    fn from_tty() -> Result<Self> {
        let value = dialoguer::Password::new()
            .with_prompt("Enter passphrase")
            .interact()
            .context("Failed to get value from prompt")?;
        Ok(Self { value })
    }
}

/// Creates new certificates and private keys from YAML template files.
///
/// This function processes one or more YAML template files, each containing certificate
/// specifications. For each certificate in the templates, it generates:
/// - A private key file (encrypted with AES-256-CBC)
/// - Either a self-signed certificate (.crt) or a certificate signing request (.csr)
///
/// The user will be prompted to enter a passphrase for each private key.
///
/// # Errors
///
/// Returns an error if:
/// - Any template file cannot be read
/// - Any template file contains invalid YAML
/// - Certificate generation fails
/// - File operations fail
///
/// # Examples
///
/// ```no_run
/// use std::path::PathBuf;
/// use mkcert::create_certificates;
///
/// let files = vec![PathBuf::from("template.yaml")];
/// create_certificates(files)?;
/// # Ok::<(), anyhow::Error>(())
/// ```
pub fn create_certificates(files: Vec<PathBuf>) -> Result<()> {
    let mut certificates: Vec<Certificate> = Vec::new();

    for file in files {
        let contents = fs::read_to_string(&file)
            .with_context(|| format!("Failed to read template file: '{}'", file.display()))?;
        extend_certificates_from_contents(&mut certificates, &contents)
            .with_context(|| format!("Failed to parse template file: '{}'", file.display()))?;
    }

    for request in certificates {
        println!("New certificate: '{}'", request.common_name);
        let passphrase = Passphrase::new_from_tty()?;

        let key_pair = generate_key_pair(&request)?;

        let file_name = file_name_from_common_name(&request.common_name);
        let key_file_path = PathBuf::from(format!("{file_name}.key"));
        let mut key_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&key_file_path)
            .with_context(|| format!("Failed to create key file: '{}'", key_file_path.display()))?;
        key_file
            .write_all(
                &key_pair
                    .private_key_to_pem_pkcs8_passphrase(
                        Cipher::aes_256_cbc(),
                        passphrase.value.as_bytes(),
                    )
                    .context("Failed to convert private key to PEM format")?,
            )
            .with_context(|| format!("Failed to write key file: '{}'", key_file_path.display()))?;

        if request.self_signed {
            let cert = generate_self_signed_certificate(&request, &key_pair)?;

            let cert_file_path = PathBuf::from(format!("{file_name}.crt"));
            let mut cert_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&cert_file_path)
                .with_context(|| {
                    format!(
                        "Failed to create certificate file: '{}'",
                        cert_file_path.display()
                    )
                })?;
            cert_file
                .write_all(
                    &cert
                        .to_pem()
                        .context("Failed to convert certificate to PEM format")?,
                )
                .with_context(|| {
                    format!(
                        "Failed to write certificate file: '{}'",
                        cert_file_path.display()
                    )
                })?;
        } else {
            let csr = generate_csr(&request, &key_pair)?;

            let csr_file_path = PathBuf::from(format!("{file_name}.csr"));
            let mut csr_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&csr_file_path)
                .with_context(|| {
                    format!("Failed to create CSR file: '{}'", csr_file_path.display())
                })?;
            csr_file
                .write_all(
                    &csr.to_pem()
                        .context("Failed to convert CSR to PEM format")?,
                )
                .with_context(|| {
                    format!("Failed to write CSR file: '{}'", csr_file_path.display())
                })?;
        }

        println!();
    }

    Ok(())
}

/// Bundles a private key and certificate into a PKCS#12 file.
///
/// This function takes an encrypted private key file and a certificate file,
/// prompts the user for the private key's passphrase, and creates a PKCS#12
/// bundle (.p12 file) containing both.
///
/// # Errors
///
/// Returns an error if:
/// - The key file cannot be read or is invalid
/// - The certificate file cannot be read or is invalid
/// - The passphrase is incorrect
/// - The output file already exists
/// - File operations fail
///
/// # Examples
///
/// ```no_run
/// use std::path::Path;
/// use mkcert::bundle_to_p12;
///
/// let key = Path::new("private.key");
/// let cert = Path::new("certificate.crt");
/// let output = Some(Path::new("bundle.p12"));
/// bundle_to_p12(key, cert, output)?;
/// # Ok::<(), anyhow::Error>(())
/// ```
pub fn bundle_to_p12(key_file: &Path, cert_file: &Path, output: Option<&Path>) -> Result<()> {
    let name = key_file
        .file_stem()
        .ok_or(anyhow!("Invalid key file name"))?
        .to_str()
        .ok_or(anyhow!("Invalid key file name"))?;

    println!("Bundle: {name}");

    let key_pem = fs::read_to_string(key_file)
        .with_context(|| format!("Failed to read key file: '{}'", key_file.display()))?;

    let passphrase = Passphrase::from_tty()?;

    let pkey =
        PKey::private_key_from_pem_passphrase(key_pem.as_bytes(), passphrase.value.as_bytes())
            .context("Failed to read private key. Check passphrase and key file")?;

    let cert_pem = fs::read_to_string(cert_file)
        .with_context(|| format!("Failed to read certificate file: '{}'", cert_file.display()))?;

    let cert =
        X509::from_pem(cert_pem.as_bytes()).context("Failed to parse certificate from PEM")?;

    let mut builder = Pkcs12::builder();
    builder.name(name);
    builder.pkey(&pkey);
    builder.cert(&cert);

    let p12 = builder
        .build2(&passphrase.value)
        .context("Failed to build PKCS#12 bundle")?;

    let p12_path = output.map_or_else(|| key_file.with_extension("p12"), Path::to_path_buf);
    let mut p12_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&p12_path)
        .with_context(|| format!("Failed to create P12 file: '{}'", p12_path.display()))?;

    p12_file
        .write_all(&p12.to_der()?)
        .with_context(|| format!("Failed to write P12 file: '{}'", p12_path.display()))?;

    println!("Created: {}", p12_path.display());

    Ok(())
}

/// Decrypts an encrypted private key and saves it unencrypted.
///
/// This function reads an encrypted private key file, prompts the user for the
/// passphrase, decrypts the key, and saves it to a new file without encryption.
///
/// # Security Warning
///
/// Saving private keys without encryption is generally not recommended for
/// production use. This function should only be used when necessary and the
/// output file should be properly secured.
///
/// # Errors
///
/// Returns an error if:
/// - The key file cannot be read or is invalid
/// - The passphrase is incorrect
/// - The output file already exists
/// - File operations fail
///
/// # Examples
///
/// ```no_run
/// use std::path::Path;
/// use mkcert::decrypt_private_key;
///
/// let key = Path::new("encrypted.key");
/// let output = Path::new("decrypted.key");
/// decrypt_private_key(key, output)?;
/// # Ok::<(), anyhow::Error>(())
/// ```
pub fn decrypt_private_key(key_file: &Path, output: &Path) -> Result<()> {
    println!("Decrypt: {}", key_file.display());

    let key_pem = fs::read_to_string(key_file)
        .with_context(|| format!("Failed to read key file: '{}'", key_file.display()))?;

    let passphrase = Passphrase::from_tty()?;

    let pkey =
        PKey::private_key_from_pem_passphrase(key_pem.as_bytes(), passphrase.value.as_bytes())
            .context("Failed to decrypt private key. Check passphrase and key file")?;

    let decrypted_pem = pkey
        .private_key_to_pem_pkcs8()
        .context("Failed to convert private key to PEM format")?;

    let mut output_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .with_context(|| format!("Failed to create output file: '{}'", output.display()))?;

    output_file
        .write_all(&decrypted_pem)
        .with_context(|| format!("Failed to write output file: '{}'", output.display()))?;

    println!("Created: {}", output.display());

    Ok(())
}

/// Extracts private key and certificates from a PKCS#12 file.
///
/// This function reads a PKCS#12 file, prompts the user for the passphrase,
/// and extracts:
/// - The private key (saved as unencrypted PEM)
/// - The certificate (saved as PEM)
/// - Any CA certificates in the chain (saved as separate PEM files)
///
/// Files are saved in the specified output directory with names derived from
/// the PKCS#12 file's base name.
///
/// # Security Warning
///
/// The extracted private key is saved without encryption. The output files
/// should be properly secured.
///
/// # Errors
///
/// Returns an error if:
/// - The PKCS#12 file cannot be read or is invalid
/// - The passphrase is incorrect
/// - The output directory does not exist
/// - Any output file already exists
/// - File operations fail
///
/// # Examples
///
/// ```no_run
/// use std::path::Path;
/// use mkcert::extract_from_p12;
///
/// let p12 = Path::new("bundle.p12");
/// let output_dir = Some(Path::new("./extracted"));
/// extract_from_p12(p12, output_dir)?;
/// # Ok::<(), anyhow::Error>(())
/// ```
pub fn extract_from_p12(p12_file: &Path, output_dir: Option<&Path>) -> Result<()> {
    println!("Extract: {}", p12_file.display());

    let output_dir = output_dir.map_or_else(|| PathBuf::from("."), Path::to_path_buf);

    if !output_dir.exists() {
        bail!(
            "Output directory does not exist: '{}'",
            output_dir.display()
        );
    }

    let base_name = p12_file
        .file_stem()
        .ok_or(anyhow!("Invalid P12 file name"))?
        .to_str()
        .ok_or(anyhow!("Invalid P12 file name"))?;

    let p12_der = fs::read(p12_file)
        .with_context(|| format!("Failed to read P12 file: '{}'", p12_file.display()))?;

    let passphrase = Passphrase::from_tty()?;

    let p12 = Pkcs12::from_der(&p12_der).context("Failed to parse PKCS#12 file")?;

    let parsed = p12
        .parse2(&passphrase.value)
        .context("Failed to parse PKCS#12 file. Check passphrase")?;

    if let Some(pkey) = parsed.pkey {
        let key_path = output_dir.join(format!("{base_name}.key"));
        let key_pem = pkey
            .private_key_to_pem_pkcs8()
            .context("Failed to convert private key to PEM format")?;

        let mut key_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&key_path)
            .with_context(|| format!("Failed to create key file: '{}'", key_path.display()))?;

        key_file
            .write_all(&key_pem)
            .with_context(|| format!("Failed to write key file: '{}'", key_path.display()))?;

        println!("Extracted private key: {}", key_path.display());
    }

    if let Some(cert) = parsed.cert {
        let cert_path = output_dir.join(format!("{base_name}.crt"));
        let cert_pem = cert
            .to_pem()
            .context("Failed to convert certificate to PEM format")?;

        let mut cert_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&cert_path)
            .with_context(|| {
                format!(
                    "Failed to create certificate file: '{}'",
                    cert_path.display()
                )
            })?;

        cert_file.write_all(&cert_pem).with_context(|| {
            format!(
                "Failed to write certificate file: '{}'",
                cert_path.display()
            )
        })?;

        println!("Extracted certificate: {}", cert_path.display());
    }

    if let Some(ca_stack) = parsed.ca {
        for (i, ca_cert) in ca_stack.iter().enumerate() {
            let ca_path = output_dir.join(format!(
                "{base_name}-ca-{}.crt",
                i.checked_add(1).ok_or(anyhow!("Index overflow"))?
            ));
            let ca_pem = ca_cert
                .to_pem()
                .context("Failed to convert CA certificate to PEM format")?;

            let mut ca_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&ca_path)
                .with_context(|| {
                    format!(
                        "Failed to create CA certificate file: '{}'",
                        ca_path.display()
                    )
                })?;

            ca_file.write_all(&ca_pem).with_context(|| {
                format!(
                    "Failed to write CA certificate file: '{}'",
                    ca_path.display()
                )
            })?;

            println!("Extracted CA certificate: {}", ca_path.display());
        }
    }

    Ok(())
}

/// Checks if a private key matches a certificate.
///
/// This function verifies that a given private key file corresponds to a certificate
/// file by comparing their public keys. The user will be prompted for the private
/// key's passphrase if it is encrypted.
///
/// # Errors
///
/// Returns an error if:
/// - The key file cannot be read or is invalid
/// - The certificate file cannot be read or is invalid
/// - The passphrase is incorrect
/// - The public keys cannot be extracted or compared
///
/// # Examples
///
/// ```no_run
/// use std::path::Path;
/// use mkcert::check_key_matches_certificate;
///
/// let key = Path::new("private.key");
/// let cert = Path::new("certificate.crt");
/// check_key_matches_certificate(key, cert)?;
/// # Ok::<(), anyhow::Error>(())
/// ```
pub fn check_key_matches_certificate(key_file: &Path, cert_file: &Path) -> Result<()> {
    println!("Checking if key matches certificate...");

    let key_pem = fs::read_to_string(key_file)
        .with_context(|| format!("Failed to read key file: '{}'", key_file.display()))?;

    let passphrase = Passphrase::from_tty()?;

    let cert_pem = fs::read_to_string(cert_file)
        .with_context(|| format!("Failed to read certificate file: '{}'", cert_file.display()))?;

    let matches =
        verify_key_matches_certificate_pem(&key_pem, &cert_pem, passphrase.value.as_bytes())?;

    if matches {
        println!("✓ Success: The private key matches the certificate.");
        Ok(())
    } else {
        bail!("The private key does NOT match the certificate.");
    }
}

/// Checks if a private key matches a certificate signing request.
///
/// This function verifies that a given private key file corresponds to a CSR
/// file by comparing their public keys. The user will be prompted for the private
/// key's passphrase if it is encrypted.
///
/// # Errors
///
/// Returns an error if:
/// - The key file cannot be read or is invalid
/// - The CSR file cannot be read or is invalid
/// - The passphrase is incorrect
/// - The public keys cannot be extracted or compared
///
/// # Examples
///
/// ```no_run
/// use std::path::Path;
/// use mkcert::check_key_matches_csr;
///
/// let key = Path::new("private.key");
/// let csr = Path::new("request.csr");
/// check_key_matches_csr(key, csr)?;
/// # Ok::<(), anyhow::Error>(())
/// ```
pub fn check_key_matches_csr(key_file: &Path, csr_file: &Path) -> Result<()> {
    println!("Checking if key matches CSR...");

    let key_pem = fs::read_to_string(key_file)
        .with_context(|| format!("Failed to read key file: '{}'", key_file.display()))?;

    let passphrase = Passphrase::from_tty()?;

    let csr_pem = fs::read_to_string(csr_file)
        .with_context(|| format!("Failed to read CSR file: '{}'", csr_file.display()))?;

    let matches = verify_key_matches_csr_pem(&key_pem, &csr_pem, passphrase.value.as_bytes())?;

    if matches {
        println!("✓ Success: The private key matches the CSR.");
        Ok(())
    } else {
        bail!("The private key does NOT match the CSR.");
    }
}

/// Verifies if a private key PEM matches a certificate PEM by comparing public keys.
///
/// # Errors
///
/// Returns an error if:
/// - The key PEM is invalid
/// - The certificate PEM is invalid
/// - The passphrase is incorrect
/// - The public keys cannot be extracted or compared
fn verify_key_matches_certificate_pem(
    key_pem: &str,
    cert_pem: &str,
    passphrase: &[u8],
) -> Result<bool> {
    let pkey = PKey::private_key_from_pem_passphrase(key_pem.as_bytes(), passphrase)
        .context("Failed to read private key. Check passphrase and key file")?;

    let cert =
        X509::from_pem(cert_pem.as_bytes()).context("Failed to parse certificate from PEM")?;

    let cert_pubkey = cert
        .public_key()
        .context("Failed to extract public key from certificate")?;

    Ok(pkey.public_eq(&cert_pubkey))
}

/// Verifies if a private key PEM matches a CSR PEM by comparing public keys.
///
/// # Errors
///
/// Returns an error if:
/// - The key PEM is invalid
/// - The CSR PEM is invalid
/// - The passphrase is incorrect
/// - The public keys cannot be extracted or compared
fn verify_key_matches_csr_pem(key_pem: &str, csr_pem: &str, passphrase: &[u8]) -> Result<bool> {
    let pkey = PKey::private_key_from_pem_passphrase(key_pem.as_bytes(), passphrase)
        .context("Failed to read private key. Check passphrase and key file")?;

    let csr = X509Req::from_pem(csr_pem.as_bytes()).context("Failed to parse CSR from PEM")?;

    let csr_pubkey = csr
        .public_key()
        .context("Failed to extract public key from CSR")?;

    Ok(pkey.public_eq(&csr_pubkey))
}

/// Prints the content of a certificate in plaintext format.
///
/// This function reads a PEM-encoded X.509 certificate file and displays its
/// contents in a human-readable format, including:
/// - Subject information
/// - Issuer information
/// - Serial number
/// - Validity period
/// - Public key information
///
/// # Errors
///
/// Returns an error if:
/// - The certificate file cannot be read
/// - The file is not a valid PEM-encoded certificate
///
/// # Examples
///
/// ```no_run
/// use std::path::Path;
/// use mkcert::print_certificate;
///
/// let cert = Path::new("certificate.crt");
/// print_certificate(cert)?;
/// # Ok::<(), anyhow::Error>(())
/// ```
pub fn print_certificate(cert_file: &Path) -> Result<()> {
    let cert_pem = fs::read_to_string(cert_file)
        .with_context(|| format!("Failed to read certificate file: '{}'", cert_file.display()))?;

    let cert =
        X509::from_pem(cert_pem.as_bytes()).context("Failed to parse certificate from PEM")?;

    println!("Certificate:");
    println!("    Subject:");
    for entry in cert.subject_name().entries() {
        let key = entry
            .object()
            .nid()
            .short_name()
            .context("Failed to get NID short name")?;
        let value = entry
            .data()
            .as_utf8()
            .context("Failed to convert entry data to UTF-8")?;
        println!("        {key}: {value}");
    }

    println!("    Issuer:");
    for entry in cert.issuer_name().entries() {
        let key = entry
            .object()
            .nid()
            .short_name()
            .context("Failed to get NID short name")?;
        let value = entry
            .data()
            .as_utf8()
            .context("Failed to convert entry data to UTF-8")?;
        println!("        {key}: {value}");
    }

    let serial = cert
        .serial_number()
        .to_bn()
        .context("Failed to convert serial number to BigNum")?;
    let serial_hex = serial
        .to_hex_str()
        .context("Failed to convert serial number to hex")?;
    println!("    Serial Number: {serial_hex}");

    let not_before = cert.not_before();
    println!("    Not Before: {not_before}");

    let not_after = cert.not_after();
    println!("    Not After: {not_after}");

    if let Ok(public_key) = cert.public_key() {
        println!("    Public Key:");
        println!("        Algorithm: RSA");
        println!("        Size: {} bits", public_key.bits());
    }

    Ok(())
}

/// Prints the content of a certificate signing request in plaintext format.
///
/// This function reads a PEM-encoded X.509 certificate signing request (CSR)
/// file and displays its contents in a human-readable format, including:
/// - Subject information
/// - Public key information
///
/// # Errors
///
/// Returns an error if:
/// - The CSR file cannot be read
/// - The file is not a valid PEM-encoded CSR
///
/// # Examples
///
/// ```no_run
/// use std::path::Path;
/// use mkcert::print_csr;
///
/// let csr = Path::new("request.csr");
/// print_csr(csr)?;
/// # Ok::<(), anyhow::Error>(())
/// ```
pub fn print_csr(csr_file: &Path) -> Result<()> {
    let csr_pem = fs::read_to_string(csr_file)
        .with_context(|| format!("Failed to read CSR file: '{}'", csr_file.display()))?;

    let csr = X509Req::from_pem(csr_pem.as_bytes()).context("Failed to parse CSR from PEM")?;

    println!("Certificate Signing Request:");
    println!("    Subject:");
    for entry in csr.subject_name().entries() {
        let key = entry
            .object()
            .nid()
            .short_name()
            .context("Failed to get NID short name")?;
        let value = entry
            .data()
            .as_utf8()
            .context("Failed to convert entry data to UTF-8")?;
        println!("        {key}: {value}");
    }

    if let Ok(public_key) = csr.public_key() {
        println!("    Public Key:");
        println!("        Algorithm: RSA");
        println!("        Size: {} bits", public_key.bits());
    }

    Ok(())
}

/// Converts a certificate common name into a valid file name component.
///
/// Wildcard characters (`*`) are replaced with `wildcard` to produce a name
/// that is safe to use as part of a file system path on any platform.
fn file_name_from_common_name(common_name: &str) -> String {
    common_name.replace('*', "wildcard")
}

/// Parses the content of a YAML template file and extends the certificates vector.
///
/// # Errors
///
/// Returns an error if the content is not valid YAML or doesn't match the expected schema.
fn extend_certificates_from_contents(
    certificates: &mut Vec<Certificate>,
    contents: &str,
) -> Result<()> {
    let c: Vec<Certificate> =
        serde_yaml::from_str(contents).context("Failed to parse YAML format")?;
    certificates.extend(c);

    Ok(())
}

/// Generates a new RSA public/private key pair with the specified size.
///
/// # Errors
///
/// Returns an error if key generation fails.
fn generate_key_pair(cert: &Certificate) -> Result<PKey<Private>, ErrorStack> {
    let rsa = Rsa::generate(cert.key_size_bits)?;
    let key_pair = PKey::from_rsa(rsa)?;
    Ok(key_pair)
}

/// Builds an X.509 distinguished name from certificate information.
///
/// # Errors
///
/// Returns an error if name building fails.
fn build_x509_name(cert: &Certificate) -> Result<X509Name, ErrorStack> {
    let mut x509_name = X509NameBuilder::new()?;

    x509_name.append_entry_by_text("C", &cert.country)?;
    x509_name.append_entry_by_text("ST", &cert.state)?;
    x509_name.append_entry_by_text("L", &cert.locality)?;
    x509_name.append_entry_by_text("O", &cert.organization)?;
    x509_name.append_entry_by_text("CN", &cert.common_name)?;

    Ok(x509_name.build())
}

/// Creates a new self-signed X.509 certificate valid for 366 days.
///
/// The certificate includes:
/// - Subject Alternative Name matching the common name
/// - Subject Key Identifier
/// - Authority Key Identifier
/// - Basic Constraints (CA:TRUE)
///
/// # Errors
///
/// Returns an error if certificate generation fails.
fn generate_self_signed_certificate(
    cert: &Certificate,
    key_pair: &PKey<Private>,
) -> Result<X509, ErrorStack> {
    let x509_name = build_x509_name(cert)?;

    let mut builder = X509::builder()?;

    builder.set_version(2)?;
    let serial_number = generate_serial_number()?;

    builder.set_serial_number(&serial_number)?;
    builder.set_issuer_name(&x509_name)?;
    let not_before = Asn1Time::days_from_now(0)?;
    builder.set_not_before(&not_before)?;
    let not_after = Asn1Time::days_from_now(366)?;
    builder.set_not_after(&not_after)?;
    builder.set_subject_name(&x509_name)?;
    builder.set_pubkey(key_pair)?;

    let mut san_builder = SubjectAlternativeName::new();
    san_builder.dns(&cert.common_name);
    for san in &cert.subject_alternative_names {
        san_builder.dns(san);
    }
    builder.append_extension(san_builder.build(&builder.x509v3_context(None, None))?)?;

    let subject_key_identifier =
        SubjectKeyIdentifier::new().build(&builder.x509v3_context(None, None))?;
    builder.append_extension(subject_key_identifier)?;

    let authority_key_identifier = AuthorityKeyIdentifier::new()
        .keyid(true)
        .build(&builder.x509v3_context(None, None))?;
    builder.append_extension(authority_key_identifier)?;

    builder.append_extension(BasicConstraints::new().critical().ca().build()?)?;

    builder.sign(key_pair, MessageDigest::sha256())?;

    Ok(builder.build())
}

/// Generates a random certificate serial number (160 bits).
///
/// # Errors
///
/// Returns an error if random number generation fails.
fn generate_serial_number() -> Result<Asn1Integer, ErrorStack> {
    let mut serial = BigNum::new()?;
    serial.rand(159, MsbOption::MAYBE_ZERO, false)?;
    serial.to_asn1_integer()
}

/// Creates a new certificate signing request (CSR) with the given private key.
///
/// The CSR includes:
/// - Subject information from the certificate template
/// - Subject Alternative Name matching the common name
///
/// # Errors
///
/// Returns an error if CSR generation fails.
fn generate_csr(cert: &Certificate, key_pair: &PKey<Private>) -> Result<X509Req, ErrorStack> {
    let mut builder = X509Req::builder()?;

    builder.set_pubkey(key_pair)?;

    let x509_name = build_x509_name(cert)?;
    builder.set_subject_name(&x509_name)?;

    let mut extensions = Stack::new()?;
    let mut san_builder = SubjectAlternativeName::new();
    san_builder.dns(&cert.common_name);
    for san in &cert.subject_alternative_names {
        san_builder.dns(san);
    }
    extensions.push(san_builder.build(&builder.x509v3_context(None))?)?;
    builder.add_extensions(&extensions)?;

    builder.sign(key_pair, MessageDigest::sha256())?;
    let req = builder.build();

    Ok(req)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extend_certificates_from_contents() -> Result<()> {
        let yaml = r#"
- common_name: "test.example.com"
  organization: "Test Org"
  locality: "Test City"
  state: "Test State"
  country: "US"
  key_size_bits: 2048
  self_signed: true
"#;
        let mut certificates = Vec::new();
        extend_certificates_from_contents(&mut certificates, yaml)?;

        assert_eq!(certificates.len(), 1);
        assert_eq!(
            certificates.first().context("no first")?.common_name,
            "test.example.com"
        );
        assert_eq!(
            certificates.first().context("no first")?.organization,
            "Test Org"
        );
        assert_eq!(
            certificates.first().context("no first")?.key_size_bits,
            2048
        );
        assert!(certificates.first().context("no first")?.self_signed);

        Ok(())
    }

    #[test]
    fn test_generate_key_pair() -> Result<()> {
        let cert = Certificate {
            common_name: "test.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: true,
            subject_alternative_names: Vec::new(),
        };

        let key_pair = generate_key_pair(&cert)?;
        assert_eq!(key_pair.bits(), 2048);

        Ok(())
    }

    #[test]
    fn test_build_x509_name() -> Result<()> {
        let cert = Certificate {
            common_name: "test.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: true,
            subject_alternative_names: Vec::new(),
        };

        let name = build_x509_name(&cert)?;
        let entries: Vec<_> = name.entries().collect();

        assert_eq!(entries.len(), 5);

        Ok(())
    }

    #[test]
    fn test_generate_serial_number() -> Result<()> {
        let serial = generate_serial_number()?;
        assert!(serial.to_bn()?.num_bits() <= 160);

        Ok(())
    }

    #[test]
    fn test_generate_self_signed_certificate() -> Result<()> {
        let cert = Certificate {
            common_name: "test.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: true,
            subject_alternative_names: Vec::new(),
        };

        let key_pair = generate_key_pair(&cert)?;
        let x509 = generate_self_signed_certificate(&cert, &key_pair)?;

        assert_eq!(x509.version(), 2);
        assert!(x509.public_key()?.public_eq(&key_pair));

        Ok(())
    }

    #[test]
    fn test_generate_csr() -> Result<()> {
        let cert = Certificate {
            common_name: "test.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: false,
            subject_alternative_names: Vec::new(),
        };

        let key_pair = generate_key_pair(&cert)?;
        let csr = generate_csr(&cert, &key_pair)?;

        assert!(csr.public_key()?.public_eq(&key_pair));

        Ok(())
    }

    #[test]
    fn test_print_certificate() -> Result<()> {
        let temp = tempfile::TempDir::new()?;
        let cert_path = temp.path().join("test.crt");

        let cert_spec = Certificate {
            common_name: "test.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: true,
            subject_alternative_names: Vec::new(),
        };

        let key_pair = generate_key_pair(&cert_spec)?;
        let cert = generate_self_signed_certificate(&cert_spec, &key_pair)?;

        std::fs::write(&cert_path, cert.to_pem()?)?;

        print_certificate(&cert_path)?;

        Ok(())
    }

    #[test]
    fn test_print_csr() -> Result<()> {
        let temp = tempfile::TempDir::new()?;
        let csr_path = temp.path().join("test.csr");

        let cert_spec = Certificate {
            common_name: "test.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: false,
            subject_alternative_names: Vec::new(),
        };

        let key_pair = generate_key_pair(&cert_spec)?;
        let csr = generate_csr(&cert_spec, &key_pair)?;

        std::fs::write(&csr_path, csr.to_pem()?)?;

        print_csr(&csr_path)?;

        Ok(())
    }

    #[test]
    fn test_print_certificate_invalid_file() -> Result<()> {
        let temp = tempfile::TempDir::new()?;
        let cert_path = temp.path().join("nonexistent.crt");

        let result = print_certificate(&cert_path);
        assert!(result.is_err());

        Ok(())
    }

    #[test]
    fn test_print_csr_invalid_file() -> Result<()> {
        let temp = tempfile::TempDir::new()?;
        let csr_path = temp.path().join("nonexistent.csr");

        let result = print_csr(&csr_path);
        assert!(result.is_err());

        Ok(())
    }

    #[test]
    fn test_print_certificate_invalid_pem() -> Result<()> {
        let temp = tempfile::TempDir::new()?;
        let cert_path = temp.path().join("invalid.crt");
        std::fs::write(&cert_path, "invalid pem data")?;

        let result = print_certificate(&cert_path);
        assert!(result.is_err());

        Ok(())
    }

    #[test]
    fn test_print_csr_invalid_pem() -> Result<()> {
        let temp = tempfile::TempDir::new()?;
        let csr_path = temp.path().join("invalid.csr");
        std::fs::write(&csr_path, "invalid pem data")?;

        let result = print_csr(&csr_path);
        assert!(result.is_err());

        Ok(())
    }

    #[test]
    fn test_verify_key_matches_certificate_pem_success() -> Result<()> {
        let cert_spec = Certificate {
            common_name: "test.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: true,
            subject_alternative_names: Vec::new(),
        };

        let key_pair = generate_key_pair(&cert_spec)?;
        let cert = generate_self_signed_certificate(&cert_spec, &key_pair)?;

        let passphrase = b"testpassphrase";
        let key_pem =
            key_pair.private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), passphrase)?;
        let cert_pem = cert.to_pem()?;

        let result = verify_key_matches_certificate_pem(
            std::str::from_utf8(&key_pem)?,
            std::str::from_utf8(&cert_pem)?,
            passphrase,
        )?;

        assert!(result);

        Ok(())
    }

    #[test]
    fn test_verify_key_matches_certificate_pem_mismatch() -> Result<()> {
        let cert_spec = Certificate {
            common_name: "test.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: true,
            subject_alternative_names: Vec::new(),
        };

        let key_pair1 = generate_key_pair(&cert_spec)?;
        let key_pair2 = generate_key_pair(&cert_spec)?;
        let cert = generate_self_signed_certificate(&cert_spec, &key_pair1)?;

        let passphrase = b"testpassphrase";
        let key_pem =
            key_pair2.private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), passphrase)?;
        let cert_pem = cert.to_pem()?;

        let result = verify_key_matches_certificate_pem(
            std::str::from_utf8(&key_pem)?,
            std::str::from_utf8(&cert_pem)?,
            passphrase,
        )?;

        assert!(!result);

        Ok(())
    }

    #[test]
    fn test_verify_key_matches_certificate_pem_invalid_key() -> Result<()> {
        let cert_spec = Certificate {
            common_name: "test.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: true,
            subject_alternative_names: Vec::new(),
        };

        let key_pair = generate_key_pair(&cert_spec)?;
        let cert = generate_self_signed_certificate(&cert_spec, &key_pair)?;

        let passphrase = b"testpassphrase";
        let cert_pem = cert.to_pem()?;

        let result = verify_key_matches_certificate_pem(
            "invalid key pem",
            std::str::from_utf8(&cert_pem)?,
            passphrase,
        );

        assert!(result.is_err());

        Ok(())
    }

    #[test]
    fn test_verify_key_matches_certificate_pem_invalid_cert() -> Result<()> {
        let cert_spec = Certificate {
            common_name: "test.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: true,
            subject_alternative_names: Vec::new(),
        };

        let key_pair = generate_key_pair(&cert_spec)?;

        let passphrase = b"testpassphrase";
        let key_pem =
            key_pair.private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), passphrase)?;

        let result = verify_key_matches_certificate_pem(
            std::str::from_utf8(&key_pem)?,
            "invalid cert pem",
            passphrase,
        );

        assert!(result.is_err());

        Ok(())
    }

    #[test]
    fn test_verify_key_matches_certificate_pem_wrong_passphrase() -> Result<()> {
        let cert_spec = Certificate {
            common_name: "test.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: true,
            subject_alternative_names: Vec::new(),
        };

        let key_pair = generate_key_pair(&cert_spec)?;
        let cert = generate_self_signed_certificate(&cert_spec, &key_pair)?;

        let passphrase = b"testpassphrase";
        let wrong_passphrase = b"wrongpassphrase";
        let key_pem =
            key_pair.private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), passphrase)?;
        let cert_pem = cert.to_pem()?;

        let result = verify_key_matches_certificate_pem(
            std::str::from_utf8(&key_pem)?,
            std::str::from_utf8(&cert_pem)?,
            wrong_passphrase,
        );

        assert!(result.is_err());

        Ok(())
    }

    #[test]
    fn test_verify_key_matches_csr_pem_success() -> Result<()> {
        let cert_spec = Certificate {
            common_name: "test.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: false,
            subject_alternative_names: Vec::new(),
        };

        let key_pair = generate_key_pair(&cert_spec)?;
        let csr = generate_csr(&cert_spec, &key_pair)?;

        let passphrase = b"testpassphrase";
        let key_pem =
            key_pair.private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), passphrase)?;
        let csr_pem = csr.to_pem()?;

        let result = verify_key_matches_csr_pem(
            std::str::from_utf8(&key_pem)?,
            std::str::from_utf8(&csr_pem)?,
            passphrase,
        )?;

        assert!(result);

        Ok(())
    }

    #[test]
    fn test_verify_key_matches_csr_pem_mismatch() -> Result<()> {
        let cert_spec = Certificate {
            common_name: "test.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: false,
            subject_alternative_names: Vec::new(),
        };

        let key_pair1 = generate_key_pair(&cert_spec)?;
        let key_pair2 = generate_key_pair(&cert_spec)?;
        let csr = generate_csr(&cert_spec, &key_pair1)?;

        let passphrase = b"testpassphrase";
        let key_pem =
            key_pair2.private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), passphrase)?;
        let csr_pem = csr.to_pem()?;

        let result = verify_key_matches_csr_pem(
            std::str::from_utf8(&key_pem)?,
            std::str::from_utf8(&csr_pem)?,
            passphrase,
        )?;

        assert!(!result);

        Ok(())
    }

    #[test]
    fn test_verify_key_matches_csr_pem_invalid_key() -> Result<()> {
        let cert_spec = Certificate {
            common_name: "test.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: false,
            subject_alternative_names: Vec::new(),
        };

        let key_pair = generate_key_pair(&cert_spec)?;
        let csr = generate_csr(&cert_spec, &key_pair)?;

        let passphrase = b"testpassphrase";
        let csr_pem = csr.to_pem()?;

        let result = verify_key_matches_csr_pem(
            "invalid key pem",
            std::str::from_utf8(&csr_pem)?,
            passphrase,
        );

        assert!(result.is_err());

        Ok(())
    }

    #[test]
    fn test_verify_key_matches_csr_pem_invalid_csr() -> Result<()> {
        let cert_spec = Certificate {
            common_name: "test.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: false,
            subject_alternative_names: Vec::new(),
        };

        let key_pair = generate_key_pair(&cert_spec)?;

        let passphrase = b"testpassphrase";
        let key_pem =
            key_pair.private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), passphrase)?;

        let result = verify_key_matches_csr_pem(
            std::str::from_utf8(&key_pem)?,
            "invalid csr pem",
            passphrase,
        );

        assert!(result.is_err());

        Ok(())
    }

    #[test]
    fn test_verify_key_matches_csr_pem_wrong_passphrase() -> Result<()> {
        let cert_spec = Certificate {
            common_name: "test.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: false,
            subject_alternative_names: Vec::new(),
        };

        let key_pair = generate_key_pair(&cert_spec)?;
        let csr = generate_csr(&cert_spec, &key_pair)?;

        let passphrase = b"testpassphrase";
        let wrong_passphrase = b"wrongpassphrase";
        let key_pem =
            key_pair.private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), passphrase)?;
        let csr_pem = csr.to_pem()?;

        let result = verify_key_matches_csr_pem(
            std::str::from_utf8(&key_pem)?,
            std::str::from_utf8(&csr_pem)?,
            wrong_passphrase,
        );

        assert!(result.is_err());

        Ok(())
    }

    #[test]
    fn test_generate_certificate_with_multiple_sans() -> Result<()> {
        let cert_spec = Certificate {
            common_name: "test.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: true,
            subject_alternative_names: vec![
                "www.example.com".to_string(),
                "api.example.com".to_string(),
            ],
        };

        let key_pair = generate_key_pair(&cert_spec)?;
        let cert = generate_self_signed_certificate(&cert_spec, &key_pair)?;

        assert!(cert.public_key()?.public_eq(&key_pair));

        Ok(())
    }

    #[test]
    fn test_generate_csr_with_multiple_sans() -> Result<()> {
        let cert_spec = Certificate {
            common_name: "test.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: false,
            subject_alternative_names: vec![
                "www.example.com".to_string(),
                "api.example.com".to_string(),
            ],
        };

        let key_pair = generate_key_pair(&cert_spec)?;
        let csr = generate_csr(&cert_spec, &key_pair)?;

        assert!(csr.public_key()?.public_eq(&key_pair));

        Ok(())
    }

    #[test]
    fn test_generate_wildcard_certificate() -> Result<()> {
        let cert_spec = Certificate {
            common_name: "*.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: true,
            subject_alternative_names: Vec::new(),
        };

        let key_pair = generate_key_pair(&cert_spec)?;
        let cert = generate_self_signed_certificate(&cert_spec, &key_pair)?;

        assert!(cert.public_key()?.public_eq(&key_pair));

        Ok(())
    }

    #[test]
    fn test_generate_wildcard_csr() -> Result<()> {
        let cert_spec = Certificate {
            common_name: "*.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: false,
            subject_alternative_names: Vec::new(),
        };

        let key_pair = generate_key_pair(&cert_spec)?;
        let csr = generate_csr(&cert_spec, &key_pair)?;

        assert!(csr.public_key()?.public_eq(&key_pair));

        Ok(())
    }

    #[test]
    fn test_wildcard_with_multiple_sans() -> Result<()> {
        let cert_spec = Certificate {
            common_name: "*.example.com".to_string(),
            organization: "Test Org".to_string(),
            locality: "Test City".to_string(),
            state: "Test State".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: true,
            subject_alternative_names: vec![
                "example.com".to_string(),
                "*.api.example.com".to_string(),
            ],
        };

        let key_pair = generate_key_pair(&cert_spec)?;
        let cert = generate_self_signed_certificate(&cert_spec, &key_pair)?;

        assert!(cert.public_key()?.public_eq(&key_pair));

        Ok(())
    }

    #[test]
    fn test_extend_certificates_with_sans() -> Result<()> {
        let yaml = r#"
- common_name: "test.example.com"
  organization: "Test Org"
  locality: "Test City"
  state: "Test State"
  country: "US"
  key_size_bits: 2048
  self_signed: true
  subject_alternative_names:
    - "www.example.com"
    - "api.example.com"
"#;
        let mut certificates = Vec::new();
        extend_certificates_from_contents(&mut certificates, yaml)?;

        assert_eq!(certificates.len(), 1);
        let cert = certificates.first().context("no first")?;
        assert_eq!(cert.common_name, "test.example.com");
        assert_eq!(cert.subject_alternative_names.len(), 2);
        assert_eq!(
            cert.subject_alternative_names.first().context("no first")?,
            "www.example.com"
        );
        assert_eq!(
            cert.subject_alternative_names.get(1).context("no second")?,
            "api.example.com"
        );

        Ok(())
    }

    #[test]
    fn test_extend_certificates_without_sans() -> Result<()> {
        let yaml = r#"
- common_name: "test.example.com"
  organization: "Test Org"
  locality: "Test City"
  state: "Test State"
  country: "US"
  key_size_bits: 2048
  self_signed: true
"#;
        let mut certificates = Vec::new();
        extend_certificates_from_contents(&mut certificates, yaml)?;

        assert_eq!(certificates.len(), 1);
        let cert = certificates.first().context("no first")?;
        assert_eq!(cert.common_name, "test.example.com");
        assert_eq!(cert.subject_alternative_names.len(), 0);

        Ok(())
    }

    #[test]
    fn test_extend_certificates_with_san_alias() -> Result<()> {
        let yaml = r#"
- common_name: "*.example.com"
  organization: "Example Inc."
  locality: "Example locality"
  state: "Example state"
  country: "US"
  key_size_bits: 4096
  self_signed: false
  san:
    - "*.example.com"
    - "*.myexample.org"
    - "*.examplehosting.net"
"#;
        let mut certificates = Vec::new();
        extend_certificates_from_contents(&mut certificates, yaml)?;

        assert_eq!(certificates.len(), 1);
        let cert = certificates.first().context("no first")?;
        assert_eq!(cert.common_name, "*.example.com");
        assert!(!cert.self_signed);
        assert_eq!(cert.subject_alternative_names.len(), 3);
        assert_eq!(
            cert.subject_alternative_names.first().context("no first")?,
            "*.example.com"
        );
        assert_eq!(
            cert.subject_alternative_names.get(1).context("no second")?,
            "*.myexample.org"
        );
        assert_eq!(
            cert.subject_alternative_names.get(2).context("no third")?,
            "*.examplehosting.net"
        );

        Ok(())
    }

    #[test]
    fn test_file_name_from_common_name_plain() {
        assert_eq!(
            file_name_from_common_name("example.com"),
            "example.com"
        );
    }

    #[test]
    fn test_file_name_from_common_name_wildcard() {
        assert_eq!(
            file_name_from_common_name("*.example.com"),
            "wildcard.example.com"
        );
    }

    #[test]
    fn test_generate_wildcard_csr_with_multiple_sans() -> Result<()> {
        let cert_spec = Certificate {
            common_name: "*.example.com".to_string(),
            organization: "Example Inc.".to_string(),
            locality: "Example locality".to_string(),
            state: "Example state".to_string(),
            country: "US".to_string(),
            key_size_bits: 2048,
            self_signed: false,
            subject_alternative_names: vec![
                "*.example.com".to_string(),
                "*.myexample.org".to_string(),
                "*.examplehosting.net".to_string(),
            ],
        };

        let key_pair = generate_key_pair(&cert_spec)?;
        let csr = generate_csr(&cert_spec, &key_pair)?;

        assert!(csr.public_key()?.public_eq(&key_pair));

        Ok(())
    }
}
