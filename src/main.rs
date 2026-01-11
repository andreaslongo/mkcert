use anyhow::Result;
use clap::{Parser, Subcommand};
use human_panic::setup_panic;
use std::path::PathBuf;

fn main() -> Result<()> {
    setup_panic!();

    let cli = Cli::parse();

    match cli.command {
        Command::Create { yaml } => {
            mkcert::create_certificates(yaml)?;
        }
        Command::Bundle { key, crt, output } => {
            mkcert::bundle_to_p12(&key, &crt, output.as_deref())?;
        }
        Command::Decrypt { key, output } => {
            mkcert::decrypt_private_key(&key, &output)?;
        }
        Command::Extract { p12, output_dir } => {
            mkcert::extract_from_p12(&p12, output_dir.as_deref())?;
        }
        Command::Check { subcommand } => match subcommand {
            CheckSubcommand::Crt { key, crt } => {
                mkcert::check_key_matches_certificate(&key, &crt)?;
            }
            CheckSubcommand::Csr { key, csr } => {
                mkcert::check_key_matches_csr(&key, &csr)?;
            }
        },
        Command::Show { subcommand } => match subcommand {
            ShowSubcommand::Crt { file } => {
                mkcert::print_certificate(&file)?;
            }
            ShowSubcommand::Csr { file } => {
                mkcert::print_csr(&file)?;
            }
        },
    }

    Ok(())
}

const CLI_HELP_TEMPLATE: &str = "
{about}
https://github.com/andreaslongo/mkcert

{usage-heading} {usage}

{all-args}";

/// A simple program to create X.509 certificates
#[derive(Debug, Parser)]
#[command(about, version, arg_required_else_help(true), help_template = CLI_HELP_TEMPLATE)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create new certificates and private keys from YAML template files
    Create {
        /// Template file (.yaml)
        #[arg(long, required = true)]
        yaml: Vec<PathBuf>,
    },
    /// Bundle a private key and certificate into a PKCS#12 file
    Bundle {
        /// Private key file (.key)
        #[arg(long)]
        key: PathBuf,
        /// Certificate file (.crt)
        #[arg(long)]
        crt: PathBuf,
        /// Output PKCS#12 file (.p12). If not specified, uses the key file's base name
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Decrypt an encrypted private key and save it unencrypted
    Decrypt {
        /// Encrypted private key file (.key)
        #[arg(long)]
        key: PathBuf,
        /// Output file for decrypted private key (.key)
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Extract private key and certificates from a PKCS#12 file
    Extract {
        /// PKCS#12 file (.p12)
        #[arg(long)]
        p12: PathBuf,
        /// Output directory. If not specified, uses the current directory
        #[arg(long)]
        output_dir: Option<PathBuf>,
    },
    /// Check if a private key matches a certificate or CSR
    Check {
        #[command(subcommand)]
        subcommand: CheckSubcommand,
    },
    /// Show the content of a certificate or CSR in plaintext
    Show {
        #[command(subcommand)]
        subcommand: ShowSubcommand,
    },
}

#[derive(Debug, Subcommand)]
enum CheckSubcommand {
    /// Check if a private key matches a certificate
    Crt {
        /// Private key file (.key)
        #[arg(long)]
        key: PathBuf,
        /// Certificate file (.crt)
        #[arg(long)]
        crt: PathBuf,
    },
    /// Check if a private key matches a CSR
    Csr {
        /// Private key file (.key)
        #[arg(long)]
        key: PathBuf,
        /// Certificate signing request file (.csr)
        #[arg(long)]
        csr: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum ShowSubcommand {
    /// Show the content of a certificate in plaintext
    Crt {
        /// Certificate file (.crt)
        file: PathBuf,
    },
    /// Show the content of a certificate signing request in plaintext
    Csr {
        /// Certificate signing request file (.csr)
        file: PathBuf,
    },
}
