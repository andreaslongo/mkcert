use anyhow::Result;
use clap::{Parser, Subcommand};
use human_panic::setup_panic;
use std::path::PathBuf;

fn main() -> Result<()> {
    setup_panic!();

    let cli = Cli::parse();

    match cli.command {
        Command::Create { files } => {
            mkcert::create_certificates(files)?;
        }
        Command::Bundle { key, cert, output } => {
            mkcert::bundle_to_p12(&key, &cert, output.as_deref())?;
        }
        Command::Decrypt { key, output } => {
            mkcert::decrypt_private_key(&key, &output)?;
        }
        Command::Extract { p12, output_dir } => {
            mkcert::extract_from_p12(&p12, output_dir.as_deref())?;
        }
        Command::PrintCert { cert } => {
            mkcert::print_certificate(&cert)?;
        }
        Command::PrintCsr { csr } => {
            mkcert::print_csr(&csr)?;
        }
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
        /// Certificate template file(s) (.yaml)
        #[arg(short, long, required = true)]
        files: Vec<PathBuf>,
    },
    /// Bundle a private key and certificate into a PKCS#12 file
    Bundle {
        /// Private key file (.key)
        #[arg(short, long)]
        key: PathBuf,
        /// Certificate file (.crt)
        #[arg(short, long)]
        cert: PathBuf,
        /// Output PKCS#12 file (.p12). If not specified, uses the key file's base name
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Decrypt an encrypted private key and save it unencrypted
    Decrypt {
        /// Encrypted private key file (.key)
        #[arg(short, long)]
        key: PathBuf,
        /// Output file for decrypted private key
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Extract private key and certificates from a PKCS#12 file
    Extract {
        /// PKCS#12 file (.p12)
        #[arg(short, long)]
        p12: PathBuf,
        /// Output directory. If not specified, uses the current directory
        #[arg(short, long)]
        output_dir: Option<PathBuf>,
    },
    /// Print the content of a certificate in plaintext
    PrintCert {
        /// Certificate file (.crt)
        #[arg(short, long)]
        cert: PathBuf,
    },
    /// Print the content of a certificate signing request in plaintext
    PrintCsr {
        /// Certificate signing request file (.csr)
        #[arg(short, long)]
        csr: PathBuf,
    },
}
