use anyhow::Result;
use clap::Parser;
use human_panic::setup_panic;
use mkcert::Config;
use std::path::PathBuf;

fn main() -> Result<()> {
    setup_panic!();

    let args = Cli::parse();

    let config = Config::build(args.file, args.bundle)?;
    mkcert::run(config)?;
    Ok(())
}

// const HELP: &str = "Error: {e}\nTry 'mkcert --help' for more information.";
const CLI_HELP_TEMPLATE: &str = "
{about}
https://github.com/andreaslongo/mkcert

{usage-heading} {usage}

{all-args}";

#[derive(Debug, Parser)]
#[command(about, version, arg_required_else_help(true), help_template = CLI_HELP_TEMPLATE)]
struct Cli {
    /// Certificate template file (.yaml)
    #[arg(short, long)]
    file: Option<Vec<PathBuf>>,

    /// Private key file (.key). Bundles the private key with a certificate into a PKCS #12 file
    /// (.p12).
    #[arg(short, long)]
    bundle: Option<Vec<PathBuf>>,
}
