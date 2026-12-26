use anyhow::Result;
use clap::{Parser, Subcommand};
use std::io::Read;
use std::path::PathBuf;
use vpn_rs::{config, net};
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Parser)]
#[command(version, about = "A small Noise-based VPN")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print a new random private key
    Genkey,
    /// Read a private key from stdin and print its public key
    Pubkey,
    /// Bring the tunnel up using the given config file (needs CAP_NET_ADMIN)
    Up { config: PathBuf },
    /// Show a config file as a QR code (for importing into the Android app)
    Qr { config: PathBuf },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Genkey => {
            println!("{}", config::encode_key(&StaticSecret::random().to_bytes()));
        }
        Command::Pubkey => {
            let mut input = String::new();
            std::io::stdin().read_to_string(&mut input)?;
            let secret = StaticSecret::from(config::decode_key(&input)?);
            println!(
                "{}",
                config::encode_key(PublicKey::from(&secret).as_bytes())
            );
        }
        Command::Up { config } => net::up(config::Config::load(&config)?)?,
        Command::Qr { config } => {
            let text = std::fs::read_to_string(&config)?;
            config::Config::parse(&text)?; // only show valid configs
            let qr = qrcode::QrCode::new(text.as_bytes())
                .map_err(|e| anyhow::anyhow!("cannot make QR code: {e:?}"))?;
            println!(
                "{}",
                qr.render::<qrcode::render::unicode::Dense1x2>()
                    .quiet_zone(true)
                    .build()
            );
            eprintln!("This QR code contains the private key: do not share it.");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("vpn").chain(args.iter().copied()))
    }

    #[test]
    fn parses_subcommands() {
        assert!(matches!(
            parse(&["genkey"]).unwrap().command,
            Command::Genkey
        ));
        assert!(matches!(
            parse(&["pubkey"]).unwrap().command,
            Command::Pubkey
        ));
        match parse(&["up", "/etc/vpn.toml"]).unwrap().command {
            Command::Up { config } => assert_eq!(config, PathBuf::from("/etc/vpn.toml")),
            _ => panic!("expected up"),
        }
        match parse(&["qr", "c.toml"]).unwrap().command {
            Command::Qr { config } => assert_eq!(config, PathBuf::from("c.toml")),
            _ => panic!("expected qr"),
        }
    }

    #[test]
    fn rejects_bad_usage() {
        assert!(parse(&[]).is_err());
        assert!(parse(&["bogus"]).is_err());
        assert!(parse(&["up"]).is_err()); // config path required
        assert!(parse(&["qr"]).is_err());
        assert!(parse(&["genkey", "extra"]).is_err());
    }

    #[test]
    fn key_roundtrip_matches_pubkey_command_logic() {
        let secret = StaticSecret::from([7u8; 32]);
        let enc = config::encode_key(&secret.to_bytes());
        // `pubkey` trims surrounding whitespace such as the newline from `genkey`
        let back = StaticSecret::from(config::decode_key(&format!("{enc}\n")).unwrap());
        assert_eq!(
            PublicKey::from(&back).as_bytes(),
            PublicKey::from(&secret).as_bytes()
        );
        assert_eq!(
            config::encode_key(PublicKey::from(&back).as_bytes()).len(),
            44
        );
    }
}
