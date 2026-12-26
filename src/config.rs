use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use zeroize::Zeroizing;

/// Raw config file layout (TOML).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    private_key: String,
    /// Tunnel address with prefix, e.g. "10.8.0.1/24".
    address: String,
    /// UDP port to listen on. Needed when peers connect to us.
    listen_port: Option<u16>,
    /// Masquerade tunnel traffic out of this interface (server internet access).
    nat_interface: Option<String>,
    /// DNS servers to use while the tunnel is up.
    #[serde(default)]
    dns: Vec<Ipv4Addr>,
    /// Block all traffic outside the tunnel (needs a 0.0.0.0/0 peer).
    #[serde(default)]
    kill_switch: bool,
    peer: Vec<PeerFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerFile {
    public_key: String,
    /// Destinations routed to this peer, and sources accepted from it.
    allowed_ips: Vec<String>,
    /// "host:port" of the peer; if set, we initiate the handshake.
    endpoint: Option<String>,
}

/// An IPv4 network like 10.8.0.0/24.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Cidr {
    pub addr: Ipv4Addr,
    pub prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Self> {
        let (addr, prefix) = s.split_once('/').unwrap_or((s, "32"));
        let prefix: u8 = prefix.parse().context("invalid prefix length")?;
        if prefix > 32 {
            bail!("prefix length must be 0..=32");
        }
        Ok(Cidr {
            addr: addr
                .parse()
                .with_context(|| format!("invalid address {s}"))?,
            prefix,
        })
    }

    fn mask(self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix)
        }
    }

    pub fn contains(self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) ^ u32::from(self.addr)) & self.mask() == 0
    }

    /// The network part, e.g. 10.8.0.1/24 -> 10.8.0.0/24.
    pub fn network(self) -> Cidr {
        Cidr {
            addr: (u32::from(self.addr) & self.mask()).into(),
            prefix: self.prefix,
        }
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

pub struct PeerConfig {
    pub public_key: [u8; 32],
    pub allowed_ips: Vec<Cidr>,
    pub endpoint: Option<SocketAddr>,
}

/// Parsed and validated config.
pub struct Config {
    pub private_key: Zeroizing<[u8; 32]>,
    pub address: Cidr,
    pub listen_port: u16,
    pub nat_interface: Option<String>,
    pub dns: Vec<Ipv4Addr>,
    pub kill_switch: bool,
    pub peers: Vec<PeerConfig>,
}

impl Config {
    /// True if some peer takes all traffic (allowed_ips 0.0.0.0/0).
    pub fn full_tunnel(&self) -> bool {
        self.peers
            .iter()
            .flat_map(|p| &p.allowed_ips)
            .any(|c| c.prefix == 0)
    }
}

impl Config {
    /// Load a config file. Refuses files readable by group/others, since they
    /// hold the private key. The check uses fstat on the opened file (not the
    /// path), so the file cannot be swapped between check and read.
    pub fn load(path: &Path) -> Result<Self> {
        use std::io::Read;
        let mut file =
            std::fs::File::open(path).with_context(|| format!("cannot read {}", path.display()))?;
        check_private_mode(&file, path)?;
        let mut text = Zeroizing::new(String::new());
        file.read_to_string(&mut text)
            .with_context(|| format!("cannot read {}", path.display()))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut file: File = toml::from_str(text).context("invalid config")?;
        if file.peer.is_empty() {
            bail!("config needs at least one [[peer]]");
        }

        let mut peers = Vec::new();
        for (i, p) in file.peer.iter().enumerate() {
            let ctx = || format!("peer #{}", i + 1);
            let public_key = decode_key(&p.public_key).with_context(ctx)?;
            if peers
                .iter()
                .any(|q: &PeerConfig| q.public_key == public_key)
            {
                bail!("{}: duplicate public_key", ctx());
            }
            let allowed_ips = p
                .allowed_ips
                .iter()
                .map(|s| Cidr::parse(s))
                .collect::<Result<Vec<_>>>()
                .with_context(ctx)?;
            if allowed_ips.is_empty() {
                bail!("{}: allowed_ips must not be empty", ctx());
            }
            let endpoint = match &p.endpoint {
                Some(e) => Some(
                    e.to_socket_addrs()
                        .with_context(|| format!("cannot resolve endpoint {e}"))?
                        .find(SocketAddr::is_ipv4)
                        .context("endpoint has no IPv4 address")?,
                ),
                None => None,
            };
            peers.push(PeerConfig {
                public_key,
                allowed_ips,
                endpoint,
            });
        }
        if file.listen_port.is_none() && peers.iter().any(|p| p.endpoint.is_none()) {
            bail!("listen_port is required when a peer has no endpoint");
        }

        if let Some(name) = &file.nat_interface {
            check_interface_name(name)?;
        }
        let cfg = Config {
            private_key: {
                let raw = Zeroizing::new(std::mem::take(&mut file.private_key));
                Zeroizing::new(decode_key(&raw).context("invalid private_key")?)
            },
            address: Cidr::parse(&file.address).context("invalid address")?,
            listen_port: file.listen_port.unwrap_or(0),
            nat_interface: file.nat_interface,
            dns: file.dns,
            kill_switch: file.kill_switch,
            peers,
        };
        if cfg.kill_switch && !cfg.full_tunnel() {
            bail!("kill_switch needs a peer with allowed_ips = [\"0.0.0.0/0\"]");
        }
        Ok(cfg)
    }
}

/// The config holds the private key: refuse it if group/others have any access.
fn check_private_mode(file: &std::fs::File, path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = file.metadata()?.permissions().mode();
    if mode & 0o077 != 0 {
        bail!(
            "{} contains the private key but is accessible by others (mode {:03o}); run: chmod 600 {}",
            path.display(),
            mode & 0o777,
            path.display()
        );
    }
    Ok(())
}

/// Linux interface names: at most 15 bytes, no whitespace or '/', and not
/// starting with '-' (the name is passed to iptables as an argument).
fn check_interface_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 15
        && !name.starts_with('-')
        && !name
            .chars()
            .any(|c| c.is_whitespace() || c == '/' || c.is_control());
    if !ok {
        bail!("invalid nat_interface {name:?}");
    }
    Ok(())
}

pub fn decode_key(s: &str) -> Result<[u8; 32]> {
    let bytes = Zeroizing::new(STANDARD.decode(s.trim())?);
    let mut key = [0u8; 32];
    if bytes.len() != 32 {
        bail!("key must be 32 bytes");
    }
    key.copy_from_slice(&bytes);
    Ok(key)
}

pub fn encode_key(key: &[u8; 32]) -> String {
    STANDARD.encode(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_text() -> String {
        let k = encode_key(&[1; 32]);
        format!(
            "private_key = \"{k}\"\naddress = \"10.8.0.1/24\"\nlisten_port = 1\n\
             [[peer]]\npublic_key = \"{k}\"\nallowed_ips = [\"10.8.0.2\"]\n"
        )
    }

    #[test]
    fn load_enforces_key_file_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("vpn-rs-perm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("c.toml");
        std::fs::write(&path, cfg_text()).unwrap();
        for bad in [0o644, 0o640, 0o604, 0o660] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(bad)).unwrap();
            let err = Config::load(&path).err().expect("must refuse").to_string();
            assert!(err.contains("chmod 600"), "{err}");
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Config::load(&path).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cidr() {
        let c = Cidr::parse("10.8.0.1/24").unwrap();
        assert!(c.contains("10.8.0.200".parse().unwrap()));
        assert!(!c.contains("10.8.1.1".parse().unwrap()));
        assert_eq!(c.network().to_string(), "10.8.0.0/24");
        assert!(
            Cidr::parse("0.0.0.0/0")
                .unwrap()
                .contains("1.2.3.4".parse().unwrap())
        );
        assert_eq!(Cidr::parse("10.0.0.5").unwrap().prefix, 32);
        assert!(Cidr::parse("10.0.0.0/33").is_err());
    }

    #[test]
    fn rejects_duplicate_peers() {
        let k = encode_key(&[1; 32]);
        let text = format!(
            "private_key = \"{k}\"\naddress = \"10.8.0.1/24\"\nlisten_port = 1\n\
             [[peer]]\npublic_key = \"{k}\"\nallowed_ips = [\"10.8.0.2\"]\n\
             [[peer]]\npublic_key = \"{k}\"\nallowed_ips = [\"10.8.0.3\"]\n"
        );
        assert!(Config::parse(&text).is_err());
    }

    #[test]
    fn rejects_bad_nat_interface() {
        let k = encode_key(&[1; 32]);
        let mk = |nat: &str| {
            format!(
                "private_key = \"{k}\"\naddress = \"10.8.0.1/24\"\nlisten_port = 1\n\
                 nat_interface = \"{nat}\"\n\
                 [[peer]]\npublic_key = \"{k}\"\nallowed_ips = [\"10.8.0.2\"]\n"
            )
        };
        assert!(Config::parse(&mk("eth0")).is_ok());
        assert!(Config::parse(&mk("-j")).is_err());
        assert!(Config::parse(&mk("a b")).is_err());
        assert!(Config::parse(&mk("averyveryverylongname")).is_err());
    }

    #[test]
    fn rejects_malformed_input() {
        for text in ["", "\0\0\0", "private_key = 1", "[[peer]]"] {
            assert!(Config::parse(text).is_err());
        }
        assert!(decode_key("not base64!").is_err());
        assert!(decode_key(&STANDARD.encode([0u8; 31])).is_err());
        assert!(Cidr::parse("1.2.3.4/").is_err());
        assert!(Cidr::parse("/24").is_err());
    }
}
