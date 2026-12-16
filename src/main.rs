mod listener;
mod port_mapping;
mod private_side;
mod proxy;
mod public_side;
mod udp;

#[cfg(test)]
mod e2e_tests;

use std::{
    net::SocketAddr, path::{Path, PathBuf}, sync::Arc,
};

use clap::Parser;
use color_eyre::eyre::Context;
use tracing_subscriber::EnvFilter;

use crate::{
    port_mapping::PortMapping, private_side::{PrivateConfig, private_side}, public_side::{PublicConfig, public_side},
};

const ALPN: &[u8] = b"/sock-it-forward/0";

/// Starting and minimum MTU for the tunnel. The 1200 default leaves too little datagram
/// room to carry QUIC Initials (>=1200B) plus our header, so tunneled handshakes would
/// fail. Discovery still raises it on good paths.
///
/// It's the minimum too because black hole detection can't tell congestion from a
/// black hole: a big tunneled download loses bursts of full size packets, which drops
/// the MTU to the minimum for a minute and every tunneled QUIC packet with it
const MIN_MTU: u16 = 1400;

fn transport_config() -> iroh::endpoint::QuicTransportConfig {
    iroh::endpoint::QuicTransportConfig::builder()
        .initial_mtu(MIN_MTU)
        .min_mtu(MIN_MTU)
        .build()
}

#[derive(clap::Parser)]
enum Command {
    Public {
        /// Addresses to accept TCP conns on
        #[arg(short, long)]
        addrs: Vec<SocketAddr>,
        /// Addresses to accept UDP packets on
        #[arg(short, long)]
        udp_addrs: Vec<SocketAddr>,
        /// Only allowed private-side public key in Base64 or hex
        #[arg(short = 'k', long)]
        private_side_key: iroh::PublicKey,
        /// Loads/creates a key in this file
        #[arg(short, long)]
        secret_key: Option<PathBuf>,
    },
    Private {
        #[arg(short, long)]
        public_side_key: iroh::PublicKey,
        /// Loads/creates a key in this file
        #[arg(short, long)]
        secret_key: Option<PathBuf>,
        #[arg(short = 'm', long = "map", required = true)]
        mappings: Vec<PortMapping>,
    },
}

fn main() -> color_eyre::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or(EnvFilter::new("info,iroh::net_report::report=error,sock_it_forward=debug")),
        )
        .init();

    let command = Command::parse();

    // Every proxied TCP conn and UDP flow holds an fd, and the default soft limit
    // (often 1024) is far below what the system allows
    match rlimit::increase_nofile_limit(u64::MAX) {
        Ok(limit) => tracing::debug!("open file limit is {limit}"),
        Err(err) => tracing::warn!("couldn't raise open file limit: {err}"),
    }

    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    match command {
        Command::Public {
            addrs,
            udp_addrs,
            private_side_key,
            secret_key,
        } => {
            rt.block_on(public_side(PublicConfig {
                addrs,
                udp_addrs,
                allowed_peer_key: private_side_key,
                secret_key: if let Some(path) = secret_key {
                    load_secret_key(&path)?
                } else {
                    iroh::SecretKey::generate()
                },
            }))?;
        }
        Command::Private {
            public_side_key,
            secret_key,
            mappings,
        } => {
            rt.block_on(private_side(PrivateConfig {
                public_endpoint_addr: iroh::EndpointAddr::new(public_side_key),
                port_mappings: Arc::from(mappings),
                secret_key: if let Some(path) = secret_key {
                    // load/create file
                    load_secret_key(&path)?
                } else {
                    // new key
                    iroh::SecretKey::generate()
                },
            }))?;
        }
    }

    Ok(())
}

/// Creates `path` readable only by its owner, so other local users can't take the key
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(bytes)
}

/// Loads key from `path` or generate a key and stores it at `path`
fn load_secret_key(path: &Path) -> color_eyre::Result<iroh::SecretKey> {
    let key = if std::fs::exists(path)? {
        let bytes = std::fs::read(path).context("reading and validating file")?;
        iroh::SecretKey::from_bytes(bytes.as_slice().try_into()?)
    } else {
        let key = iroh::SecretKey::generate();
        write_private(path, &key.to_bytes()).context("writing new secret key")?;
        key
    };

    // Also write public key for reference
    std::fs::write(path.with_added_extension("pub"), key.public().as_bytes())?;

    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_secret_key_is_owner_only() {
        let dir = std::env::temp_dir().join(format!("sock-it-forward-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("secret.key");
        std::fs::remove_file(&path).ok();

        let key = load_secret_key(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Loads the same key back
        assert_eq!(load_secret_key(&path).unwrap().public(), key.public());

        std::fs::remove_dir_all(&dir).ok();
    }
}
