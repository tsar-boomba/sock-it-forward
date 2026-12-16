use std::{collections::HashMap, net::SocketAddr, rc::Rc, sync::Arc, time::Duration};

use arc_swap::ArcSwapOption;
use color_eyre::eyre::{WrapErr, eyre};
use iroh::{
    Endpoint,
    endpoint::{Connection, presets},
};
use proxy_protocol::{
    ProxyHeader,
    version2::{ProxyAddresses, ProxyCommand, ProxyTransportProtocol},
};

use crate::{
    ALPN,
    listener::{Accepted, Listeners},
    proxy::{ActiveStreams, proxy, set_keepalive},
    transport_config, udp,
};

/// Max time to wait for the private side to allow a new stream
const OPEN_STREAM_TIMEOUT: Duration = Duration::from_secs(10);

pub struct PublicConfig {
    pub addrs: Vec<SocketAddr>,
    pub udp_addrs: Vec<SocketAddr>,
    /// The one and only key pair allowed to connect the private
    /// to the private side to the public side of the forwarder
    pub allowed_peer_key: iroh::PublicKey,
    pub secret_key: iroh::SecretKey,
}

#[derive(Clone)]
struct PublicState {
    iroh_conn: Arc<ArcSwapOption<iroh::endpoint::Connection>>,
    active_streams: ActiveStreams,
}

struct PublicServer {
    listeners: Arc<Listeners>,
    state: Arc<PublicState>,
}

impl PublicServer {
    async fn accept(&self) -> color_eyre::Result<()> {
        let Accepted {
            mut stream,
            local_addr,
            remote_addr,
        } = self.listeners.accept().await;
        tracing::debug!(
            "forwarding conn on {local_addr} from {remote_addr} ({} active)",
            self.state.active_streams.get()
        );

        tokio::task::spawn_local({
            let state = self.state.clone();
            async move {
                let _active = state.active_streams.track();

                let conn_opt = state.iroh_conn.load();
                let Some(iroh_conn) = conn_opt.as_deref() else {
                    tracing::warn!("got conn without private side connected!");
                    return;
                };

                set_keepalive(&stream);

                // open_bi only waits when the private side's stream limit is hit. If it doesn't
                // free up in time, close the conn so the private side reconnects with a fresh limit
                let (mut send, mut recv) =
                    match tokio::time::timeout(OPEN_STREAM_TIMEOUT, iroh_conn.open_bi()).await {
                        Ok(Ok(streams)) => streams,
                        Ok(Err(err)) => {
                            tracing::warn!("Couldn't open new bidi: {err:?}");
                            return;
                        }
                        Err(_) => {
                            tracing::error!(
                                "Timed out opening new bidi ({} active), closing conn to private side",
                                state.active_streams.get()
                            );
                            iroh_conn.close(0u32.into(), b"stream limit reached");
                            return;
                        }
                    };

                // Write connection information into stream before data
                // this is used on the private side for routing. Private side
                // can also choose to passthrough to downstream servers
                let proxy_header = create_proxy_header(local_addr, remote_addr);
                if let Err(err) = send
                    .write_all(&*proxy_protocol::encode(proxy_header).unwrap())
                    .await
                {
                    tracing::error!("Error wirting proxy header: {err:?}");
                    return;
                };

                if let Err(err) = proxy(&mut stream, &mut send, &mut recv).await {
                    tracing::debug!("conn from {remote_addr} ended with error: {err}");
                }
            }
        });

        Ok(())
    }

    async fn run(self) -> ! {
        loop {
            if let Err(err) = self.accept().await {
                tracing::error!("accept err: {err}");
            }
        }
    }
}

/// UDP listeners keyed by `(port, is_ipv4)` so replies go out the socket the
/// client sent to, even when v4 and v6 listeners share a port
type UdpSockets = Rc<HashMap<(u16, bool), Rc<tokio::net::UdpSocket>>>;

/// Forwards packets from clients on `socket` to the private side
async fn udp_listen(socket: Rc<tokio::net::UdpSocket>, port: u16, state: Arc<PublicState>) -> ! {
    let mut buf = vec![0u8; udp::MAX_UDP_SIZE];
    loop {
        let (n, client) = match socket.recv_from(&mut buf).await {
            Ok(res) => res,
            Err(err) => {
                tracing::trace!("UDP recv error on port {port}: {err}");
                continue;
            }
        };

        let conn_opt = state.iroh_conn.load();
        let Some(iroh_conn) = conn_opt.as_deref() else {
            tracing::trace!("got UDP packet without private side connected!");
            continue;
        };
        udp::send(iroh_conn, port, client, &buf[..n]);
    }
}

fn bind_udp(addr: SocketAddr, only_v6: bool) -> std::io::Result<tokio::net::UdpSocket> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    if addr.is_ipv6() {
        socket.set_only_v6(only_v6)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    tokio::net::UdpSocket::from_std(socket.into())
}

/// Sends replies from the private side back to clients until `conn` dies
async fn udp_replies(conn: Connection, sockets: UdpSockets) {
    while let Ok(datagram) = conn.read_datagram().await {
        let Some((port, client, payload)) = udp::decode(&datagram) else {
            tracing::warn!("got malformed datagram from private side");
            continue;
        };
        let Some(socket) = sockets.get(&(port, client.is_ipv4())) else {
            tracing::trace!("got UDP reply for unknown listener port {port}");
            continue;
        };
        // Waiting for buffer space would stall replies to every other client,
        // so drop like UDP normally does when the send buffer is full
        if let Err(err) = socket.try_send_to(&payload, client) {
            tracing::trace!("dropping UDP reply to {client}: {err}");
        }
    }
}

pub async fn public_side(config: PublicConfig) -> color_eyre::Result<()> {
    let public = PublicSide::bind(&config).await?;

    let endpoint = Endpoint::builder(presets::N0)
        .secret_key(config.secret_key)
        .transport_config(transport_config())
        .bind()
        .await?;
    endpoint.online().await;
    // Get the endpoint's address so that we can connect to it.
    let addr = endpoint.addr();
    tracing::info!("server iroh at {addr:#?}");
    tracing::info!("server public key: {}", addr.id);

    public.run(endpoint, config.allowed_peer_key).await
}

/// Public side with its listeners bound, split from [`public_side`] so tests
/// can bind to port 0 and bring their own endpoint
pub struct PublicSide {
    listeners: Arc<Listeners>,
    udp_sockets: UdpSockets,
}

impl PublicSide {
    pub async fn bind(config: &PublicConfig) -> color_eyre::Result<Self> {
        if config.addrs.is_empty() && config.udp_addrs.is_empty() {
            return Err(eyre!("need at least one TCP or UDP address to listen on"));
        }

        let listeners = Arc::new(Listeners::new(&config.addrs).await?);

        for addr in listeners.addrs() {
            tracing::info!("TCP listening at: {}", addr);
        }

        let mut udp_sockets = HashMap::new();
        for addr in &config.udp_addrs {
            // A v6 wildcard socket also takes the v4 port by default, so make it
            // v6-only when there's a separate v4 listener on the same port
            let only_v6 = addr.is_ipv6()
                && config
                    .udp_addrs
                    .iter()
                    .any(|other| other.is_ipv4() && other.port() == addr.port());
            let socket = bind_udp(*addr, only_v6).wrap_err_with(|| format!("binding UDP to {addr}"))?;
            let local_addr = socket.local_addr()?;
            tracing::info!("UDP listening at: {local_addr}");
            // Datagrams only carry the port, so replies couldn't pick between two of these
            let key = (local_addr.port(), local_addr.is_ipv4());
            if udp_sockets.insert(key, Rc::new(socket)).is_some() {
                return Err(eyre!(
                    "multiple UDP listeners on port {} for the same IP family",
                    key.0
                ));
            }
        }

        Ok(Self {
            listeners,
            udp_sockets: Rc::new(udp_sockets),
        })
    }

    #[cfg(test)]
    pub fn tcp_addrs(&self) -> Vec<SocketAddr> {
        self.listeners.addrs().collect()
    }

    #[cfg(test)]
    pub fn udp_addrs(&self) -> Vec<SocketAddr> {
        self.udp_sockets
            .values()
            .map(|s| s.local_addr().unwrap())
            .collect()
    }

    pub async fn run(
        self,
        endpoint: Endpoint,
        allowed_peer_key: iroh::PublicKey,
    ) -> color_eyre::Result<()> {
        let Self {
            listeners,
            udp_sockets,
        } = self;
        endpoint.set_alpns(vec![ALPN.to_vec()]);

        let state = Arc::new(PublicState {
            iroh_conn: Arc::new(ArcSwapOption::empty()),
            active_streams: ActiveStreams::default(),
        });

        // UDP is light enough to stay on this thread with the flows it feeds
        for (&(port, _), socket) in udp_sockets.iter() {
            tokio::task::spawn_local(udp_listen(socket.clone(), port, state.clone()));
        }

        // Spawn up to n-1 threads for handling incoming connections. Skipped
        // without TCP listeners since accept would spin on an empty set
        let tcp_threads = if listeners.addrs().next().is_none() {
            0
        } else {
            (num_cpus::get() - 1).max(1)
        };
        for _ in 0..tcp_threads {
            let server = PublicServer {
                listeners: listeners.clone(),
                state: state.clone(),
            };

            std::thread::spawn(move || {
                tokio::runtime::LocalRuntime::new()
                    .unwrap()
                    .block_on(server.run())
            });
        }

        tracing::info!("waiting for private side to connect...");
        while let Some(incoming) = endpoint.accept().await {
            match incoming.await {
                Ok(conn) => {
                    if conn.remote_id() != allowed_peer_key {
                        tracing::info!("unrecognized private side tried to connect!");
                        conn.close(0u32.into(), b"");
                        continue;
                    }

                    tracing::info!("got new conn from private side!");
                    if !udp_sockets.is_empty() {
                        tokio::task::spawn_local(udp_replies(conn.clone(), udp_sockets.clone()));
                    }
                    state.iroh_conn.swap(Some(Arc::new(conn)));
                }
                Err(err) => {
                    tracing::error!("Error accepting iroh conn: {err:?}")
                }
            }
        }

        Ok(())
    }
}

fn create_proxy_header(local_addr: SocketAddr, peer_addr: SocketAddr) -> ProxyHeader {
    ProxyHeader::Version2 {
        command: ProxyCommand::Proxy,
        transport_protocol: ProxyTransportProtocol::Stream,
        addresses: match peer_addr {
            SocketAddr::V4(socket_addr_v4) => ProxyAddresses::Ipv4 {
                source: socket_addr_v4,
                destination: match local_addr {
                    SocketAddr::V4(socket_addr_v4) => socket_addr_v4,
                    SocketAddr::V6(_) => unreachable!(),
                },
            },
            SocketAddr::V6(socket_addr_v6) => ProxyAddresses::Ipv6 {
                source: socket_addr_v6,
                destination: match local_addr {
                    SocketAddr::V4(_) => unreachable!(),
                    SocketAddr::V6(socket_addr_v6) => socket_addr_v6,
                },
            },
        },
    }
}
