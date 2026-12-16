//! Both sides plus upstreams in one process, all on random loopback ports.
//! Endpoints skip relays and address lookup and dial each other directly, so
//! nothing here touches the network

use std::{future::Future, net::SocketAddr, time::Duration};

use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey, endpoint::presets};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::spawn_local,
};

use crate::{
    port_mapping::PortMapping,
    private_side::{PrivateConfig, run_private},
    public_side::{PublicConfig, PublicSide},
    transport_config,
};

/// Upper bound on a whole test, so a bug fails it instead of hanging
const TEST_TIMEOUT: Duration = Duration::from_secs(30);

const LOCALHOST_0: &str = "127.0.0.1:0";

/// Runs `fut` on a local runtime like the real binary does
fn run<F: Future>(fut: F) -> F::Output {
    tokio::runtime::LocalRuntime::new()
        .unwrap()
        .block_on(async { tokio::time::timeout(TEST_TIMEOUT, fut).await.expect("test timed out") })
}

async fn local_endpoint(secret_key: SecretKey) -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .secret_key(secret_key)
        .relay_mode(RelayMode::Disabled)
        .portmapper_config(iroh::endpoint::PortmapperConfig::Disabled)
        .clear_ip_transports()
        .bind_addr(LOCALHOST_0)
        .unwrap()
        .transport_config(transport_config())
        .bind()
        .await
        .unwrap()
}

/// Bound public side listeners
struct Tunnel {
    tcp: Vec<SocketAddr>,
    udp: Vec<SocketAddr>,
}

/// Starts both sides with `tcp`/`udp` public listeners. `mappings` gets the
/// bound listeners since their ports aren't known until now
async fn start_tunnel(
    tcp: usize,
    udp: usize,
    mappings: impl FnOnce(&Tunnel) -> Vec<String>,
) -> Tunnel {
    let private_key = SecretKey::generate();
    let config = PublicConfig {
        addrs: vec![LOCALHOST_0.parse().unwrap(); tcp],
        udp_addrs: vec![LOCALHOST_0.parse().unwrap(); udp],
        allowed_peer_key: private_key.public(),
        secret_key: SecretKey::generate(),
    };
    let public = PublicSide::bind(&config).await.unwrap();
    let tunnel = Tunnel {
        tcp: public.tcp_addrs(),
        udp: public.udp_addrs(),
    };

    let public_ep = local_endpoint(config.secret_key).await;
    let public_addr = EndpointAddr::new(public_ep.id()).with_ip_addr(public_ep.bound_sockets()[0]);
    spawn_local(public.run(public_ep, config.allowed_peer_key));

    let port_mappings = mappings(&tunnel)
        .iter()
        .map(|m| m.parse::<PortMapping>().unwrap())
        .collect();
    let private_ep = local_endpoint(private_key.clone()).await;
    spawn_local(run_private(
        private_ep,
        PrivateConfig {
            public_endpoint_addr: public_addr,
            secret_key: private_key,
            port_mappings,
        },
    ));

    tunnel
}

/// Echoes every conn back until the client half-closes
async fn tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind(LOCALHOST_0).await.unwrap();
    let addr = listener.local_addr().unwrap();
    spawn_local(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            spawn_local(async move {
                let (mut read, mut write) = stream.split();
                tokio::io::copy(&mut read, &mut write).await.ok();
                write.shutdown().await.ok();
            });
        }
    });
    addr
}

/// Reads the PROXY header and replies with the client addr it names
async fn tcp_proxy_header_echo() -> SocketAddr {
    let listener = TcpListener::bind(LOCALHOST_0).await.unwrap();
    let addr = listener.local_addr().unwrap();
    spawn_local(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            spawn_local(async move {
                let mut header = vec![0u8; 16];
                stream.read_exact(&mut header).await.unwrap();
                let len = u16::from_be_bytes([header[14], header[15]]) as usize;
                header.resize(16 + len, 0);
                stream.read_exact(&mut header[16..]).await.unwrap();

                let proxy_protocol::ProxyHeader::Version2 { addresses, .. } =
                    proxy_protocol::parse(&mut header.as_slice()).unwrap()
                else {
                    panic!("expected a v2 header");
                };
                let proxy_protocol::version2::ProxyAddresses::Ipv4 { source, .. } = addresses
                else {
                    panic!("expected IPv4 addresses");
                };
                stream.write_all(source.to_string().as_bytes()).await.unwrap();
            });
        }
    });
    addr
}

async fn udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind(LOCALHOST_0).await.unwrap();
    let addr = socket.local_addr().unwrap();
    spawn_local(async move {
        let mut buf = vec![0u8; u16::MAX as usize];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            socket.send_to(&buf[..n], from).await.unwrap();
        }
    });
    addr
}

/// Sends `data` through one conn, half-closes and reads everything back.
/// Errors count as an empty reply since a refused stream may show up as a reset
async fn tcp_roundtrip(addr: SocketAddr, data: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let (mut read, mut write) = stream.split();
    let mut reply = Vec::new();
    let (_, res) = tokio::join!(
        async {
            write.write_all(data).await.ok();
            write.shutdown().await.ok();
        },
        read.read_to_end(&mut reply),
    );
    if res.is_err() {
        reply.clear();
    }
    reply
}

/// Retries until a conn makes it through, since the private side connects
/// in the background and conns before that are dropped
async fn wait_tcp_ready(addr: SocketAddr) {
    while tcp_roundtrip(addr, b"ping").await.is_empty() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Like [`wait_tcp_ready`], on its own socket so late replies to retried pings
/// can't land on the sockets a test checks
async fn wait_udp_ready(addr: SocketAddr) {
    let probe = UdpSocket::bind(LOCALHOST_0).await.unwrap();
    let mut buf = [0u8; 16];
    loop {
        probe.send_to(b"ping", addr).await.unwrap();
        if let Ok(res) = tokio::time::timeout(Duration::from_millis(100), probe.recv(&mut buf)).await {
            res.unwrap();
            return;
        }
    }
}

async fn udp_client(server: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind(LOCALHOST_0).await.unwrap();
    socket.connect(server).await.unwrap();
    socket
}

async fn udp_recv(socket: &UdpSocket) -> Vec<u8> {
    let mut buf = vec![0u8; u16::MAX as usize];
    let n = socket.recv(&mut buf).await.unwrap();
    buf.truncate(n);
    buf
}

#[test]
fn tcp_echo_concurrent_conns() {
    run(async {
        let upstream = tcp_echo().await;
        let tunnel = start_tunnel(1, 0, |t| vec![format!("{}:{upstream}:no_pp", t.tcp[0].port())]).await;
        wait_tcp_ready(tunnel.tcp[0]).await;

        // Big enough to need several reads/writes each way
        let payloads: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i; 256 * 1024]).collect();
        let replies =
            futures_util::future::join_all(payloads.iter().map(|p| tcp_roundtrip(tunnel.tcp[0], p))).await;
        assert!(replies == payloads, "every conn should get its own data back");
    });
}

#[test]
fn tcp_proxy_header_has_client_addr() {
    run(async {
        let upstream = tcp_proxy_header_echo().await;
        let tunnel = start_tunnel(1, 0, |t| vec![format!("{}:{upstream}", t.tcp[0].port())]).await;
        wait_tcp_ready(tunnel.tcp[0]).await;

        let mut stream = TcpStream::connect(tunnel.tcp[0]).await.unwrap();
        let client_addr = stream.local_addr().unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).await.unwrap();
        assert_eq!(reply, client_addr.to_string());
    });
}

#[test]
fn tcp_unmapped_port_is_closed() {
    run(async {
        let upstream = tcp_echo().await;
        let tunnel = start_tunnel(2, 0, |t| vec![format!("{}:{upstream}:no_pp", t.tcp[0].port())]).await;
        wait_tcp_ready(tunnel.tcp[0]).await;

        assert_eq!(tcp_roundtrip(tunnel.tcp[1], b"hello").await, b"");
    });
}

#[test]
fn tcp_mapping_ignores_udp_listener() {
    run(async {
        let upstream = udp_echo().await;
        // Only a UDP mapping for the TCP listener's port, so TCP mustn't match it
        let tunnel = start_tunnel(1, 1, |t| {
            vec![
                format!("{}:{upstream}:udp", t.tcp[0].port()),
                format!("{}:{upstream}:udp", t.udp[0].port()),
            ]
        })
        .await;
        wait_udp_ready(tunnel.udp[0]).await;

        assert_eq!(tcp_roundtrip(tunnel.tcp[0], b"hello").await, b"");
    });
}

#[test]
fn udp_replies_go_to_the_right_client() {
    run(async {
        let upstream = udp_echo().await;
        let tunnel = start_tunnel(0, 1, |t| vec![format!("{}:{upstream}:udp", t.udp[0].port())]).await;
        wait_udp_ready(tunnel.udp[0]).await;

        let a = udp_client(tunnel.udp[0]).await;
        let b = udp_client(tunnel.udp[0]).await;
        for i in 0..20u8 {
            a.send(&[b'a', i]).await.unwrap();
            b.send(&[b'b', i]).await.unwrap();
            assert_eq!(udp_recv(&a).await, [b'a', i]);
            assert_eq!(udp_recv(&b).await, [b'b', i]);
        }
    });
}

#[test]
fn udp_fits_quic_initial() {
    run(async {
        let upstream = udp_echo().await;
        let tunnel = start_tunnel(0, 1, |t| vec![format!("{}:{upstream}:udp", t.udp[0].port())]).await;
        wait_udp_ready(tunnel.udp[0]).await;

        // Biggest padded QUIC Initial an IPv6 client would send at a 1400 MTU
        let initial = vec![7u8; 1343];
        let client = udp_client(tunnel.udp[0]).await;
        client.send(&initial).await.unwrap();
        assert_eq!(udp_recv(&client).await, initial);
    });
}

#[test]
fn udp_oversized_packet_is_dropped() {
    run(async {
        let upstream = udp_echo().await;
        let tunnel = start_tunnel(0, 1, |t| vec![format!("{}:{upstream}:udp", t.udp[0].port())]).await;
        wait_udp_ready(tunnel.udp[0]).await;

        // Larger than any datagram over a 1500 MTU path, so it can never fit
        let client = udp_client(tunnel.udp[0]).await;
        client.send(&[1u8; 2000]).await.unwrap();
        client.send(b"small").await.unwrap();
        assert_eq!(udp_recv(&client).await, b"small");
    });
}

#[test]
fn udp_v4_and_v6_wildcards_share_a_port() {
    run(async {
        // Grab a free port, then bind both families' wildcards to it
        let port = UdpSocket::bind("0.0.0.0:0").await.unwrap().local_addr().unwrap().port();
        let config = PublicConfig {
            addrs: vec![],
            udp_addrs: vec![
                format!("0.0.0.0:{port}").parse().unwrap(),
                format!("[::]:{port}").parse().unwrap(),
            ],
            allowed_peer_key: SecretKey::generate().public(),
            secret_key: SecretKey::generate(),
        };
        let public = PublicSide::bind(&config).await.unwrap();
        assert_eq!(public.udp_addrs().len(), 2);
    });
}
