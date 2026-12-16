use std::{
    cell::{Cell, RefCell},
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    num::NonZeroUsize,
    rc::Rc,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use color_eyre::eyre::{WrapErr, eyre};
use iroh::{
    Endpoint, EndpointAddr,
    endpoint::{Connection, RecvStream, SendStream, presets},
};
use lru::LruCache;
use tokio::{
    io::AsyncWriteExt,
    net::{TcpStream, UdpSocket},
    select,
    sync::{broadcast, mpsc},
};

use crate::{
    ALPN, transport_config,
    port_mapping::{PortMapping, Protocol},
    proxy::{ActiveStreams, proxy, set_keepalive},
    udp,
};

/// Max time to wait for the proxy header and the upstream connection
const SETUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Max time a UDP flow can go without packets in either direction
/// before its upstream socket is dropped
const UDP_FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(2 * 60);

/// Bytes of client packets queued for one flow before its new packets get dropped
const UDP_FLOW_QUEUE_BYTES: usize = 256 * 1024;

/// Bytes of client packets queued across every flow on a conn, so lots of
/// flows with slow upstreams can't add up to unbounded memory
const UDP_TOTAL_QUEUE_BYTES: usize = 16 * 1024 * 1024;

/// Charged per queued packet on top of its payload, so floods of tiny or
/// empty packets still count against the byte caps
const UDP_PACKET_OVERHEAD: usize = 64;

/// Upstream replies go out as one QUIC datagram, which can't be bigger than
/// the path MTU (~1.5KB), so anything that fills this couldn't be sent anyway
const UDP_REPLY_BUF_SIZE: usize = 2048;

/// Max concurrent UDP flows per conn. When full, the least recently used flow is evicted
const MAX_UDP_FLOWS: usize = 4096;

/// Each flow holds a socket, so flows can use at most this fraction of the
/// open file limit and a flood of client ports can't take the fds TCP needs
const UDP_FLOWS_FD_DIVISOR: u64 = 4;

/// [`MAX_UDP_FLOWS`], lowered if the open file limit is too small to fit it
fn udp_flow_cap() -> NonZeroUsize {
    let (soft, _) = rlimit::getrlimit(rlimit::Resource::NOFILE).unwrap_or((u64::MAX, u64::MAX));
    let cap = (soft / UDP_FLOWS_FD_DIVISOR).min(MAX_UDP_FLOWS as u64) as usize;
    NonZeroUsize::new(cap).unwrap_or(NonZeroUsize::MIN)
}

pub struct PrivateConfig {
    pub public_endpoint_addr: EndpointAddr,
    /// keypair that identifies this endpoint.    
    pub secret_key: iroh::SecretKey,
    pub port_mappings: Arc<[PortMapping]>,
}

struct PrivateServer {
    port_mappings: Arc<[PortMapping]>,
    iroh_conn_recv: broadcast::Receiver<Connection>,
    active_streams: ActiveStreams,
}

impl PrivateServer {
    async fn handle_stream(
        port_mappings: Arc<[PortMapping]>,
        active_streams: ActiveStreams,
        mut send: SendStream,
        mut recv: RecvStream,
    ) {
        let _active = active_streams.track();

        if let Err(err) = Self::proxy_stream(&port_mappings, &active_streams, &mut send, &mut recv).await {
            // Reset so the public side drops its TCP conn and the stream frees up right away
            send.reset(0u32.into()).ok();
            recv.stop(0u32.into()).ok();
            tracing::warn!("{err:#}");
        }
    }

    async fn proxy_stream(
        port_mappings: &[PortMapping],
        active_streams: &ActiveStreams,
        send: &mut SendStream,
        recv: &mut RecvStream,
    ) -> color_eyre::Result<()> {
        let proxy_info = tokio::time::timeout(SETUP_TIMEOUT, read_proxy_header(recv))
            .await
            .wrap_err("Timed out reading proxy header")??;
        let Some(mapping) = port_mappings.iter().find(|mapping| {
            mapping.protocol == Protocol::Tcp && mapping.source_port == proxy_info.dest_addr.port()
        }) else {
            return Err(eyre!("No mapping for {}", proxy_info.dest_addr.port()));
        };

        tracing::debug!(
            "proxying from {} to {} ({} active)",
            proxy_info.dest_addr,
            mapping.dest_addr,
            active_streams.get()
        );
        let mut stream = tokio::time::timeout(SETUP_TIMEOUT, TcpStream::connect(mapping.dest_addr))
            .await
            .wrap_err_with(|| format!("Timed out connecting to upstream at {}", mapping.dest_addr))?
            .wrap_err_with(|| format!("Failed to connect to upstream at {}", mapping.dest_addr))?;
        set_keepalive(&stream);

        if mapping.proxy_protocol {
            stream.write_all(&proxy_info.raw_header).await?;
        }

        // Errors here are usually just one side going away, proxy already cleaned up the streams
        if let Err(err) = proxy(&mut stream, send, recv).await {
            tracing::debug!("conn to {} ended with error: {err}", mapping.dest_addr);
        }

        Ok(())
    }

    /// Only returns once [`run_private`] is gone, which never happens outside tests
    async fn run(mut self) {
        let Some(mut conn) = next_conn(&mut self.iroh_conn_recv).await else { return };
        loop {
            select! {
                new_conn = self.iroh_conn_recv.recv() => match new_conn {
                    Ok(new_conn) => conn = new_conn,
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    // Ignoring this would spin, since recv keeps returning it right away
                    Err(broadcast::error::RecvError::Closed) => return,
                },
                stream = conn.accept_bi() => {
                    let Ok((send, recv)) = stream else {
                        // Conn is dead, wait for a new one instead of spinning on accept_bi
                        let Some(new_conn) = next_conn(&mut self.iroh_conn_recv).await else { return };
                        conn = new_conn;
                        continue;
                    };
                    tokio::task::spawn_local(Self::handle_stream(
                        self.port_mappings.clone(),
                        self.active_streams.clone(),
                        send,
                        recv,
                    ));
                }
            }
        }
    }
}

/// Waits for the next conn to the public side. `None` once [`run_private`] is gone
async fn next_conn(conn_recv: &mut broadcast::Receiver<Connection>) -> Option<Connection> {
    loop {
        match conn_recv.recv().await {
            Ok(conn) => return Some(conn),
            // Missed an older conn, the next recv gets the latest one
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => return None,
        }
    }
}

pub async fn private_side(config: PrivateConfig) -> color_eyre::Result<()> {
    let endpoint = Endpoint::builder(presets::N0)
        .secret_key(config.secret_key.clone())
        .transport_config(transport_config())
        .bind()
        .await?;
    endpoint.online().await;
    // Get the endpoint's address so that we can connect to it.
    let addr = endpoint.addr();
    tracing::info!("server at {addr:#?}");

    run_private(endpoint, config).await
}

/// Split from [`private_side`] so tests can bring their own endpoint
pub async fn run_private(endpoint: Endpoint, config: PrivateConfig) -> color_eyre::Result<()> {
    endpoint.set_alpns(vec![ALPN.to_vec()]);

    let (conn_send, conn_recv) = broadcast::channel(1);
    let active_streams = ActiveStreams::default();

    // Spawn up to n-1 threads for handling incoming connections
    for _ in 0..(num_cpus::get() - 1).max(1) {
        let server = PrivateServer {
            iroh_conn_recv: conn_recv.resubscribe(),
            port_mappings: config.port_mappings.clone(),
            active_streams: active_streams.clone(),
        };

        std::thread::spawn(move || {
            tokio::runtime::LocalRuntime::new()
                .unwrap()
                .block_on(server.run())
        });
    }

    loop {
        tracing::info!(
            "connecting to public side at {:?}...",
            config.public_endpoint_addr
        );
        let Ok(conn) = endpoint
            .connect(config.public_endpoint_addr.clone(), ALPN)
            .await
        else {
            tracing::error!("failed to connected to public side, retrying soon...");
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };
        conn.set_max_concurrent_bi_streams((u16::MAX >> 2).into());

        tracing::info!("connected to public side!");
        if config.port_mappings.iter().any(|m| m.protocol == Protocol::Udp) {
            tokio::task::spawn_local(handle_datagrams(conn.clone(), config.port_mappings.clone()));
        }
        conn_send.send(conn.clone()).unwrap();
        conn.closed().await;
        tracing::info!("public side connection closed!");
    }
}

/// `(public listener port, client addr)`, identifies one client's UDP "conn"
type FlowKey = (u16, SocketAddr);

struct Flow {
    /// Tells this flow apart from a later one with the same key after an eviction
    id: u64,
    tx: mpsc::UnboundedSender<QueuedPacket>,
    queued_bytes: Rc<Cell<usize>>,
}

/// A client packet waiting on its flow, holding its share of the queue byte caps until dropped
struct QueuedPacket {
    payload: Bytes,
    charge: usize,
    flow_bytes: Rc<Cell<usize>>,
    total_bytes: Rc<Cell<usize>>,
}

impl Drop for QueuedPacket {
    fn drop(&mut self) {
        self.flow_bytes.set(self.flow_bytes.get() - self.charge);
        self.total_bytes.set(self.total_bytes.get() - self.charge);
    }
}

struct FlowTable {
    /// Recency is bumped by packets in either direction
    flows: LruCache<FlowKey, Flow>,
    next_id: u64,
    total_queued_bytes: Rc<Cell<usize>>,
}

impl FlowTable {
    fn new(cap: NonZeroUsize) -> Self {
        Self {
            flows: LruCache::new(cap),
            next_id: 0,
            total_queued_bytes: Rc::default(),
        }
    }

    /// Queues `payload` on the flow for `key`, dropping it like a real socket
    /// would if the flow or the conn as a whole has too much queued
    fn enqueue(&mut self, key: &FlowKey, payload: Bytes) {
        let Some(flow) = self.flows.get(key) else { return };
        let charge = payload.len() + UDP_PACKET_OVERHEAD;
        let total = &self.total_queued_bytes;
        if flow.queued_bytes.get() + charge > UDP_FLOW_QUEUE_BYTES
            || total.get() + charge > UDP_TOTAL_QUEUE_BYTES
        {
            tracing::trace!("UDP queue full, dropping packet from {}", key.1);
            return;
        }

        flow.queued_bytes.set(flow.queued_bytes.get() + charge);
        total.set(total.get() + charge);
        // If the flow task already exited, the packet's drop gives the bytes back
        flow.tx
            .send(QueuedPacket {
                payload,
                charge,
                flow_bytes: flow.queued_bytes.clone(),
                total_bytes: total.clone(),
            })
            .ok();
    }

    fn is_current(&self, key: &FlowKey, id: u64) -> bool {
        self.flows.peek(key).is_some_and(|flow| flow.id == id)
    }
}

type Flows = Rc<RefCell<FlowTable>>;

/// Hands datagrams from the public side to per-client flows until `conn` dies.
/// Each flow gets its own upstream socket so replies can be routed back to the client
async fn handle_datagrams(conn: Connection, port_mappings: Arc<[PortMapping]>) {
    let cap = udp_flow_cap();
    if cap.get() < MAX_UDP_FLOWS {
        tracing::warn!("open file limit is low, capping UDP flows at {cap}");
    }
    let flows: Flows = Rc::new(RefCell::new(FlowTable::new(cap)));

    while let Ok(datagram) = conn.read_datagram().await {
        let Some((port, client, payload)) = udp::decode(&datagram) else {
            tracing::warn!("got malformed datagram from public side");
            continue;
        };
        let key = (port, client);
        let mut table = flows.borrow_mut();

        if !table.flows.contains(&key) {
            let Some(mapping) = port_mappings
                .iter()
                .find(|m| m.protocol == Protocol::Udp && m.source_port == port)
            else {
                tracing::trace!("No UDP mapping for {port}");
                continue;
            };

            tracing::trace!("new UDP flow from {client} on {port} to {}", mapping.dest_addr);
            let id = table.next_id;
            table.next_id += 1;
            let (tx, rx) = mpsc::unbounded_channel();
            let flow = Flow {
                id,
                tx,
                queued_bytes: Rc::default(),
            };
            // Dropping the evicted flow's sender ends its task once its queue drains
            if let Some((evicted, _)) = table.flows.push(key, flow) {
                tracing::trace!("too many UDP flows, evicted least recently used from {}", evicted.1);
            }
            tokio::task::spawn_local(udp_flow(conn.clone(), flows.clone(), key, id, mapping.dest_addr, rx));
        }

        table.enqueue(&key, payload);
    }

    // Dropping the senders ends every flow on this conn
    flows.borrow_mut().flows.clear();
}

async fn udp_flow(
    conn: Connection,
    flows: Flows,
    key: FlowKey,
    id: u64,
    upstream: SocketAddr,
    mut rx: mpsc::UnboundedReceiver<QueuedPacket>,
) {
    if let Err(err) = run_udp_flow(&conn, &flows, key, id, upstream, &mut rx).await {
        tracing::trace!("UDP flow from {} to {upstream} ended with error: {err}", key.1);
    }

    // The key may have been evicted and reused by a newer flow, which isn't ours to remove
    let mut table = flows.borrow_mut();
    if table.is_current(&key, id) {
        table.flows.pop(&key);
    }
}

async fn run_udp_flow(
    conn: &Connection,
    flows: &Flows,
    key: FlowKey,
    id: u64,
    upstream: SocketAddr,
    rx: &mut mpsc::UnboundedReceiver<QueuedPacket>,
) -> io::Result<()> {
    let (port, client) = key;
    let bind_addr: SocketAddr = if upstream.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    // Connected so only the upstream's packets come back on this socket
    socket.connect(upstream).await?;

    let mut buf = vec![0u8; UDP_REPLY_BUF_SIZE];
    loop {
        // Biased so a packet that arrives as the idle timer fires is still sent
        select! {
            biased;
            packet = rx.recv() => {
                let Some(packet) = packet else { return Ok(()) };
                // Send errors (ENOBUFS, firewall EPERM, unreachable...) are usually
                // temporary, so drop just this packet and keep the upstream 5-tuple
                if let Err(err) = ignore_refused(socket.send(&packet.payload).await) {
                    tracing::trace!("dropping UDP packet from {client} to {upstream}: {err}");
                }
            }
            n = socket.recv(&mut buf) => {
                match ignore_refused(n)? {
                    // Filled the buffer, so it was probably truncated
                    Some(n) if n == buf.len() => {
                        tracing::trace!("dropping oversized UDP reply from {upstream}");
                    }
                    Some(n) => {
                        udp::send(conn, port, client, &buf[..n]);
                        let mut table = flows.borrow_mut();
                        if table.is_current(&key, id) {
                            table.flows.promote(&key);
                        }
                    }
                    None => {}
                }
            }
            // Recreated every iteration, so this only fires after a quiet period
            _ = tokio::time::sleep(UDP_FLOW_IDLE_TIMEOUT) => return Ok(()),
        }
    }
}

/// Connected UDP sockets report ICMP port unreachable as ECONNREFUSED on the next
/// call. Upstream is probably just restarting, so keep the flow instead of dropping it
fn ignore_refused<T>(res: io::Result<T>) -> io::Result<Option<T>> {
    match res {
        Ok(val) => Ok(Some(val)),
        Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => Ok(None),
        Err(err) => Err(err),
    }
}

#[derive(Debug)]
pub struct ProxyInfo {
    #[allow(dead_code)]
    pub source_addr: SocketAddr,
    /// SocketAddr on public side that accepted the connection. Use the port
    /// number here to determine the upstream to send to
    pub dest_addr: SocketAddr,
    /// The raw consumed header, in case it needs to be forwarded upstream.
    pub raw_header: Vec<u8>,
}

/// The 12-byte block that every PROXY protocol v2 header starts with.
const SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Reads (consumes) a PROXY protocol v2 header from the start of the stream.
///
/// After this returns Ok, the stream is positioned at the first byte of
/// application data. For a LOCAL command, falls back to the socket's real
/// peer/local addresses per the spec.
pub async fn read_proxy_header(stream: &mut RecvStream) -> io::Result<ProxyInfo> {
    // Fixed 16-byte prefix: 12 signature + 1 ver/cmd + 1 fam/proto + 2 length.
    let mut header = [0u8; 16];
    stream
        .read_exact(&mut header)
        .await
        .map_err(io::Error::other)?;

    if header[..12] != SIGNATURE {
        return Err(invalid("invalid PROXY protocol v2 signature"));
    }
    if header[12] >> 4 != 2 {
        return Err(invalid("unsupported PROXY protocol version"));
    }

    let command = header[12] & 0x0F; // 0 = LOCAL, 1 = PROXY, 2..=15 invalid
    let family = header[13] >> 4; // 0 = UNSPEC, 1 = AF_INET, 2 = AF_INET6, 3 = AF_UNIX
    let addr_len = u16::from_be_bytes([header[14], header[15]]) as usize;

    // Consume the whole address block (including any TLVs) regardless of
    // command, so the stream is left at the start of application data.
    let mut addrs = vec![0u8; addr_len];
    stream
        .read_exact(&mut addrs)
        .await
        .map_err(io::Error::other)?;

    let bytes_read = 16 + addr_len;
    let raw_header = {
        let mut raw = Vec::with_capacity(bytes_read);
        raw.extend_from_slice(&header);
        raw.extend_from_slice(&addrs);
        raw
    };

    match command {
        // LOCAL: no client to declare (health checks etc.). Spec says accept
        // the connection and use the real socket addresses.
        0 => Err(invalid(
            "public side sent local proxy info (should be impossible)",
        )),
        1 => match family {
            // AF_INET: src_addr[4] dst_addr[4] src_port[2] dst_port[2]
            1 => {
                if addrs.len() < 12 {
                    return Err(invalid("truncated IPv4 address block"));
                }
                let source_ip = Ipv4Addr::new(addrs[0], addrs[1], addrs[2], addrs[3]);
                let dest_ip = Ipv4Addr::new(addrs[4], addrs[5], addrs[6], addrs[7]);
                let source_port = u16::from_be_bytes([addrs[8], addrs[9]]);
                let dest_port = u16::from_be_bytes([addrs[10], addrs[11]]);

                Ok(ProxyInfo {
                    source_addr: SocketAddr::V4(SocketAddrV4::new(source_ip, source_port)),
                    dest_addr: SocketAddr::V4(SocketAddrV4::new(dest_ip, dest_port)),
                    raw_header,
                })
            }
            // AF_INET6: src_addr[16] dst_addr[16] src_port[2] dst_port[2]
            2 => {
                if addrs.len() < 36 {
                    return Err(invalid("truncated IPv6 address block"));
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&addrs[0..16]);
                let source_ip = Ipv6Addr::from(octets);
                octets.copy_from_slice(&addrs[16..32]);
                let dest_ip = Ipv6Addr::from(octets);
                let source_port = u16::from_be_bytes([addrs[32], addrs[33]]);
                let dest_port = u16::from_be_bytes([addrs[34], addrs[35]]);

                Ok(ProxyInfo {
                    source_addr: SocketAddr::V6(SocketAddrV6::new(source_ip, source_port, 0, 0)),
                    dest_addr: SocketAddr::V6(SocketAddrV6::new(dest_ip, dest_port, 0, 0)),
                    raw_header,
                })
            }
            // AF_UNSPEC (0) or AF_UNIX (3) don't map to an IP SocketAddr.
            _ => Err(invalid("unsupported PROXY protocol address family")),
        },
        _ => Err(invalid("invalid PROXY protocol command")),
    }
}
