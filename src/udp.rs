use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicBool, Ordering},
};

use bytes::{BufMut, Bytes, BytesMut};
use iroh::endpoint::Connection;

/// Largest possible UDP payload, recv buffers need to fit it
pub const MAX_UDP_SIZE: usize = u16::MAX as usize;

const FAMILY_V4: u8 = 4;
const FAMILY_V6: u8 = 6;

/// Datagrams have no stream to carry a proxy header, so every one is framed as
/// `[public listener port: u16][family: u8][client ip: 4|16][client port: u16][payload]`
pub fn encode(port: u16, client: SocketAddr, payload: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(2 + 1 + 16 + 2 + payload.len());
    buf.put_u16(port);
    match client {
        SocketAddr::V4(addr) => {
            buf.put_u8(FAMILY_V4);
            buf.put_slice(&addr.ip().octets());
        }
        SocketAddr::V6(addr) => {
            buf.put_u8(FAMILY_V6);
            buf.put_slice(&addr.ip().octets());
        }
    }
    buf.put_u16(client.port());
    buf.put_slice(payload);
    buf.freeze()
}

/// Inverse of [`encode`], returns `(port, client, payload)`
pub fn decode(datagram: &Bytes) -> Option<(u16, SocketAddr, Bytes)> {
    let port = u16::from_be_bytes(datagram.get(0..2)?.try_into().ok()?);
    let (ip, rest) = match *datagram.get(2)? {
        FAMILY_V4 => {
            let octets: [u8; 4] = datagram.get(3..7)?.try_into().ok()?;
            (Ipv4Addr::from(octets).into(), 7)
        }
        FAMILY_V6 => {
            let octets: [u8; 16] = datagram.get(3..19)?.try_into().ok()?;
            (Ipv6Addr::from(octets).into(), 19)
        }
        _ => return None,
    };
    let client_port = u16::from_be_bytes(datagram.get(rest..rest + 2)?.try_into().ok()?);

    Some((port, SocketAddr::new(ip, client_port), datagram.slice(rest + 2..)))
}

/// Frames and sends a packet over `conn`. Packets that don't fit in one datagram
/// are dropped since datagrams can't be fragmented
pub fn send(conn: &Connection, port: u16, client: SocketAddr, payload: &[u8]) {
    let datagram = encode(port, client, payload);
    match conn.max_datagram_size() {
        Some(max) if datagram.len() <= max => {}
        Some(max) => {
            tracing::trace!(
                "dropping {}B packet for {client}, max datagram size is {max}B",
                datagram.len()
            );
            return;
        }
        None => {
            // Once is enough, this would otherwise fire for every packet
            static WARNED: AtomicBool = AtomicBool::new(false);
            if !WARNED.swap(true, Ordering::Relaxed) {
                tracing::warn!("peer doesn't support datagrams, dropping UDP packets");
            }
            return;
        }
    }

    // Only fails if the conn is gone or the size changed under us
    if let Err(err) = conn.send_datagram(datagram) {
        tracing::trace!("failed to send datagram for {client}: {err}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        for client in ["1.2.3.4:5678", "[2001:db8::5]:443"] {
            let client: SocketAddr = client.parse().unwrap();
            let datagram = encode(8443, client, b"hello");
            assert_eq!(
                decode(&datagram),
                Some((8443, client, Bytes::from_static(b"hello")))
            );
        }
    }

    #[test]
    fn rejects_truncated() {
        let datagram = encode(80, "1.2.3.4:5".parse().unwrap(), b"");
        for len in 0..datagram.len() {
            assert_eq!(decode(&datagram.slice(..len)), None);
        }
        assert_eq!(decode(&Bytes::from_static(&[0, 80, 5, 0, 0])), None);
    }
}
