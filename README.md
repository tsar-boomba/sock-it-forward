# `sock-it-forward`

Dumb public -> private TCP and UDP socket forwarding using [iroh](https://www.iroh.computer/) to securely move bytes between the two hosts.

UDP packets are sent as QUIC datagrams, which can't be fragmented. Packets bigger than the tunnel's max datagram size are dropped. The tunnel starts with a 1400 byte MTU (~1360 bytes of datagram room) and path MTU discovery can raise it, so tunneled QUIC/HTTP3 handshakes fit. 1400 is also the minimum, so the path between the two sides must carry 1400 byte packets or the tunnel breaks, TCP included. (A lower minimum lets congestion during big transfers be mistaken for a black hole, shrinking the MTU until tunneled QUIC breaks.) WireGuard at its default MTU of 1420 won't fit, so lower its MTU (e.g. `MTU = 1280`). PROXY protocol isn't sent for UDP mappings.

On a multi-homed public host, bind UDP to specific IPs rather than `0.0.0.0`/`[::]`, otherwise replies may leave from a different IP than the client sent to.

## Nix Flake

I use nix on my server, so I made a flake to easily build and run this as a systemd service. Here's little example config:

```nix
{ config, pkgs, ... }:
{
  # ... your existing config ...

  services.sock-it-forward = {
    enable = true;
    mode = "private";
    private = {
      publicSideKey = "PASTE_PUBLIC_SIDE_PUBKEY_HERE";
      mappings = [
        "8080:127.0.0.1:80"
        "2222:127.0.0.1:22"
        "53:127.0.0.1:53:udp"
      ];
    };
  };
}
```
