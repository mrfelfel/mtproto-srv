# mtproto-srv

A from-scratch MTProto server written in Rust.

The protocol layer is shared with Telegram's own client engine:
[`mtproto-engine`](https://github.com/mrfelfel/mtproto-engine) is vendored as a git
submodule, and this server depends on its `mtproto-core` crate for TL parsing,
crypto, transport framing, message encryption and the server-side handshake
plumbing. Only the server-specific parts (RPC handling, sessions, storage) are
written here.

## Layout

| Path | Contents |
|---|---|
| `crates/mtproto-srv/` | The server: TCP accept loop, transport detection, handshake, RPC dispatch |
| `mtproto-engine/` | Submodule: the client engine and its shared `mtproto-core` crate |

## Build and run

```bash
git clone --recurse-submodules https://github.com/mrfelfel/mtproto-srv.git
cargo run -p mtproto-srv -- 127.0.0.1:2443 --key server.key
```

The server speaks abridged, intermediate and padded-intermediate transports.

On first start it generates a 2048-bit RSA key, writes it to `server.key` and the
matching public key to `server.pub.pem`, then prints the fingerprint. Later starts
load the existing key. A key made with `openssl genrsa -traditional 2048` loads too.

## What works so far

- Transport detection and frame decoding for all three client transports.
- A server-side auth-key handshake written here, not borrowed from the test
  harness: real RSA key of our own, freshly generated `pq` per handshake, and the
  full DH exchange through `dh_gen_ok`.
- An own session layer on the shared message primitives: encrypted packet
  decoding, containers, content-message acknowledgement and `ping` → `pong`
  replies.
- An end-to-end test drives the client engine's handshake against the server and
  checks the encrypted pong and the `msgs_ack` that answers the ping.

No RPC is implemented yet; everything except pings and acks is ignored.

## Status

Early protocol research. Nothing here is production-ready.

## References

- [`mtproto-engine`](https://github.com/mrfelfel/mtproto-engine) — the client engine this server must talk to.
- [`rs-srv`](https://github.com/mrfelfel/rs-srv) — a Go MTProto server fork kept as behavioral inspiration, not as a porting source.

## License

No license has been chosen for this repository yet. One constraint shapes the
choice: the server links `mtproto-core`, which is GPL-2.0-or-later, so any
distributed binary that includes it must be GPL-compatible. A permissive or
proprietary license becomes possible only by removing that dependency or by
keeping it out of the process.
