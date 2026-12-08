# mtproto-srv

A from-scratch MTProto server written in Rust, split into services from the
start: the edge terminates the protocol, every other service owns its data and
speaks gRPC.

The protocol layer is shared with Telegram's own client engine:
[`mtproto-engine`](https://github.com/mrfelfel/mtproto-engine) is vendored as a git
submodule, and the edge depends on its `mtproto-core` crate for TL parsing,
crypto, transport framing and message encryption. Only the server-specific parts
are written here.

## Services

| Path | Role |
|---|---|
| `crates/mtproto-edge/` | Edge: TCP transports, handshake, sessions, RPC dispatch |
| `services/auth/` | Auth: auth keys, its own SQLite database, gRPC API |
| `crates/mtproto-proto/` | Internal protobuf contracts shared by services |
| `mtproto-engine/` | Submodule: the shared protocol core |

## Build and run

```bash
git clone --recurse-submodules https://github.com/mrfelfel/mtproto-srv.git
cargo build
```

Start the auth service first:

```bash
cargo run -p auth-service -- --listen 127.0.0.1:50051 --db auth.db
```

Then the edge, pointing it at the auth service:

```bash
cargo run -p mtproto-edge -- 127.0.0.1:2443 --key server.key --auth http://127.0.0.1:50051
```

Without `--auth`, the edge keeps auth keys in memory, which is enough for local
experiments. On first start the edge generates a 2048-bit RSA key, writes it to
`server.key` and the matching public key to `server.pub.pem`, then prints the
fingerprint.

## What works so far

- Transport detection and frame decoding for abridged, intermediate and
  padded-intermediate transports.
- A server-side auth-key handshake written here: real RSA key of our own,
  freshly generated `pq` per handshake, and the full DH exchange through
  `dh_gen_ok`.
- An own session layer: encrypted packet decoding, containers, content-message
  acknowledgement and `ping` → `pong` replies.
- Every established auth key is registered with the auth service over gRPC.
- End-to-end tests drive the client engine's handshake against the edge and
  check the encrypted pong and the `msgs_ack`.

No MTProto RPC is implemented yet; everything except pings and acks is ignored.

## Status

Early protocol research. Nothing here is production-ready.

## References

- [`mtproto-engine`](https://github.com/mrfelfel/mtproto-engine) — the client engine this server must talk to.
- [`rs-srv`](https://github.com/mrfelfel/rs-srv) — a Go MTProto server fork kept as behavioral inspiration, not as a porting source.

## License

No license has been chosen for this repository yet. One constraint shapes the
choice: the edge links `mtproto-core`, which is GPL-2.0-or-later, so any
distributed binary that includes it must be GPL-compatible. A permissive or
proprietary license becomes possible only by removing that dependency or by
keeping it out of the process.
