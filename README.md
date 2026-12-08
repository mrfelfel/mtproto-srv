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
cargo run -p mtproto-srv -- 127.0.0.1:2443
```

The server speaks abridged, intermediate and padded-intermediate transports.

## What works so far

- Transport detection and frame decoding for all three client transports.
- Server-side auth-key handshake (`req_pq_multi` → `resPQ` → `req_DH_params` →
  `server_DH_params` → `set_client_DH_params` → `dh_gen_ok`) on top of
  `mtproto-core::test_support::ServerHandshake`.
- Encrypted message decoding and `ping` → `pong` replies.
- `msgs_ack` and every other RPC are ignored for now.

The handshake currently uses the engine's fixed test RSA key and fixed PQ;
a configurable key and real PQ generation come next.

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
