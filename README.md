# mtproto-srv

A from-scratch MTProto server written in Rust.

The client side already exists: [`mtproto-engine`](https://github.com/mrfelfel/mtproto-engine)
— Telegram's official Rust MTProto 2.0 engine for iOS and macOS — is vendored here as
a git submodule. The server is what this repository builds.

## Layout

| Path | Contents |
|---|---|
| `mtproto-engine/` | Submodule: the client engine (MTProto 2.0 core, runtime, FFI, test server, network simulator) |

## Cloning

```bash
git clone --recurse-submodules https://github.com/mrfelfel/mtproto-srv.git
```

## Status

Early. Protocol research only; nothing here is production-ready.

## References

- [`mtproto-engine`](https://github.com/mrfelfel/mtproto-engine) — the client engine this server must talk to.
- [`rs-srv`](https://github.com/mrfelfel/rs-srv) — a Go MTProto server fork kept as behavioral inspiration, not as a porting source.

## License

To be decided.
