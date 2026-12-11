# Third-party components

## SILK SDK — `crates/wxproto/vendor/silk`

The voice-note codec is Tencent's SILK SDK, vendored verbatim (interface
headers, 110 C sources, and the upstream `SOURCE.json` describing exactly which
revision they came from). It is compiled by `crates/wxproto/build.rs` through a
small bridge in `crates/wxproto/src/aw_silk.c`.

Licences travel with the sources: `vendor/silk/LICENSE-MIT` and
`vendor/silk/LICENSE-SDK`. Nothing about it is modified beyond the bridge that
calls it.

## Protocol data

The pinned ECDSA public keys (MMTLS certificate versions 5 and 1000, business
certificate versions 10014 / 50005 / 10001) are public data read out of the
native client's embedded configuration. They are key material the client ships,
not code.

## Everything else

`wxproto` and `wxapi` are written here, against the wire protocol. The Rust
crate dependencies are ordinary crates.io packages; `Cargo.lock` pins them.
