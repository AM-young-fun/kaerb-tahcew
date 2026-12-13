# wxapid — the multi-tenant WeChat API service.
#
#   docker build -t wxapid .
#   docker run --rm -p 8080:8080 -e WXAPI_API_KEY=change-me \
#     -v wxapid-data:/data wxapid
#
# Everything the process needs at runtime is in the environment (see the table
# in docs/INTEGRATION.md); /data holds the SQLite file and the temporary media.

FROM rust:1-bookworm AS build
WORKDIR /src

# Only the manifests first, so a code change does not rebuild every dependency.
COPY Cargo.toml Cargo.lock ./
COPY crates/wxproto/Cargo.toml crates/wxproto/Cargo.toml
COPY crates/wxapi/Cargo.toml crates/wxapi/Cargo.toml
RUN mkdir -p crates/wxproto/src crates/wxapi/src \
    && echo "fn main() {}" > crates/wxapi/src/main.rs \
    && echo "" > crates/wxproto/src/lib.rs \
    && echo "" > crates/wxapi/src/lib.rs \
    && cargo build --release -p wxapi || true

COPY crates ./crates
RUN touch crates/wxproto/src/lib.rs crates/wxapi/src/lib.rs \
    && cargo build --release -p wxapi --bin wxapid

FROM debian:bookworm-slim

# The version shown on the binding page and in /healthz.
COPY version.txt /version.txt
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /src/target/release/wxapid /usr/local/bin/wxapid

ENV WXAPI_BIND=0.0.0.0 \
    WXAPI_PORT=8080 \
    WXAPI_DB=/data/wxapi.db \
    WXAPI_INCOMING=/data/incoming \
    RUST_BACKTRACE=1

# Logging policy, deliberately explicit:
#
#   * the process writes everything to stdout/stderr and to nothing else - no log
#     files, no rotation, nothing under /data except the database and temporary media;
#   * `println!`/`eprintln!` are line-buffered, so a line is visible as soon as it is
#     written, without a TTY;
#   * the container runs the binary with the exec form, so the process is PID 1 and
#     the platform captures its stdout/stderr directly.
#
# That is what `docker logs -f <container>` and Railway's deploy logs read.

VOLUME ["/data"]
EXPOSE 8080

# The service refuses to start on a non-loopback bind without a key, so an
# image run without WXAPI_API_KEY fails loudly instead of exposing an account.
ENTRYPOINT ["/usr/local/bin/wxapid"]
