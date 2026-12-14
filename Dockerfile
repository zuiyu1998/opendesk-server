# syntax=docker/dockerfile:1

# =============================================================================
# 构建阶段
#   固定为 bookworm 系列的 rust 镜像，与运行阶段 glibc 一致。
#   如需完全可复现的构建，可把 tag 固定到具体版本（如 rust:1.85-slim-bookworm）。
# =============================================================================
FROM rust:slim-bookworm AS builder

WORKDIR /src

# 先拷贝清单并编译一次空壳，把依赖层缓存下来，源码变更时不必重编依赖。
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
    && echo 'fn main() {}' > src/main.rs \
    && cargo build --release --locked

# 再编译真实源码（cargo 只会重编本包）。
COPY src ./src
RUN cargo build --release --locked

# =============================================================================
# 运行阶段
# =============================================================================
FROM debian:bookworm-slim

# util-linux 提供 flock（与 ID 服务并发生成 relay.secret 时的互斥）。
RUN apt-get update \
    && apt-get install -y --no-install-recommends util-linux ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system opendesk \
    && useradd --system --gid opendesk --home-dir /data --shell /usr/sbin/nologin opendesk \
    && install -d -o opendesk -g opendesk /data

COPY --from=builder /src/target/release/opendesk-server /usr/local/bin/opendesk-server
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

ENV OPENDESK_HOME=/data \
    RUST_LOG=info

# 数据目录：relay.secret、cert.der、key.der 持久化在这里。
VOLUME ["/data"]
USER opendesk

# 47821 ID 服务（QUIC）、47822 中继（QUIC）、47823 中继 TCP/TLS 回退
EXPOSE 47821/udp 47822/udp 47823/tcp

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["relay", "--bind", "0.0.0.0", "--port", "47822", "--tcp-port", "47823"]
