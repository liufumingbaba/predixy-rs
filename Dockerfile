ARG APT_MIRROR=""
# Optional mirror for CN builds, e.g. --build-arg CARGO_MIRROR="sparse+https://rsproxy.cn/index/"
ARG CARGO_MIRROR=""
ARG BUILD_JOBS=2

FROM debian:13-slim AS builder

ARG APT_MIRROR
ARG CARGO_MIRROR
ARG BUILD_JOBS

ENV DEBIAN_FRONTEND=noninteractive

RUN if [ -n "$APT_MIRROR" ]; then \
        sed -i "s|http://deb.debian.org|${APT_MIRROR}|g; s|https://deb.debian.org|${APT_MIRROR}|g" /etc/apt/sources.list.d/debian.sources 2>/dev/null || true; \
    fi \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        rustc \
        cargo \
        build-essential \
        ca-certificates \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

RUN if [ -n "$CARGO_MIRROR" ]; then \
        mkdir -p /root/.cargo && \
        printf '[source.crates-io]\nreplace-with = "mirror"\n\n[source.mirror]\nregistry = "%s"\n\n[build]\njobs = %s\n' "$CARGO_MIRROR" "$BUILD_JOBS" > /root/.cargo/config.toml; \
    fi

WORKDIR /build

COPY Cargo.toml ./
COPY src ./src

RUN cargo build --release -j "${BUILD_JOBS}" \
    && strip /build/target/release/predixy-rs 2>/dev/null || true

FROM debian:13-slim AS runtime

ARG APT_MIRROR
ENV DEBIAN_FRONTEND=noninteractive

RUN if [ -n "$APT_MIRROR" ]; then \
        sed -i "s|http://deb.debian.org|${APT_MIRROR}|g; s|https://deb.debian.org|${APT_MIRROR}|g" /etc/apt/sources.list.d/debian.sources 2>/dev/null || true; \
    fi \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 65532 --system predixy \
    && useradd --uid 65532 --gid 65532 --system --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin predixy \
    && mkdir -p /etc/predixy /var/log/predixy \
    && chown -R 65532:65532 /etc/predixy /var/log/predixy

LABEL org.opencontainers.image.title="predixy-rs" \
      org.opencontainers.image.description="Full-featured Rust Redis 7 (RESP2/RESP3) proxy compatible with Predixy configuration" \
      org.opencontainers.image.source="https://github.com/liufumingbaba/predixy-rs" \
      org.opencontainers.image.licenses="BSD-3-Clause" \
      org.opencontainers.image.version="1.0.0"

COPY --from=builder /build/target/release/predixy-rs /usr/local/bin/predixy-rs

USER 65532:65532

EXPOSE 7617 9121

STOPSIGNAL SIGTERM

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/predixy-rs", "--healthcheck", "127.0.0.1:7617"]

ENTRYPOINT ["/usr/local/bin/predixy-rs", "/etc/predixy/predixy.conf"]
