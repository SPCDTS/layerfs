# syntax=docker/dockerfile:1
# Multi-stage linux/amd64 container image for LayerFS on Cloudflare Containers.
# Compatible with `docker build --platform linux/amd64` on colima without buildx.

FROM --platform=linux/amd64 ubuntu:22.04 AS builder

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    build-essential \
    pkg-config \
    libssl-dev \
    libfuse3-dev \
  && rm -rf /var/lib/apt/lists/*

ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:${PATH}

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
  | sh -s -- -y --no-modify-path --profile minimal --default-toolchain 1.85.1

ARG LAYERFS_BUILD_COMMIT=0000000000000000000000000000000000000000
ARG LAYERFS_BUILD_DIRTY=false
ARG CARGO_BUILD_JOBS=1
ARG CARGO_PROFILE=dev

ENV LAYERFS_BUILD_COMMIT=${LAYERFS_BUILD_COMMIT} \
    LAYERFS_BUILD_DIRTY=${LAYERFS_BUILD_DIRTY} \
    CARGO_INCREMENTAL=0 \
    CARGO_PROFILE_DEV_DEBUG=0 \
    CARGO_PROFILE_DEV_CODEGEN_UNITS=1 \
    CARGO_NET_GIT_FETCH_WITH_CLI=true \
    GIT_SSL_NO_VERIFY=true

RUN git config --global http.version HTTP/1.1

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY .cargo .cargo/
COPY core core/
COPY engine engine/
COPY control control/
COPY api api/

RUN cargo +1.85.1 build --locked --profile "${CARGO_PROFILE}" --jobs "${CARGO_BUILD_JOBS}" \
      -p layerfs-cli --features tls --bin layerfs \
      -p layerfs-daemon --bin layerfs-daemon \
  && mkdir -p /out \
  && if [ "${CARGO_PROFILE}" = "dev" ]; then TARGET_SUBDIR="debug"; else TARGET_SUBDIR="${CARGO_PROFILE}"; fi \
  && cp "target/${TARGET_SUBDIR}/layerfs" /out/layerfs \
  && cp "target/${TARGET_SUBDIR}/layerfs-daemon" /out/layerfs-daemon \
  && strip /out/layerfs /out/layerfs-daemon

FROM --platform=linux/amd64 docker.io/cloudflare/sandbox:0.12.14

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    fuse3 \
    ca-certificates \
    util-linux \
  && rm -rf /var/lib/apt/lists/* \
  && chmod u+s /usr/bin/fusermount3 \
  && (getent group agent >/dev/null 2>&1 || groupadd -g 1000 agent) \
  && (id -u agent >/dev/null 2>&1 || useradd -m -u 1000 -g 1000 -s /bin/bash agent)

COPY --from=builder /out/layerfs /usr/local/bin/layerfs
COPY --from=builder /out/layerfs-daemon /usr/local/bin/layerfs-daemon
COPY cloudflare/container-e2e/entrypoint.sh /usr/local/bin/layerfs-entrypoint.sh

RUN chmod 0755 /usr/local/bin/layerfs /usr/local/bin/layerfs-daemon /usr/local/bin/layerfs-entrypoint.sh \
  && mkdir -p /usr/local/bundle/linux-x86_64 \
  && ln -s /usr/local/bin/layerfs-daemon /usr/local/bundle/linux-x86_64/layerfs-daemon

ENTRYPOINT ["/usr/local/bin/layerfs-entrypoint.sh"]
