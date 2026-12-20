# Multi-arch production image for oci.hanzo.ai/hanzoai/vm (hanzo-container + hanzo-vm).
#
#   - linux/amd64: native Rust hanzo-container + pinned Cloud Hypervisor (vm-ch + KVM)
#   - linux/arm64: native Rust hanzo-container + native Rust KVM VMM (vm-linux, zero external VMM)
#
# Runs unprivileged (uid 1000, kvm supplemental group) serving native ZAP (zap-v1)
# on /run/hanzo/vm.sock and :9654 with zero sudo or root containerd shim hacks.

FROM rust:1-bookworm AS builder
ARG TARGETARCH
ARG CLOUD_HYPERVISOR_VERSION=v53.0

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

ENV RUSTC_WRAPPER="" \
    CARGO_BUILD_RUSTC_WRAPPER="" \
    CARGO_INCREMENTAL=0

RUN cargo build --release --locked -p hanzo-container -p hanzo-vm && \
    mkdir -p /out/bin && \
    cp target/release/hanzo-container target/release/hanzo-vm /out/bin/ && \
    if [ "${TARGETARCH}" = "amd64" ]; then \
        curl -fsSL "https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/${CLOUD_HYPERVISOR_VERSION}/cloud-hypervisor-static" \
            -o /out/bin/cloud-hypervisor && \
        chmod 0755 /out/bin/cloud-hypervisor; \
    fi

FROM debian:bookworm-slim AS runtime
LABEL org.opencontainers.image.source="https://github.com/hanzoai/vm" \
      org.opencontainers.image.title="hanzo-vm" \
      org.opencontainers.image.description="Native Hanzo microVM runtime daemon (zap-v1 over zap+unix and zap+tcp)"

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates iproute2 e2fsprogs && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd -g 1000 hanzo && \
    useradd -u 1000 -g 1000 -m -s /usr/sbin/nologin hanzo && \
    mkdir -p /run/hanzo /var/lib/hanzo/vm && \
    chown -R 1000:1000 /run/hanzo /var/lib/hanzo

COPY --from=builder /out/bin/ /usr/local/bin/
RUN ln -sf /usr/local/bin/hanzo-container /usr/local/bin/containerd-shim-kvm-v2

USER 1000:1000
ENV HANZO_VM_HOME=/var/lib/hanzo/vm

EXPOSE 9654

ENTRYPOINT ["/usr/local/bin/hanzo-container"]
CMD ["serve", "--socket", "/run/hanzo/vm.sock", "--listen", "0.0.0.0:9654"]
