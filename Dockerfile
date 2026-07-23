# Stage 1: Build Rust eBPF object
FROM rustlang/rust:nightly AS rs-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    llvm \
    libelf-dev \
    clang \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

RUN rustup component add rust-src
RUN cargo install bpf-linker --locked

# Copy in all the source files and build all eBPF objects.
WORKDIR /src/rs
COPY ./rs ./
COPY ./rs/.cargo /src/rs/.cargo

# Build all eBPF objects and copy them to /ebpf.
RUN set -eux; \
    mkdir -p /ebpf; \
    cd /src/rs/hello; \
    cargo build --release --target=bpfel-unknown-none -Z build-std=core; \
    cp /src/rs/target/bpfel-unknown-none/release/hello-ebpf /ebpf/hello-ebpf; \
    cd /src/rs/bpf-filter; \
    cargo build --release --target=bpfel-unknown-none -Z build-std=core; \
    cp /src/rs/target/bpfel-unknown-none/release/bpf-filter-ebpf /ebpf/bpf-filter-ebpf; \
    cd /src/rs/streaming; \
    cargo build --release --target=bpfel-unknown-none -Z build-std=core; \
    cp /src/rs/target/bpfel-unknown-none/release/streaming-ebpf /ebpf/streaming-ebpf


# Stage 2: Build all Go loaders
FROM golang:1.26-bookworm AS go-builder

WORKDIR /src/go

COPY ./go ./

# Build all Go loaders and copy them to /go.

RUN set -eux; \
    mkdir -p /go; \
    cd /src/go/hello; \
    go mod download; \
    CGO_ENABLED=0 GOOS=linux go build -o /go/hello-loader ./; \
    cd /src/go/bpf-filter; \
    go mod download; \
    CGO_ENABLED=0 GOOS=linux go build -o /go/bpf-filter-loader ./; \
    cd /src/go/streaming; \
    go mod download; \
    CGO_ENABLED=0 GOOS=linux go build -o /go/streaming-loader ./


# Stage 3: Runtime image
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    iputils-ping \
    iproute2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Grab all eBPF program artifacts from the Rust builder stage.
COPY --from=rs-builder /ebpf/hello-ebpf /app/target/bpfel-unknown-none/release/hello-ebpf
COPY --from=rs-builder /ebpf/bpf-filter-ebpf /app/target/bpfel-unknown-none/release/bpf-filter-ebpf
COPY --from=rs-builder /ebpf/streaming-ebpf /app/target/bpfel-unknown-none/release/streaming-ebpf

# Grab all Go loaders from the Go builder stage.
COPY --from=go-builder /go/hello-loader /app/hello-loader
COPY --from=go-builder /go/bpf-filter-loader /app/bpf-filter-loader
COPY --from=go-builder /go/streaming-loader /app/streaming-loader
COPY ./entrypoint.sh /app/entrypoint.sh

RUN chmod +x /app/entrypoint.sh

ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["hello"]
