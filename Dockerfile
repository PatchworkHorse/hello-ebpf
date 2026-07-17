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

WORKDIR /src/rs-ebpf
COPY ./rs-ebpf ./

RUN cargo build --release --target=bpfel-unknown-none -Z build-std=core


# Stage 2: Build Go loader
FROM golang:1.26-bookworm AS go-builder

WORKDIR /src/go-loader

COPY ./go-loader/go.mod ./go-loader/go.sum ./
RUN go mod download

COPY ./go-loader/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/go-loader ./


# Stage 3: Runtime image
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    iputils-ping \
    iproute2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Keep the ELF at the path expected by go-loader/main.go.
COPY --from=rs-builder /src/rs-ebpf/target/bpfel-unknown-none/release/hello-ebpf /app/target/bpfel-unknown-none/release/hello-ebpf
COPY --from=go-builder /out/go-loader /app/go-loader

ENTRYPOINT ["/app/go-loader"]
