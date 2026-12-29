FROM rust:1.85-slim AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY static ./static
RUN cargo build --release

FROM debian:bookworm-slim
RUN useradd -r -s /usr/sbin/nologin glicc || true
COPY --from=builder /app/target/release/glicc-panel /usr/local/bin/glicc-panel
EXPOSE 5000
CMD ["/usr/local/bin/glicc-panel"]
