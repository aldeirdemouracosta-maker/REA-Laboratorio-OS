FROM golang:1.24-bookworm AS go
FROM debian:bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
      live-build debootstrap xorriso squashfs-tools git jq ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
COPY --from=go /usr/local/go /usr/local/go
ENV PATH=/usr/local/go/bin:$PATH
