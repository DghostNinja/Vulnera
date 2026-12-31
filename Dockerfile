# syntax=docker/dockerfile:1
# Vulnera core image: built-in SAST, SCA, secrets, IaC, DAST, API security,
# reporting and dashboard. External scanner binaries are optional and live in
# Dockerfile.tools.
FROM golang:1.24-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ENV CGO_ENABLED=1
RUN go build -trimpath -ldflags "-s -w" -o /out/vulnera ./cmd/vulnera

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates tini \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --create-home --home-dir /data --shell /usr/sbin/nologin vulnera \
 && mkdir -p /data && chown -R vulnera:vulnera /data
COPY --from=build /out/vulnera /usr/local/bin/vulnera
COPY benchmarks/ai-review /opt/vulnera/benchmarks/ai-review
WORKDIR /data
ENV VULNERA_AI_BENCH_DIR=/opt/vulnera/benchmarks/ai-review VULNERA_DATA_DIR=/data VULNERA_ADDR=0.0.0.0:8080
USER vulnera
EXPOSE 8080
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=6s --start-period=10s --retries=3 CMD ["vulnera","healthcheck","--addr","127.0.0.1:8080"]
ENTRYPOINT ["/usr/bin/tini","--","vulnera"]
CMD ["serve","--addr","0.0.0.0:8080"]
