# Sandclave is a pure-Go binary (CGO_ENABLED=0).
FROM golang:1.27-bookworm AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=docker
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /src/sandclave ./cmd/sandclave

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 65532 --home-dir /app --shell /usr/sbin/nologin sandclave \
    && mkdir -p /app/data \
    && chown -R sandclave /app

COPY --from=build /src/sandclave /usr/local/bin/sandclave
COPY --from=build /src/LICENSE /src/NOTICE /usr/share/doc/sandclave/

WORKDIR /app
USER sandclave
EXPOSE 8080 9090
ENTRYPOINT ["/usr/local/bin/sandclave"]
