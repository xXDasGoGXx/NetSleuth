# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.24-bookworm AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=0.1.0-dev
ARG REVISION=
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION} -X main.revision=${REVISION}" \
    -o /out/netsleuth ./cmd/netsleuth

# net-snmp's tools do the SNMP work; ieee-data names the maker of each MAC.
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends snmp ieee-data ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /var/lib/netsleuth --shell /usr/sbin/nologin netsleuth \
 && mkdir -p /var/lib/netsleuth /etc/netsleuth \
 && chown netsleuth:netsleuth /var/lib/netsleuth
COPY --from=build /out/netsleuth /usr/local/bin/netsleuth
COPY examples/netsleuth.json /etc/netsleuth/netsleuth.example.json
USER netsleuth
ENV NETSLEUTH_CONFIG=/etc/netsleuth/netsleuth.json
VOLUME /var/lib/netsleuth
EXPOSE 8788
HEALTHCHECK --interval=60s --timeout=10s --start-period=30s CMD ["/usr/local/bin/netsleuth", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/netsleuth"]
CMD ["serve"]
