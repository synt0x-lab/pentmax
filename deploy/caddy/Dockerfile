# syntax=docker/dockerfile:1
#
# Caddy reverse proxy for Pentmax, built from source:
#
#   docker build -t pentmax-caddy:local -f deploy/caddy/Dockerfile .   (or: task image:build)
#
# The build context is the repository root (like the renderer's), so that the
# third-party notice tool (scripts/licenses) is available.
#
# Why not the official image: its binary is built by upstream with whatever
# Go and golang.org/x versions were current at release time. The proxy is the
# only internet-facing component, so it is compiled here with the project's
# toolchain and the dependency versions in go.mod (Dependabot keeps them
# current; govulncheck and osv-scanner check them). The runtime image is
# distroless like the application: no shell, no package manager, non-root,
# no file capabilities (they would break exec under cap_drop ALL +
# no-new-privileges). Binding ports < 1024 works because compose.yaml sets
# net.ipv4.ip_unprivileged_port_start=0 for the container.

# Keep in sync with the toolchain directive in go.mod (and the root Dockerfile).
FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build

WORKDIR /src
COPY deploy/caddy/go.mod deploy/caddy/go.sum ./
RUN --mount=type=cache,id=gomod,target=/go/pkg/mod go mod download

COPY deploy/caddy/main.go ./

# Third-party notices: every module linked into Caddy. The tool
# belongs to the Pentmax module and uses only the standard library, so it is
# built on its own here. Fails the build on a license outside the allow-list.
WORKDIR /tool
COPY scripts/licenses/ ./
RUN --mount=type=cache,id=gobuild,target=/root/.cache/go-build \
    printf 'module licenses\n\ngo 1.27\n' > go.mod \
 && CGO_ENABLED=0 go build -o /usr/local/bin/licenses .
WORKDIR /src
RUN --mount=type=cache,id=gomod,target=/go/pkg/mod \
    --mount=type=cache,id=gobuild,target=/root/.cache/go-build \
    licenses -title pentmax-caddy -o /out/THIRD_PARTY_LICENSES .

ENV CGO_ENABLED=0 GOFLAGS=-buildvcs=false
RUN --mount=type=cache,id=gomod,target=/go/pkg/mod \
    --mount=type=cache,id=gobuild,target=/root/.cache/go-build \
    go build -trimpath -ldflags "-s -w -buildid=" -o /out/caddy . \
 && /out/caddy version

COPY deploy/caddy/Caddyfile /out/Caddyfile
# Validation provisions the internal CA; keep its key out of every image
# layer by pointing Caddy's storage at a throw-away directory.
RUN XDG_DATA_HOME=/tmp/validate XDG_CONFIG_HOME=/tmp/validate \
    /out/caddy validate --config /out/Caddyfile --adapter caddyfile \
 && rm -rf /tmp/validate \
 && mkdir -p /out/data/caddy /out/config/caddy

# ---------------------------------------------------------------------------
FROM gcr.io/distroless/static-debian13:nonroot@sha256:aafe993665bf6200db38a02c11a9351e782a84b6a45e7f33b6695638c88e3931

# The Pentmax release the image belongs to, not Caddy's version.
ARG VERSION=dev
ARG REVISION=""
LABEL org.opencontainers.image.title="pentmax-caddy" \
      org.opencontainers.image.description="Caddy reverse proxy built for Pentmax" \
      org.opencontainers.image.source="https://github.com/synt0x-lab/pentmax" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="AGPL-3.0-only AND Apache-2.0"

COPY --from=build /out/caddy /usr/bin/caddy
# Caddy is Apache-2.0 and main.go and the Caddyfile are Pentmax (AGPL-3.0);
# the notices list Caddy and every module it links.
COPY LICENSE NOTICE /usr/share/doc/pentmax-caddy/
COPY --from=build /out/THIRD_PARTY_LICENSES /usr/share/doc/pentmax-caddy/
COPY --from=build /out/Caddyfile /etc/caddy/Caddyfile
# Empty, owned by nonroot: named volumes inherit this ownership.
COPY --from=build --chown=65532:65532 /out/data /data
COPY --from=build --chown=65532:65532 /out/config /config

ENV XDG_DATA_HOME=/data XDG_CONFIG_HOME=/config
USER 65532:65532
EXPOSE 80 443 443/udp
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/bin/caddy", "healthcheck"]
ENTRYPOINT ["/usr/bin/caddy"]
CMD ["run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
