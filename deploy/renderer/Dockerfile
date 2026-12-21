# syntax=docker/dockerfile:1
#
# Pentmax renderer image: the pentmax-renderer service, a pinned
# Typst binary for PDFs and a pinned Pandoc binary for DOCX,
# nothing else.
#
#   docker build -f deploy/renderer/Dockerfile -t pentmax-renderer:dev .
#   (or: task image:build; the build context is the repository root)
#
# Stages: build (static Go binary, verified Typst and Pandoc releases) -> final
# (distroless/static, non-root, no shell). Base images are pinned by digest
# and kept identical to the application image's.

# ---------------------------------------------------------------------------
# Keep in sync with the toolchain directive in go.mod and the main Dockerfile.
FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build

# Typst v0.15.1 (2026-07-17), the statically linked musl builds. The same
# version and checksums as scripts/toolfetch (host tests); update both in
# one reviewed change, choosing a release at least 14 days old.
ARG TYPST_VERSION=0.15.1
ARG TYPST_SHA256_AMD64=a6d077d0a95eed5a2eba715b2dae06be954f624ccbf85758a03f389ded33118c
ARG TYPST_SHA256_ARM64=5aa8d74a3d906e60ea12a66ac2f37f8eef1b14cbad7182a745e393a10c23dcee
ARG TARGETARCH
# xz-utils only in this stage: the image lacks an xz decoder. The archive is
# verified by its checksum before xz sees it.
RUN apt-get update \
 && apt-get install --yes --no-install-recommends xz-utils \
 && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    case "${TARGETARCH:-amd64}" in \
      amd64) triple=x86_64-unknown-linux-musl; sum="$TYPST_SHA256_AMD64" ;; \
      arm64) triple=aarch64-unknown-linux-musl; sum="$TYPST_SHA256_ARM64" ;; \
      *) echo "unsupported architecture ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
      -o /tmp/typst.tar.xz "https://github.com/typst/typst/releases/download/v${TYPST_VERSION}/typst-${triple}.tar.xz"; \
    echo "${sum}  /tmp/typst.tar.xz" | sha256sum -c -; \
    mkdir -p /out; \
    tar -xJf /tmp/typst.tar.xz -C /tmp "typst-${triple}/typst"; \
    install -m 0555 "/tmp/typst-${triple}/typst" /out/typst; \
    /out/typst --version | grep -F "typst ${TYPST_VERSION} "

# Pandoc 3.14 (2026-11-12), the statically linked Linux builds. The same
# version and checksums as scripts/toolfetch (host tests); update both in one
# reviewed change, choosing a release at least 14 days old.
ARG PANDOC_VERSION=3.14
ARG PANDOC_SHA256_AMD64=c5f4720cdefb3f7bdc5d07202ef579feef0d1370773c873804dd8fdaa8c4f1b8
ARG PANDOC_SHA256_ARM64=c692f3d78a415741bbbac4cdbbbe26fa7edca1f43d2301b982fbf4009cc8cf7f
RUN set -eu; \
    case "${TARGETARCH:-amd64}" in \
      amd64) arch=amd64; sum="$PANDOC_SHA256_AMD64" ;; \
      arm64) arch=arm64; sum="$PANDOC_SHA256_ARM64" ;; \
      *) echo "unsupported architecture ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
      -o /tmp/pandoc.tar.gz "https://github.com/jgm/pandoc/releases/download/${PANDOC_VERSION}/pandoc-${PANDOC_VERSION}-linux-${arch}.tar.gz"; \
    echo "${sum}  /tmp/pandoc.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/pandoc.tar.gz -C /tmp "pandoc-${PANDOC_VERSION}/bin/pandoc"; \
    install -m 0555 "/tmp/pandoc-${PANDOC_VERSION}/bin/pandoc" /out/pandoc; \
    /out/pandoc --version | head -n 1 | grep -Fx "pandoc ${PANDOC_VERSION}"

WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,id=gomod,target=/go/pkg/mod go mod download -x

COPY cmd/ cmd/
COPY internal/ internal/

# Third-party notices: the Go modules of pentmax-renderer, the Rust
# crates compiled into Typst (deploy/licenses/typst-crates.json, generated for
# TYPST_VERSION; a test keeps the two in step) and Pandoc with its source
# offer. Fails the build on a license outside the allow-list.
COPY scripts/licenses/ scripts/licenses/
COPY deploy/licenses/renderer.json deploy/licenses/typst-crates.json deploy/licenses/
COPY deploy/licenses/pandoc/ deploy/licenses/pandoc/
ARG VERSION=dev
RUN --mount=type=cache,id=gomod,target=/go/pkg/mod \
    --mount=type=cache,id=gobuild,target=/root/.cache/go-build \
    CGO_ENABLED=0 go run ./scripts/licenses -title "pentmax-renderer ${VERSION}" \
      -crates deploy/licenses/typst-crates.json -components deploy/licenses/renderer.json \
      -o /out/THIRD_PARTY_LICENSES ./cmd/pentmax-renderer

ARG REVISION=""
ENV CGO_ENABLED=0 GOFLAGS=-buildvcs=false
RUN --mount=type=cache,id=gomod,target=/go/pkg/mod \
    --mount=type=cache,id=gobuild,target=/root/.cache/go-build \
    go build -trimpath \
      -ldflags "-s -w -buildid= \
        -X github.com/synt0x-lab/pentmax/internal/buildinfo.version=${VERSION} \
        -X github.com/synt0x-lab/pentmax/internal/buildinfo.revision=${REVISION}" \
      -o /out/pentmax-renderer ./cmd/pentmax-renderer \
 && /out/pentmax-renderer version \
 && mkdir -m 0700 /out/work

# ---------------------------------------------------------------------------
# Runtime: no shell, no package manager, uid/gid 65532 (nonroot).
FROM gcr.io/distroless/static-debian13:nonroot@sha256:aafe993665bf6200db38a02c11a9351e782a84b6a45e7f33b6695638c88e3931

ARG VERSION=dev
ARG REVISION=""
LABEL org.opencontainers.image.title="pentmax-renderer" \
      org.opencontainers.image.description="Isolated Typst and Pandoc renderer of Pentmax reports" \
      org.opencontainers.image.source="https://github.com/synt0x-lab/pentmax" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="AGPL-3.0-only AND GPL-2.0-or-later"

COPY --from=build /out/typst /usr/local/bin/typst
COPY --from=build /out/pandoc /usr/local/bin/pandoc
COPY --from=build /out/pentmax-renderer /usr/local/bin/pentmax-renderer
# License, notice, third-party notices and Pandoc's source offer.
COPY LICENSE NOTICE /usr/share/doc/pentmax-renderer/
COPY --from=build /out/THIRD_PARTY_LICENSES /usr/share/doc/pentmax-renderer/
COPY deploy/licenses/pandoc/ /usr/share/doc/pentmax-renderer/pandoc/
# Per-request directories; Compose mounts a size-limited tmpfs here.
COPY --from=build --chown=65532:65532 /out/work /var/lib/renderer/work

USER 65532:65532
ENV RENDERER_LISTEN_ADDRESS=":8090" \
    RENDERER_TYPST="/usr/local/bin/typst" \
    RENDERER_PANDOC="/usr/local/bin/pandoc" \
    RENDERER_WORK_DIR="/var/lib/renderer/work"
EXPOSE 8090
HEALTHCHECK --interval=15s --timeout=6s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/pentmax-renderer", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/pentmax-renderer"]
CMD ["serve"]
