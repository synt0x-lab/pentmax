# syntax=docker/dockerfile:1
#
# Pentmax application image.
#
#   docker build -t pentmax:dev .            (or: task image:build)
#
# Stages: web (Vite build) -> build (static Go binary embedding web/dist)
# -> final (distroless/static, non-root, no shell). Every base image is
# pinned by digest; Dependabot proposes digest updates, after a cooldown for
# the images from Docker Hub.
# The same image runs `pentmax serve` (default) and `pentmax migrate up`.

# ---------------------------------------------------------------------------
# Frontend build. Node runs only here, never in the final image.
FROM node:26.15.0-trixie-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818 AS web

# pnpm itself is fetched as a tarball and verified against the registry
# integrity recorded here (no corepack in Node >= 25, and a plain
# `npm install -g pnpm` would trust whatever the registry serves).
ARG PNPM_VERSION=12.27.0
ARG PNPM_INTEGRITY=sha512-SaJ0zwzUs2dLTwPAifaGzXQ3CD019DkxRvkmLBs7t87eGHQ7hJtNKMSLaTlSWX6PWdoCEVxTFCtpHjjoUgiNBQ==
RUN node -e ' \
      const crypto = require("node:crypto"), fs = require("node:fs"); \
      const [version, integrity] = process.argv.slice(1); \
      fetch(`https://registry.npmjs.org/pnpm/-/pnpm-${version}.tgz`) \
        .then((r) => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.arrayBuffer(); }) \
        .then((buf) => { \
          const got = "sha512-" + crypto.createHash("sha512").update(Buffer.from(buf)).digest("base64"); \
          if (got !== integrity) throw new Error(`pnpm integrity mismatch: ${got}`); \
          fs.writeFileSync("/tmp/pnpm.tgz", Buffer.from(buf)); \
        }) \
        .catch((e) => { console.error(e.message); process.exit(1); }); \
    ' "$PNPM_VERSION" "$PNPM_INTEGRITY" \
 && npm install --global --ignore-scripts --no-audit --no-fund /tmp/pnpm.tgz \
 && rm /tmp/pnpm.tgz

WORKDIR /src
# Manifests first for layer caching; the lockfile is authoritative.
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY web/package.json web/
RUN --mount=type=cache,id=pnpm-store,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile --filter @pentmax/web

COPY api/ api/
COPY web/ web/
RUN pnpm --filter @pentmax/web run build

# ---------------------------------------------------------------------------
# Go build: static, CGO-free, reproducible flags.
# Keep in sync with the toolchain directive in go.mod.
FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,id=gomod,target=/go/pkg/mod go mod download -x

COPY cmd/ cmd/
COPY internal/ internal/
COPY web/embed.go web/
COPY --from=web /src/web/dist/ web/dist/

# Third-party notices: the Go modules linked into the binary, the
# npm packages the web bundle contains (recorded by the Vite build) and the
# reviewed manifest of vendored code and content. Fails the build on a
# license outside the allow-list.
COPY scripts/licenses/ scripts/licenses/
COPY deploy/licenses/pentmax.json deploy/licenses/
COPY --from=web /src/web/build/bundled-packages.json web/build/
ARG VERSION=dev
RUN --mount=type=cache,id=gomod,target=/go/pkg/mod \
    --mount=type=cache,id=gobuild,target=/root/.cache/go-build \
    CGO_ENABLED=0 go run ./scripts/licenses -title "pentmax ${VERSION}" \
      -npm web/build/bundled-packages.json -components deploy/licenses/pentmax.json \
      -o /out/THIRD_PARTY_LICENSES ./cmd/pentmax

# Commit SHA; the build context has no .git, so CI passes it explicitly.
ARG REVISION=""
ENV CGO_ENABLED=0 GOFLAGS=-buildvcs=false
RUN --mount=type=cache,id=gomod,target=/go/pkg/mod \
    --mount=type=cache,id=gobuild,target=/root/.cache/go-build \
    go build -trimpath \
      -ldflags "-s -w -buildid= \
        -X github.com/synt0x-lab/pentmax/internal/buildinfo.version=${VERSION} \
        -X github.com/synt0x-lab/pentmax/internal/buildinfo.revision=${REVISION}" \
      -o /out/pentmax ./cmd/pentmax \
 && /out/pentmax version \
 && mkdir -m 0700 /out/files /out/templates

# ---------------------------------------------------------------------------
# Runtime: no shell, no package manager, uid/gid 65532 (nonroot).
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

ARG VERSION=dev
ARG REVISION=""
LABEL org.opencontainers.image.title="pentmax" \
      org.opencontainers.image.description="Self-hosted penetration-test lifecycle and reporting platform" \
      org.opencontainers.image.source="https://github.com/synt0x-lab/pentmax" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="AGPL-3.0-only"

COPY --from=build /out/pentmax /usr/local/bin/pentmax
# License, notice and third-party notices.
COPY LICENSE NOTICE /usr/share/doc/pentmax/
COPY --from=build /out/THIRD_PARTY_LICENSES /usr/share/doc/pentmax/
# Encrypted file storage (storage.path). Created here because the
# image has no shell; a new named volume mounted on it inherits owner and
# mode 0700.
COPY --from=build --chown=65532:65532 /out/files /var/lib/pentmax/files
# Report template versions (reports.templates_path), the same way.
COPY --from=build --chown=65532:65532 /out/templates /var/lib/pentmax/templates
# Attribution and license of the built-in checklist content (OWASP, CC BY-SA
# 4.0); the content itself is embedded in the binary.
COPY internal/checklist/builtin/NOTICE.md internal/checklist/builtin/LICENSE-CC-BY-SA-4.0.txt /usr/share/doc/pentmax/checklists/

USER 65532:65532
ENV PENTMAX_SERVER_LISTEN_ADDRESS=":8080"
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=6s --start-period=20s --retries=3 \
  CMD ["/usr/local/bin/pentmax", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/pentmax"]
CMD ["serve"]
