# Test cases for docker-security.yaml.

# ruleid: pentmax.docker.base-image-not-pinned
FROM golang:1.27 AS build
RUN go build ./...

# ok: pentmax.docker.base-image-not-pinned
FROM gcr.io/distroless/static-debian13:nonroot@sha256:aafe993665bf6200db38a02c11a9351e782a84b6a45e7f33b6695638c88e3931
COPY --from=build /out/app /app
USER 65532:65532
ENTRYPOINT ["/app"]
