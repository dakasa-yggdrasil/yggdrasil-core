# Multi-stage build with cross-compile support.
# Build stage runs on BUILDPLATFORM (e.g. arm64 on Apple Silicon dev) and Go
# cross-compiles to TARGETPLATFORM (e.g. amd64 for production). Avoids qemu
# emulation, which segfaults the Go toolchain on M-series Macs.

# Stage 0: build the Yggdrasil console SPA.
# The output replaces the placeholder index.html committed at
# controllers/console/yggdrasil-console-dist/ before the Go embed pass.
# Pinned to node:20 LTS for reproducibility; bump deliberately.
FROM --platform=$BUILDPLATFORM node:20-alpine AS console-build
WORKDIR /console
ARG CONSOLE_REPO=https://github.com/dakasa-yggdrasil/surface-console.git
ARG CONSOLE_REF=main
# WITH_CONSOLE controls whether to clone+build the console SPA bundle.
# When unset/false (default in CI without a cross-repo token), the
# stage produces an empty /console/dist with a minimal placeholder so
# COPY --from=console-build in the build stage still works; the Go
# binary then serves the placeholder from controllers/console/yggdrasil-console-dist
# already committed to this repo.
#
# When set to true, the stage clones the private dakasa-yggdrasil/surface-console
# repo using the BuildKit secret id=github_token (which must be a PAT
# or GitHub App token with read access to that repo — GITHUB_TOKEN of
# the current repo does NOT suffice for cross-repo clones).
ARG WITH_CONSOLE=false
RUN --mount=type=secret,id=github_token \
    if [ "${WITH_CONSOLE}" = "true" ]; then \
        apk add --no-cache git \
     && if [ -f /run/secrets/github_token ]; then \
            TOKEN=$(cat /run/secrets/github_token) \
         && git config --global url."https://x-access-token:${TOKEN}@github.com/".insteadOf "https://github.com/"; \
        fi \
     && git clone --depth=1 --branch "${CONSOLE_REF}" "${CONSOLE_REPO}" . \
     && npm ci \
     && npm run build; \
    else \
        echo "WITH_CONSOLE=false — skipping console SPA build (placeholder used)"; \
        mkdir -p /console/dist; \
        echo '<!doctype html><meta charset=utf-8><title>Yggdrasil Console</title><body>Console SPA was not embedded in this image (WITH_CONSOLE=false at build time). Mount via WithConsole ServerOption only when the bundle is present.</body>' > /console/dist/index.html; \
    fi

FROM --platform=$BUILDPLATFORM golang:1.25-bookworm AS build

# Inherit BuildKit's automatic target platform arguments. Providing defaults
# here would shadow those values and produce amd64 binaries in arm64 images.
ARG TARGETOS
ARG TARGETARCH
ARG TARGETPLATFORM
ARG WITH_CONSOLE=false

WORKDIR /build

ENV CGO_ENABLED=0 \
    GOOS=$TARGETOS \
    GOARCH=$TARGETARCH \
    GOPROXY=https://proxy.golang.org,direct

COPY go.mod go.sum ./
RUN go mod download

COPY . .

# The default release compiles the exact committed bundle. Replacing even its
# placeholder would mark the native Core checkout modified and erase its source
# authority. An explicitly requested external console build keeps its existing
# behavior; it does not claim an unmodified native Core source stamp.
COPY --from=console-build /console/dist /tmp/console-dist
RUN if [ "${WITH_CONSOLE}" = "true" ]; then \
        cp -a /tmp/console-dist/. ./controllers/console/yggdrasil-console-dist/; \
    fi

RUN go build -buildvcs=true -o /bin/yggdrasil-core . \
 && go build -buildvcs=true -o /bin/yggdrasil ./cmd/yggdrasil \
 && go build -o /bin/goose ./scripts/goose \
 && go build -o /bin/yggdrasil-bootstrap ./scripts/bootstrap \
 && go build -o /bin/yggdrasil-bootstrap-admin ./scripts/bootstrap-admin \
 && for binary in /bin/yggdrasil-core /bin/yggdrasil /bin/goose /bin/yggdrasil-bootstrap /bin/yggdrasil-bootstrap-admin; do \
        go version -m "$binary" > /tmp/binary-build-info \
     && awk -v expected="GOARCH=${TARGETPLATFORM#*/}" \
            '$1 == "build" && $2 == expected { found = 1 } END { exit !found }' /tmp/binary-build-info \
     || { echo "Wrong architecture in $binary for $TARGETPLATFORM" >&2; exit 1; }; \
    done \
 && if [ "${WITH_CONSOLE}" != "true" ]; then \
        for binary in /bin/yggdrasil-core /bin/yggdrasil; do \
        go version -m "$binary" > /tmp/core-build-info \
     && awk -v expected="vcs.revision=$(git rev-parse HEAD)" \
            '$1 == "build" && $2 == expected { found = 1 } END { exit !found }' /tmp/core-build-info \
     && awk '$1 == "build" && $2 == "vcs.modified=false" { found = 1 } END { exit !found }' /tmp/core-build-info \
     || { echo "Unqualified source in $binary" >&2; exit 1; }; \
        done; \
    fi

FROM alpine:3.21

ARG TARGETARCH
ARG TARGETPLATFORM

RUN apk add --no-cache ca-certificates curl \
    && curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/${TARGETARCH}/kubectl" \
    && chmod +x kubectl \
    && mv kubectl /usr/local/bin/ \
    && rm -rf /tmp/*

WORKDIR /app

COPY --from=build /bin/yggdrasil-core /app/yggdrasil-core
COPY --from=build /bin/yggdrasil /app/yggdrasil
RUN ln -s yggdrasil-core /app/yggdrasil-api-worker
COPY --from=build /bin/goose /app/goose
COPY --from=build /bin/yggdrasil-bootstrap /app/yggdrasil-bootstrap
COPY --from=build /bin/yggdrasil-bootstrap-admin /app/yggdrasil-bootstrap-admin
COPY scripts/verify-image-platform.sh /tmp/verify-image-platform.sh
RUN sh /tmp/verify-image-platform.sh "$TARGETPLATFORM" / \
    && rm /tmp/verify-image-platform.sh
# Ship schema migrations and default seed manifests so a self-hosted
# deployment can `goose up` and bootstrap without mounting anything.
COPY db/migrations /app/db/migrations
COPY docs/bootstrap /app/docs/bootstrap
# Ship the capability-naming allowlist YAML so the warn-only validator
# (Phase 1 of the universal capability naming convention) wires up at
# boot. Without this file present at /app/config, server.go silently
# leaves capabilityAllowlist=nil and the validator no-ops.
COPY config /app/config
COPY scripts/entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

EXPOSE 9080
ENTRYPOINT ["/app/entrypoint.sh"]
