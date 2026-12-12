# syntax=docker/dockerfile:1
#
# Build args:
#   FEATURES       - Cargo feature flags (default: "default" which includes swagger + dashboard)
#   WITH_DASHBOARD - "true" builds the React dashboard; "false" skips it (default: true)
#
# Examples:
#   docker build .                                          # full build with dashboard
#   docker build --build-arg FEATURES=swagger .             # no dashboard
#   docker build --build-arg FEATURES="" .                  # slim: no swagger, no dashboard
#
# Runtime is Chainguard's distroless `static` image: no shell, no package manager,
# minimal CVE surface. Because there is no shell, HEALTHCHECK is delegated to the
# orchestrator (Kubernetes probe, docker-compose healthcheck with TCP probe, etc.).
#
ARG FEATURES=default
ARG WITH_DASHBOARD=true

# ---------- Dashboard build (skipped when WITH_DASHBOARD=false) -----------
FROM oven/bun:1-alpine@sha256:d888c0ae6c86d7866ff10c5aafdd9077b36aee6455b33dd270fb93c0dd5cef6f AS dashboard-build
WORKDIR /app/dashboard
COPY dashboard/package.json dashboard/bun.lock ./
RUN bun install --frozen-lockfile
COPY dashboard/ ./
RUN bun run build

# When dashboards are disabled, use the same Rust builder image to create an empty
# placeholder directory. Chainguard/static has no shell, so we can't `mkdir` there.
FROM rust:1.100-alpine3.23@sha256:b9b9d6f45c5f82e9e4fa064028381e9fda9092f38dd880f90d5471355b4711ee AS dashboard-false
RUN mkdir -p /app/dashboard/dist

FROM dashboard-build AS dashboard-true

# ---------- Select dashboard stage based on build arg ---------------------
FROM dashboard-${WITH_DASHBOARD} AS dashboard

# ---------- Rust build ---------------------------------------------------
# Alpine's official Rust image produces a fully statically-linked musl binary.
# Chainguard's `rust:latest-dev` (Wolfi) does not ship a musl rust-std target,
# so we keep Alpine for the build stage and rely on Chainguard only for the
# runtime — the artifact copied into the final image is what matters for CVE
# surface.
FROM rust:1.100-alpine3.23@sha256:b9b9d6f45c5f82e9e4fa064028381e9fda9092f38dd880f90d5471355b4711ee AS builder

ARG FEATURES

# musl-dev: static linking; curl: required by utoipa-swagger-ui build script
RUN apk add --no-cache musl-dev curl

WORKDIR /app

# Copy manifests first for better caching
COPY Cargo.toml Cargo.lock ./

# Create dummy src to build dependencies. The stub uses no crates, so Cargo's
# `unused_dependencies` lint (warn by default since 1.100) would flag every
# dependency; silence warnings for this caching step only.
RUN mkdir src && \
    echo "fn main() {}" > src/main.rs && \
    CARGO_BUILD_WARNINGS=allow \
    cargo build --release --no-default-features --features "${FEATURES}" && \
    rm -rf src

# Copy dashboard output (real or empty depending on WITH_DASHBOARD)
COPY --from=dashboard /app/dashboard/dist ./dashboard/dist

# Copy actual source code
COPY src ./src
COPY tests ./tests
COPY build.rs ./build.rs

# Build the release binary. The .git directory is not present in the build
# context, so build.rs falls back to "unknown" for GIT_SHA_{SHORT,FULL}.
RUN touch src/main.rs && \
    cargo build --release --no-default-features --features "${FEATURES}"

# ---------- Runtime -------------------------------------------------------
# cgr.dev/chainguard/static:latest — distroless, nonroot by default, CA bundle
# bundled at /etc/ssl/certs/ca-certificates.crt, no shell, no package manager.
# Tag + digest pinning: the tag tells Dependabot what to track, the digest
# guarantees reproducibility. Chainguard's `static` image is not versioned
# beyond `:latest` / `:latest-glibc`, so `:latest` is the recommended tag per
# their docs. Dependabot's docker ecosystem refreshes the digest daily (.github/dependabot.yml).
FROM cgr.dev/chainguard/static:latest@sha256:fc42af33e643f20d08baf03cddcc1c02ba57052dfb02edb0d79f3fc47bcea8d9

COPY --from=builder /app/target/release/netcidr /usr/local/bin/netcidr

WORKDIR /app

# Chainguard/static runs as uid 65532 (nonroot) by default.
USER nonroot

EXPOSE 8080

# No HEALTHCHECK: the distroless runtime has no shell. Delegate to the
# orchestrator (Kubernetes probe, docker-compose TCP/HTTP probe on :8080/health).

ENTRYPOINT ["netcidr"]
CMD ["--help"]
