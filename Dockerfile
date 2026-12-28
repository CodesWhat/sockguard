# The one pin for the runtime base. Renovate follows the ARG into the FROM lines
# that use it.
ARG STATIC_IMAGE=cgr.dev/chainguard/static:latest@sha256:9616212efb30553fb3426d2ce6dc82ff0c0199b209052683a76401331b654b80
# Declared before the first FROM so Podman 4.9 sees that the last stage's
# FROM runtime-${TARGETARCH} uses one of the stages below.
ARG TARGETARCH

# --platform=$BUILDPLATFORM: the builder always runs natively and CROSS-compiles
# for $TARGETARCH. Running the amd64 toolchain under qemu/Rosetta emulation is
# both slow and unreliable (Go runtime faults during go mod download).
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS builder

ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
ARG TARGETOS TARGETARCH TARGETVARIANT
WORKDIR /build

COPY go.mod go.sum ./
RUN for attempt in 1 2 3; do \
      if timeout -s KILL 120 go mod download; then exit 0; fi; \
      if [ "$attempt" -eq 3 ]; then exit 1; fi; \
      sleep "$((attempt * 5))"; \
    done

COPY app/ ./app/
# GOARM comes from TARGETVARIANT ("v7") and is only set for arm, because arm64
# can carry a variant ("v8") that isn't a GOARM value.
RUN if [ "${TARGETARCH}" = arm ]; then export GOARM="${TARGETVARIANT#v}"; fi && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -ldflags="-s -w \
      -X github.com/codeswhat/sockguard/v3/app/internal/version.Version=${VERSION} \
      -X github.com/codeswhat/sockguard/v3/app/internal/version.Commit=${COMMIT} \
      -X github.com/codeswhat/sockguard/v3/app/internal/version.BuildDate=${BUILD_DATE}" \
    -trimpath \
    -o /sockguard ./app/cmd/sockguard/
RUN install -d -m 0700 /runtime/sockguard && touch /runtime/sockguard/.volume-init

# Runtime bases, one per TARGETARCH. Chainguard publishes static for amd64 and
# arm64 only, so arm takes the same files. The image holds no ELF binaries (CA
# certificates, passwd/group and package records), so nothing in it depends on
# the CPU. No stage below RUNs anything, so the arm build needs no emulation.
# checkov:skip=CKV_DOCKER_7:STATIC_IMAGE is pinned by digest at the top.
FROM ${STATIC_IMAGE} AS runtime-amd64
FROM ${STATIC_IMAGE} AS runtime-arm64

FROM --platform=$BUILDPLATFORM ${STATIC_IMAGE} AS static-files

FROM scratch AS runtime-arm
# The whole filesystem is the point: it stands in for the base image.
# hadolint ignore=DL3067
COPY --from=static-files / /
# What the base image's config carries and copying files doesn't. Its "created"
# label is left out because it changes with every digest bump.
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/bin:/usr/sbin:/sbin:/bin
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
LABEL dev.chainguard.image.title="static"
LABEL dev.chainguard.package.main=""
LABEL org.opencontainers.image.authors="Chainguard Team https://www.chainguard.dev/"
LABEL org.opencontainers.image.url="https://images.chainguard.dev/directory/image/static/overview"
LABEL org.opencontainers.image.vendor="Chainguard"

# A stage name, not an image, so there is no tag to give it.
# hadolint ignore=DL3006
FROM runtime-${TARGETARCH}

LABEL maintainer="CodesWhat"
LABEL org.opencontainers.image.title="sockguard"
LABEL org.opencontainers.image.description="Docker socket proxy — guide what gets through"
LABEL org.opencontainers.image.source="https://github.com/CodesWhat/sockguard"
LABEL org.opencontainers.image.licenses="MIT"
LABEL com.sockguard.exec="deny"

COPY --from=builder /sockguard /sockguard
COPY app/configs/ /etc/sockguard/
COPY --from=builder --chown=65532:65532 --chmod=0700 /runtime/sockguard/ /var/run/sockguard/

USER 65532:65532

# The image has no shell, so the check is the binary itself. Turn it off with
# `healthcheck: disable: true` in Compose or `--no-healthcheck`.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/sockguard", "healthcheck"]

ENTRYPOINT ["/sockguard"]
CMD ["serve"]