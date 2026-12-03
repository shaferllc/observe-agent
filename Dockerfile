# The private agent as a distroless, non-root, multi-arch image, built from source:
#   docker buildx build --platform linux/amd64,linux/arm64 --build-arg VERSION=1.0.0 -t observe-private-agent .
# Releases use Dockerfile.release (the same image from GoReleaser's prebuilt binaries).
FROM --platform=$BUILDPLATFORM golang:1.22 AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/observe-private-agent ./cmd/observe-private-agent
# distroless has no shell, so the state directory is made here and copied in owned by the nonroot user (65532).
RUN mkdir -p /out/state && chmod 0700 /out/state

FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/observe-private-agent /usr/local/bin/observe-private-agent
# The credential and signing key live here: mount a volume, or the agent cannot present its credential after a restart.
# The directory exists and belongs to nonroot in the image, so a fresh named volume mounted here inherits that owner
# (a bind mount keeps the host directory's owner: chown it to 65532).
COPY --from=build --chown=65532:65532 /out/state /var/lib/observe-private-agent
ENV OBSERVE_STATE_DIR=/var/lib/observe-private-agent
VOLUME /var/lib/observe-private-agent
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/observe-private-agent"]
