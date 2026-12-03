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

FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/observe-private-agent /usr/local/bin/observe-private-agent
# The credential and signing key live here: mount a volume, or the agent cannot present its credential after a restart.
ENV OBSERVE_STATE_DIR=/var/lib/observe-private-agent
VOLUME /var/lib/observe-private-agent
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/observe-private-agent"]
