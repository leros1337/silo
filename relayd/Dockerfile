# syntax=docker/dockerfile:1
# Build from the repository root (relayd depends on ../proto/go):
#   docker build -f relayd/Dockerfile -t silo-relayd .
# relayd/Dockerfile.dockerignore keeps the context to proto/go and relayd.

FROM golang:1.27-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOWORK=off GOFLAGS=-trimpath
COPY proto/go/go.mod proto/go/go.sum proto/go/
COPY relayd/go.mod relayd/go.sum relayd/
RUN cd relayd && go mod download
COPY proto/go proto/go
COPY relayd relayd
ARG VERSION=dev
RUN cd relayd && go build -ldflags "-s -w -X github.com/leros1337/silo/relayd/internal/server.Version=${VERSION}" \
      -o /out/relayd ./cmd/relayd \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/relayd /usr/local/bin/relayd
COPY --from=build --chown=65532:65532 /out/data /data
ENV RELAYD_LISTEN=:8080 RELAYD_STORAGE_PATH=/data
USER 65532:65532
EXPOSE 8080
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/relayd"]
