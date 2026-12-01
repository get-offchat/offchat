# syntax=docker/dockerfile:1
# The offchat server in a static image: one binary, a non-root user, no shell.
#
#   docker build -t offchat .
#   docker run -p 127.0.0.1:8740:8740 -p 127.0.0.1:8741:8741 -v offchat:/data \
#     -e OFFCHAT_ORIGIN=https://vault.example.com offchat
#
# Go cross-compiles, so a multi-arch build needs no emulation: the build stage runs on the build host.

FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /out/offchat ./cmd/offchat \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/offchat /usr/local/bin/offchat
# A volume mounted here starts with this directory's owner, so the server (uid 65532) can write to it.
COPY --from=build --chown=65532:65532 /out/data /data
ENV OFFCHAT_DATA_DIR=/data \
    OFFCHAT_ORIGIN=http://localhost:8740 \
    OFFCHAT_BIND=0.0.0.0
VOLUME /data
EXPOSE 8740 8741
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/offchat", "server"]
