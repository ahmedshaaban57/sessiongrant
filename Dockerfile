# syntax=docker/dockerfile:1
# pacp container image: one binary, two roles.
#   docker run ... pacp controller   (default) HTTPS controller + web console on :8443
#   docker run ... pacp agent        enforcement agent (SIMULATED backend by default)
# See packaging/docker/README.md and docker-compose.yml.

FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
# Pure Go (SQLite is modernc.org/sqlite), so CGO stays off and the binary is static.
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/pacp ./cmd/pacp

FROM alpine:3.22
# No extra packages: alpine already ships a CA bundle, and agents pin the
# controller's own certificate anyway. busybox gives the entrypoint a shell
# and the compose healthcheck its wget.
RUN addgroup -S -g 10001 pacp \
 && adduser -S -D -H -u 10001 -G pacp -h /data pacp \
 && mkdir -p /data \
 && chown pacp:pacp /data
COPY --from=build /out/pacp /usr/local/bin/pacp
COPY LICENSE THIRD_PARTY_LICENSES.txt /usr/share/licenses/pacp/
COPY packaging/docker/entrypoint.sh /usr/local/bin/pacp-entrypoint
RUN chmod 0755 /usr/local/bin/pacp-entrypoint
USER pacp
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8443 8081
ENTRYPOINT ["pacp-entrypoint"]
CMD ["controller"]
