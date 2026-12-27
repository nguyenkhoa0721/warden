# The hub and the signer, built from source. The build context is the repository.
FROM node:22-bookworm-slim AS web
WORKDIR /src/web
COPY --from=oven/bun:1.4.4 /usr/local/bin/bun /usr/local/bin/bun
COPY web/package.json web/bun.lock ./
RUN bun install --frozen-lockfile
COPY web/ ./
RUN bun run build

FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/internal/hub/webui/dist/ internal/hub/webui/dist/
ENV CGO_ENABLED=0 GOFLAGS="-trimpath -buildvcs=false"
RUN go build -ldflags "-s -w -X warden/internal/version.Version=$(cat VERSION)" -o /out/bin/ ./cmd/warden-hub ./cmd/warden-signer \
 && go build -ldflags "-s -w" -o /out/bin/warden-release ./deploy/release
# What agents install, for both processors. The signer signs it on first start;
# without a key built in, agents use the one their installer brought.
RUN set -eu; mkdir -p /out/release; \
    for arch in amd64 arm64; do for cmd in warden-agent warden-fw; do \
      GOARCH=$arch go build -ldflags "-s -w -X warden/internal/version.Version=$(cat VERSION)" -o "/out/release/$cmd-linux-$arch" "./cmd/$cmd"; \
    done; done; \
    cp deploy/systemd/warden-agent.service deploy/systemd/warden-agent-safe.service deploy/systemd/warden-fw-boot.service \
      deploy/install-agent.sh deploy/uninstall-agent.sh /out/release/

FROM debian:12-slim
# The slim image trusts no CA, and alerts and webhooks go out over HTTPS.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
# New volumes take over the owner and mode of these directories. The release
# belongs to the signer, so that the hub cannot change what agents install.
RUN groupadd --gid 990 warden-sock && groupadd --gid 989 warden \
 && useradd --uid 991 --gid 990 --no-create-home warden-signer \
 && useradd --uid 990 --gid 989 --no-create-home warden \
 && install -d -o warden-signer -g warden-sock -m 0700 /var/lib/warden-signer /var/lib/warden-signer-key \
 && install -d -o warden-signer -g warden-sock -m 0750 /run/warden-signer \
 && install -d -o warden -g warden -m 0700 /var/lib/warden-hub /var/lib/warden-hub-key \
 && install -d -o warden-signer -g warden-sock -m 0755 /usr/local/share/warden/release
COPY --from=build /out/bin/ /usr/local/bin/
COPY --from=build /out/release/ /usr/local/lib/warden/release/
COPY VERSION /usr/local/lib/warden/VERSION
COPY --chmod=0755 deploy/docker/entrypoint.sh /usr/local/bin/entrypoint.sh
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
