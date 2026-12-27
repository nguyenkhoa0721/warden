# The hub and the signer, built from source. The build context is the repository.
FROM node:22-bookworm-slim AS web
WORKDIR /src/web
COPY web/package.json web/pnpm-lock.yaml ./
RUN npm install --global pnpm@11.1.1 && pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm build

FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/internal/hub/webui/dist/ internal/hub/webui/dist/
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w" -o /out/ ./cmd/warden-hub ./cmd/warden-signer

FROM debian:12-slim
# The slim image trusts no CA, and alerts and webhooks go out over HTTPS.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
# New volumes take over the owner and mode of these directories. The release
# directory stays with root, so that the hub cannot change what agents install.
RUN groupadd --gid 990 warden-sock && groupadd --gid 989 warden \
 && useradd --uid 991 --gid 990 --no-create-home warden-signer \
 && useradd --uid 990 --gid 989 --no-create-home warden \
 && install -d -o warden-signer -g warden-sock -m 0700 /var/lib/warden-signer /var/lib/warden-signer-key \
 && install -d -o warden-signer -g warden-sock -m 0750 /run/warden-signer \
 && install -d -o warden -g warden -m 0700 /var/lib/warden-hub /var/lib/warden-hub-key \
 && install -d -m 0755 /usr/local/share/warden/release
COPY --from=build /out/ /usr/local/bin/
COPY --chmod=0755 deploy/docker/entrypoint.sh /usr/local/bin/entrypoint.sh
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
