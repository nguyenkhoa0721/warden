# The build context is a verified release directory.
FROM debian:12-slim
ARG TARGETARCH
RUN groupadd --gid 990 warden-sock && groupadd --gid 989 warden \
 && useradd --uid 991 --gid 990 --no-create-home warden-signer \
 && useradd --uid 990 --gid 989 --no-create-home warden \
 && install -d -o warden-signer -g warden-sock -m 0700 /var/lib/warden-signer \
 && install -d -o warden-signer -g warden-sock -m 0750 /run/warden-signer \
 && install -d -o warden -g warden -m 0700 /var/lib/warden-hub
COPY --chmod=0755 warden-hub-linux-${TARGETARCH} /usr/local/bin/warden-hub
COPY --chmod=0755 warden-signer-linux-${TARGETARCH} /usr/local/bin/warden-signer
