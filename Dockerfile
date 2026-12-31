# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM node:26-trixie-slim AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.27-trixie AS build
ARG TARGETOS TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
COPY web/embed.go web/embed.go
COPY --from=web /src/web/dist web/dist
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/snaphound ./cmd/snaphound

# restic, Kopia and YARA-X are taken from their upstream releases, pinned by
# digest. Borg and the SSH client come from Alpine.
FROM debian:trixie-slim AS tools
ARG TARGETARCH
ARG RESTIC_VERSION=0.20.0
ARG RESTIC_SHA256_AMD64=0ccd9fa7885074a24603b051e01bf9bd8b5e45d6a1791e9d9887e9e9372107f7
ARG RESTIC_SHA256_ARM64=1188daded239bccb5952a01d2ad33e77a0d3dc34f9d9fc1e7fdda618d44938ef
ARG RESTIC_LICENSE_SHA256=6f08a01a9fab5b24e139a09f15cc24a73087c7bc09e3bacf099fdf2d767bf897
ARG KOPIA_VERSION=0.23.1
ARG KOPIA_SHA256_AMD64=416d0f84a3dbb321a8b2d8f0997b1a0a6e915babe79ee76fa6e4d2bd1e1c5178
ARG KOPIA_SHA256_ARM64=a4ffbc019e0b0f932e2632054e73ec521dc1e80172a00095369c53ecf4e5a6cb
ARG YARA_X_VERSION=1.25.0
ARG YARA_X_SHA256_AMD64=d41f47bf8f22fd68c70ca4d72c1d26276a81b247b23afb48acc19944ac2a3cd8
ARG YARA_X_SHA256_ARM64=06d73202cfccaa842c883083988812fe1e484241f563f41a2c0bfcd2d33a51c4
ARG YARA_X_LICENSE_SHA256=fdf05444c9178e662fa28810d94a1fa6ec32d7be798241c98094213317265880
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl bzip2 \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; mkdir -p /out/licenses/restic /out/licenses/kopia /out/licenses/yara-x; \
    case "$TARGETARCH" in \
      amd64) rsum=$RESTIC_SHA256_AMD64; ksum=$KOPIA_SHA256_AMD64; karch=x64; ysum=$YARA_X_SHA256_AMD64; yarch=x86_64 ;; \
      arm64) rsum=$RESTIC_SHA256_ARM64; ksum=$KOPIA_SHA256_ARM64; karch=arm64; ysum=$YARA_X_SHA256_ARM64; yarch=aarch64 ;; \
      *) echo "unsupported architecture $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL --retry 4 --retry-connrefused --max-time 300 -o restic.bz2 "https://github.com/restic/restic/releases/download/v${RESTIC_VERSION}/restic_${RESTIC_VERSION}_linux_${TARGETARCH}.bz2"; \
    echo "$rsum  restic.bz2" | sha256sum -c -; \
    bunzip2 -c restic.bz2 > /out/restic; \
    curl -fsSL --retry 4 --retry-connrefused --max-time 300 -o /out/licenses/restic/LICENSE "https://raw.githubusercontent.com/restic/restic/v${RESTIC_VERSION}/LICENSE"; \
    echo "$RESTIC_LICENSE_SHA256  /out/licenses/restic/LICENSE" | sha256sum -c -; \
    curl -fsSL --retry 4 --retry-connrefused --max-time 300 -o kopia.tgz "https://github.com/kopia/kopia/releases/download/v${KOPIA_VERSION}/kopia-${KOPIA_VERSION}-linux-${karch}.tar.gz"; \
    echo "$ksum  kopia.tgz" | sha256sum -c -; \
    tar -xzf kopia.tgz --strip-components=1 -C /out "kopia-${KOPIA_VERSION}-linux-${karch}/kopia"; \
    tar -xzf kopia.tgz --strip-components=1 -C /out/licenses/kopia "kopia-${KOPIA_VERSION}-linux-${karch}/LICENSE"; \
    curl -fsSL --retry 4 --retry-connrefused --max-time 300 -o yara-x.tgz "https://github.com/VirusTotal/yara-x/releases/download/v${YARA_X_VERSION}/yara-x-v${YARA_X_VERSION}-${yarch}-unknown-linux-gnu.tar.gz"; \
    echo "$ysum  yara-x.tgz" | sha256sum -c -; \
    tar -xzf yara-x.tgz -C /out yr; \
    curl -fsSL --retry 4 --retry-connrefused --max-time 300 -o /out/licenses/yara-x/LICENSE "https://raw.githubusercontent.com/VirusTotal/yara-x/v${YARA_X_VERSION}/LICENSE"; \
    echo "$YARA_X_LICENSE_SHA256  /out/licenses/yara-x/LICENSE" | sha256sum -c -; \
    chmod 0755 /out/restic /out/kopia /out/yr

# Alpine ships newer releases of these than Debian and fixes them sooner. The
# upgrade takes fixes that are newer than the base image.
# A tmpfs mounted over /run/snaphound without options belongs to root and takes
# its mode from the directory here. The service keeps its files one level
# below, in a directory of its own that nobody else can read.
FROM alpine:3.25 AS runtime-base
RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates borgbackup openssh-client-default \
    && addgroup -g 10001 snaphound \
    && adduser -u 10001 -G snaphound -H -h /var/lib/snaphound -s /sbin/nologin -D snaphound \
    && install -d -o snaphound -g snaphound -m 0700 /var/lib/snaphound \
    && install -d -m 1777 /run/snaphound \
    && install -d -m 0755 /backups
COPY --from=tools /out/restic /out/kopia /out/yr /usr/local/bin/
COPY --from=tools /out/licenses/ /usr/share/doc/

FROM runtime-base
COPY --from=build /out/snaphound /usr/local/bin/snaphound
COPY LICENSE NOTICE web/public/third-party-licenses.txt /usr/share/doc/snaphound/
USER 10001:10001
ENV SNAPHOUND_DATA_DIR=/var/lib/snaphound \
    SNAPHOUND_RUN_DIR=/run/snaphound/work \
    SNAPHOUND_ALLOWED_ROOTS=/backups \
    SNAPHOUND_LISTEN=:8484
VOLUME /var/lib/snaphound
EXPOSE 8484
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD ["snaphound", "healthcheck"]
ENTRYPOINT ["snaphound"]
CMD ["serve"]
