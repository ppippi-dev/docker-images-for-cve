# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# LICENSE NOTES
# Package-level remediation of the official F5 NGINX Ingress Controller image
# public.ecr.aws/nginx/nginx-ingress:5.8.2-alpine (linux/amd64). Only the
# controller binary /nginx-ingress is rebuilt, from the public v5.8.2 tag with
# Go 1.27.5 and raised Go modules (see CHANGES); its templates, the njs scripts
# and the nginx.org packages keep their upstream bytes (checked below). The
# image contains components under several licenses:
# - The controller is Apache-2.0. F5 builds the image from a commit other than
#   the public v5.8.2 tag (its binary reports commit d85355625659, which the
#   public repository does not contain), so the LICENSE of that tag (commit
#   bbe032f) is added under /usr/share/licenses/nginx-ingress. The rebuilt
#   controller comes from that tag.
# - nginx, njs and the geoip, image-filter and xslt modules are BSD-2-Clause.
#   The acme and otel modules are Apache-2.0: their COPYRIGHT files are Apache
#   License 2.0 texts, although the apk metadata of every nginx.org package says
#   "2-clause BSD-like license". The otel module includes opentelemetry-cpp
#   1.28.0 (Apache-2.0); the acme module is written in Rust and includes Rust
#   library code under its own licenses. The COPYRIGHT files are kept in
#   /usr/share/licenses/nginx*.
# - nginx-agent is Apache-2.0 and, as in the upstream image, has no license
#   file in the image.
# - /nginx-ingress (118 Go modules) and nginx-agent (305) are static Go
#   binaries that include third-party Go modules under their own licenses, e.g.
#   BSD-3-Clause (golang.org/x), Apache-2.0 (k8s.io), MIT and, in nginx-agent,
#   MPL-2.0 (hashicorp/go-version, hashicorp/golang-lru). As in the upstream
#   image, their license texts are not in the image.
# - Alpine packages keep their own licenses (including GPL/LGPL, e.g. busybox,
#   which is GPL-2.0-only; OpenSSL is Apache-2.0; Alpine package sources:
#   https://gitlab.alpinelinux.org/alpine/aports).
# A successful CVE scan or functional test does not establish license clearance.
#
# PUBLIC REPOSITORY RULES
# - Track README.md, <open-source-name>/Dockerfile and reviewed build workflows only.
#   Never commit organization data, configuration,
#   hostnames, credentials, certificates, logs, scan reports, SBOMs or image TARs.
# - Use public upstream artifacts only; pin images by digest and Alpine
#   packages by exact version (the package-list check below enforces it).
#   Record each dependency change here for review.
# - Change open source at Dockerfile level only (base image, OS packages, helper
#   binaries); never patch upstream code files.
# - No local COPY/ADD, host-directory build mounts, private package indexes or
#   secret-valued ARG/ENV. Build from stdin with an empty context (command below).
# - Keep test files, reports and exported images outside this repository;
#   functional checks live in .github/workflows/build-images.yml. Never use
#   CVE ignores, severity filtering or --ignore-unfixed to claim a clean image.
# - Re-scan every candidate with a fresh vulnerability DB and retain all findings.
#   No runtime/compiler exceptions: every component must satisfy CVSS v3 = 0.
#   Any v3 score > 0, unknown/malformed assessment, or scanner error blocks.
# - Preserve upstream license notices; an image contains multiple licenses.
# - image.version is <upstream>-<variant>-rN (5.8.2-alpine-r1). Main
#   publishes each image.version once as v<image.version>; a published version
#   tag is never re-pointed. Raise rN (-r1 -> -r2) to publish a rebuild of the
#   same upstream image; start again at -r1 for a new upstream tag.
#
# SCAN SCOPE
# Trivy inventories the Alpine packages and the Go modules and Go standard
# library of /nginx-ingress.
# nginx, njs, the nginx modules and nginx-agent are nginx.org packages recorded
# in the apk database under Alpine-like names: Trivy matches them against
# Alpine advisories by name only, and it does not inventory the Go modules
# inside nginx-agent. Known finding that the scan of this image does not report:
# nginx-agent 3.13.0 is built with go1.27.4 and golang.org/x/net v0.63.0, which
# the scanner reports when it sees them (as in the controller of the upstream
# image: fixed in Go 1.27.5 and x/net v0.64.0). It is not rebuilt here, because
# it is an nginx.org package.
# On every upstream tag, run go version -m on a copy of /usr/bin/nginx-agent
# and compare its modules with the scan of the -ubi tag.
# Follow the nginx security advisories
# (https://nginx.org/en/security_advisories.html) and the kubernetes-ingress
# releases (https://github.com/nginx/kubernetes-ingress/releases), and move to
# the newest upstream tag when they list a fix.
#
# CHANGES AGAINST THE UPSTREAM IMAGE, and nothing else
# - /nginx-ingress is rebuilt from the v5.8.2 tag (commit bbe032ff2264) with
#   go1.27.5 (upstream: go1.27.4) and the flags of the upstream release build
#   (.goreleaser.yml: CGO_ENABLED=0, -trimpath, gc and asm flags
#   all=-trimpath=$GOPATH, -ldflags "-s -w -X main.version=5.8.2"). Go modules
#   raised (go get, go mod tidy): golang.org/x/net v0.63.0 -> v0.64.0. Only
#   go.mod and go.sum differ from the tag, so -version prints
#   Commit=bbe032ff226481d8bf43a661813d3347710cda94, the tag's commit date and
#   DirtyState=true. The upstream binary is built from another commit, so
#   source equality with it is not established. The
#   binary keeps the upstream owner (101:0), mode (0775) and file capability
#   (cap_net_bind_service=ep).
# - /usr/share/licenses/nginx-ingress/LICENSE is added (see LICENSE NOTES).
# - Layers are flattened, so the old controller is
#   physically absent from every layer, not only hidden by a whiteout. File
#   capabilities and ownership are kept.
# - Config (ENV, ENTRYPOINT, USER, WORKDIR, EXPOSE, STOPSIGNAL) equals upstream;
#   the upstream labels are replaced by the labels below. That drops the
#   upstream licenses label (Apache-2.0), which names the controller's license
#   only; LICENSE NOTES list the licenses of the image.
# The build fails unless the controller is built from the tag's commit with
# go1.27.5 and golang.org/x/net v0.64.0, exactly this go.mod requirement
# changes, the package list, /etc/apk/world and the
# file capabilities of /nginx-ingress, nginx and nginx-debug are unchanged, and
# every other entry keeps its upstream type, mode, owner, symlink target and,
# for files, bytes.
#
# Build (linux/amd64 only; no local build context is sent):
#   docker build --platform linux/amd64 -t nginx-ingress-cve:5.8.2-alpine-r1 - < nginx-ingress/Dockerfile
# Supplementary public scan (run outside this repository):
#   trivy image --scanners vuln --ignorefile '' --ignore-unfixed=false \
#     --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL --exit-code 1 \
#     nginx-ingress-cve:5.8.2-alpine-r1
# CI also checks the controller version, runs nginx -t with every dynamic module
# and the njs scripts, and serves port 80 as uid 101 on a read-only root through
# the file capability of nginx.
# Not verified: the controller against a Kubernetes API (watching Ingress and
# VirtualServer resources, rendering configuration from the templates, reloads),
# leader election, nginx-agent, TLS, OpenTelemetry export, and linux/arm64.
#
# Baseline: upstream 5.8.2-alpine, platform manifest
#   sha256:9555565e95f44f0f7b6e50e19bfd377e21a6f35ebc5ba6beec94b808699ef24b
#   (Trivy 0.76.2, DB 2026-12-23): 8 findings, all with a fixed version and all
#   in /nginx-ingress: 6 in the Go standard library 1.27.4 (fixed in 1.27.5) and
#   2 in golang.org/x/net v0.63.0 (fixed in 0.64.0). The Alpine packages have no
#   finding. 5.8.2 is the newest release.
#
# UPKEEP (a new upstream tag, a new Alpine package release, or a new finding)
# 1. Upstream: find the newest kubernetes-ingress release and the index digest
#    of its -alpine tag with docker buildx imagetools inspect
#    public.ecr.aws/nginx/nginx-ingress:<version>-alpine. Scan it as is (command
#    above, on the upstream tag). If it scans 0, the recipe is not needed: retire
#    it (see README, Upkeep).
# 2. Otherwise set FROM to that tag and index digest, update the Alpine release,
#    controller version and nginx version tests (here and in the CI step), the
#    ENV block (docker image inspect --format '{{json .Config.Env}}' <upstream>)
#    and the base.name/base.digest/description labels. Resolve the v<version> tag
#    of nginx/kubernetes-ingress to its commit (GitHub git/ref/tags API) and
#    update the LICENSE URL and checksum. Update every version in this header
#    too, Baseline included.
# 3. Put every Alpine package the scan names into an "apk upgrade --no-cache
#    --no-scripts" line in the patched stage, exclude its files from the snapshot
#    and compare the package list with the expected change (the postgres recipe
#    does this). If the scan
#    names the Go standard library or Go modules of /nginx-ingress, use the
#    newest patch golang tag of the minor upstream uses and put each named
#    module into "go get" at its fixed version (a new upstream tag starts with
#    an empty list); the build prints the real go.mod change: copy it and the
#    go.sum hashes into the controller stage and CHANGES. If the upstream
#    controller scans 0, drop the controller stage and its replacement step.
# 4. Build and confirm that each new version is the fixed version the scan names.
# 5. Set image.version (new upstream: <version>-alpine-r1; same upstream: raise
#    rN), rebuild from an empty context, scan, and open a pull request: CI runs
#    the same build, checks and scan without publishing.

FROM public.ecr.aws/docker/library/golang:1.27.5@sha256:6db9523eb7ed8157357b9730693b4f860d7b087b22b3beda68c31f222a90f3c4 AS controller
ARG TARGETARCH
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOPROXY=https://proxy.golang.org
RUN <<'SH'
set -eu
test "$TARGETARCH" = amd64
test "$(go env GOVERSION)" = go1.27.5
git clone --quiet --depth 1 --branch v5.8.2 https://github.com/nginx/kubernetes-ingress /src
test "$(git -C /src rev-parse HEAD)" = bbe032ff226481d8bf43a661813d3347710cda94
SH
WORKDIR /src
RUN <<'SH'
set -eu
go get golang.org/x/net@v0.64.0
go mod tidy
# Only go.mod and go.sum differ from the tag; program sources are untouched.
changed="$(git status --porcelain --untracked-files=all | cut -c4- | grep -v -e '^go\.mod$' -e '^go\.sum$' || true)"
test -z "$changed"
# Exactly this requirement changed, to a version with the go.sum hash of the
# public checksum database.
git diff -U0 go.mod | grep '^[-+][^-+]' > /tmp/go-mod-diff
cat > /tmp/go-mod-expected <<'EOF'
-	golang.org/x/net v0.63.0 // indirect
+	golang.org/x/net v0.64.0 // indirect
EOF
diff /tmp/go-mod-expected /tmp/go-mod-diff
grep -qxF 'golang.org/x/net v0.64.0 h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM=' go.sum
rm -f /tmp/go-mod-*
# The upstream release build (.goreleaser.yml of the tag): -trimpath, gc and
# asm flags all=-trimpath=$GOPATH, ldflags -s -w -X main.version=<version>.
gopath="$(go env GOPATH)"
go build -trimpath -gcflags="all=-trimpath=$gopath" -asmflags="all=-trimpath=$gopath" \
  -ldflags '-s -w -X main.version=5.8.2' -o /out/nginx-ingress ./cmd/nginx-ingress/
go version -m /out/nginx-ingress > /tmp/buildinfo
head -1 /tmp/buildinfo | grep -qx '/out/nginx-ingress: go1.27.5'
grep -qx '	build	CGO_ENABLED=0' /tmp/buildinfo
grep -qx '	build	vcs.revision=bbe032ff226481d8bf43a661813d3347710cda94' /tmp/buildinfo
grep -qx '	build	vcs.modified=true' /tmp/buildinfo
grep -q '^	dep	golang\.org/x/net	v0\.64\.0	' /tmp/buildinfo
/out/nginx-ingress -version | grep -q '^NGINX Ingress Controller Version=5\.8\.2 Commit=bbe032ff226481d8bf43a661813d3347710cda94 .*Go=go1\.27\.5$'
rm -f /tmp/buildinfo
SH

FROM public.ecr.aws/nginx/nginx-ingress:5.8.2-alpine@sha256:4a9ae7b410b63ffbaa31027aa62e09dc3f2c2f130750f962ac7a87f15953d537 AS patched
ARG TARGETARCH
USER 0
COPY --from=controller /out/nginx-ingress /tmp/nginx-ingress-new
ADD --checksum=sha256:444e7731cbe71bc2f52bbbffb809f41ca562524e4e2945da78cf3b41305b3de0 \
    https://raw.githubusercontent.com/nginx/kubernetes-ingress/bbe032ff226481d8bf43a661813d3347710cda94/LICENSE /tmp/nginx-ingress-LICENSE
RUN <<'SH'
set -eu
test "$TARGETARCH" = amd64
test "$(cat /etc/alpine-release)" = 3.24.4
/nginx-ingress -version | grep -q '^NGINX Ingress Controller Version=5.8.2 '
apk info -v | sort > /tmp/apk-before
cp /etc/apk/world /tmp/apk-world-before
getcap /nginx-ingress /usr/sbin/nginx /usr/sbin/nginx-debug > /tmp/caps-before
# Every other entry (controller binary, templates, njs, nginx.org packages,
# configuration) keeps its upstream type, mode, owner, symlink target and, for
# files, bytes.
entries() {
  find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /tmp -o -path /lib/apk -o -path /var/cache/apk -o -path /etc/apk \) -prune -o "$@" -print0
}
snapshot() {
  { entries | xargs -0 stat -c '%n|%F|%f|%u:%g|%N'
    entries -type f | xargs -0 sha256sum | sed 's/^\([0-9a-f]*\)  \(.*\)$/\2|sha256:\1/'
  } | grep -v -e '^/nginx-ingress|' | sort
}
stat -c '%n|%F|%f|%u:%g' /nginx-ingress > /tmp/controller-before
grep -qx '/nginx-ingress|regular file|81fd|101:0' /tmp/controller-before
snapshot > /tmp/files-before
grep -q '^/nginx\.tmpl|sha256:' /tmp/files-before

# The rebuilt controller replaces the upstream binary with its owner, mode and
# file capability.
cp /tmp/nginx-ingress-new /nginx-ingress
chown 101:0 /nginx-ingress
chmod 0775 /nginx-ingress
setcap cap_net_bind_service=ep /nginx-ingress
stat -c '%n|%F|%f|%u:%g' /nginx-ingress | diff /tmp/controller-before -
/nginx-ingress -version | grep -q '^NGINX Ingress Controller Version=5\.8\.2 .*Go=go1\.27\.5$'
apk info -v | sort | diff /tmp/apk-before -
diff /tmp/apk-world-before /etc/apk/world
getcap /nginx-ingress /usr/sbin/nginx /usr/sbin/nginx-debug | diff /tmp/caps-before -
snapshot | diff /tmp/files-before -
mkdir -p /usr/share/licenses/nginx-ingress
cp /tmp/nginx-ingress-LICENSE /usr/share/licenses/nginx-ingress/LICENSE
chmod 0755 /usr/share/licenses/nginx-ingress
chmod 0644 /usr/share/licenses/nginx-ingress/LICENSE
# "apk info" also stores the index in /var/cache/apk; the upstream image has none.
rm -rf /tmp/apk-* /tmp/caps-before /tmp/controller-before /tmp/files-before /tmp/nginx-ingress-LICENSE /tmp/nginx-ingress-new /var/cache/apk/*
test -z "$(ls -A /var/cache/apk)"
test -z "$(ls -A /tmp)"
SH

FROM scratch
COPY --from=patched / /
ENV PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    BUILD_OS="alpine"
LABEL org.opencontainers.image.source="https://github.com/ppippi-dev/docker-images-for-cve" \
      org.opencontainers.image.version="5.8.2-alpine-r1" \
      org.opencontainers.image.base.name="public.ecr.aws/nginx/nginx-ingress:5.8.2-alpine" \
      org.opencontainers.image.base.digest="sha256:4a9ae7b410b63ffbaa31027aa62e09dc3f2c2f130750f962ac7a87f15953d537" \
      org.opencontainers.image.description="F5 NGINX Ingress Controller 5.8.2 Alpine image with the controller rebuilt with Go 1.27.5; requires a fresh vulnerability scan before use"
WORKDIR /
EXPOSE 80 443
STOPSIGNAL SIGTERM
USER 101
ENTRYPOINT ["/nginx-ingress"]
