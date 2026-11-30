# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# LICENSE NOTES
# Rebuild of Grafana Tempo 3.1.1 for linux/amd64. /tempo is built in this file
# from the public v3.1.1 tag (commit 9db7df79d2af105a90d96484e6403e1fda0d011e)
# with Go 1.27.4 and with the dependency versions raised that are listed under
# CHANGES; no program source file is edited. It is not the upstream release
# binary. The image contains components under several licenses:
# - Tempo is AGPL-3.0-only; pkg/tempopb (compiled into /tempo) is Apache-2.0
#   (LICENSING.md of the tag). AGPL-3.0 requires anyone who conveys this
#   image to provide the Corresponding Source of /tempo under the same license
#   (section 6), and anyone who runs a modified version for users over a network
#   to offer them that source (section 13). To that end the image carries,
#   under /usr/share/licenses/tempo/: the full AGPL-3.0 text (LICENSE),
#   LICENSING.md, the Apache-2.0 text of pkg/tempopb (LICENSE_APACHE2), the
#   go.mod and go.sum the binary was built with, and SOURCE, which names the
#   upstream tag and commit, states that the binary is a rebuild with raised
#   dependencies and points to this recipe. The tag, the two module files and
#   the public Go module proxy give the complete source; this Dockerfile is the
#   build script. The binary also records the commit (vcs.revision, with
#   vcs.modified=true for the changed module files) in its Go build info.
# - /tempo includes about 390 third-party Go modules under their own licenses,
#   mostly Apache-2.0, MIT and BSD-3-Clause, some BSD-2-Clause and ISC, and
#   MPL-2.0 (hashicorp/consul/api, memberlist, serf, golang-lru and other
#   hashicorp modules). As in the upstream image, their license texts are not in
#   the image; they are in the vendor/ tree of the tag and in each module.
# - Debian 13 packages of the distroless base keep their own licenses and
#   copyright files under /usr/share/doc: base-files and netbase (GPL-2.0),
#   ca-certificates (GPL-2.0, MPL-2.0 for the certificate data), media-types
#   and tzdata (public domain). Sources: https://sources.debian.org.
# A successful CVE scan or functional test does not establish license clearance.
#
# PUBLIC REPOSITORY RULES
# - Track README.md, <open-source-name>/Dockerfile and reviewed build workflows only.
#   Never commit organization data, configuration,
#   hostnames, credentials, certificates, logs, scan reports, SBOMs or image TARs.
# - Use public upstream artifacts only; pin images by digest, source by tag and
#   full commit (checked below) and Go modules by exact version (the go.mod
#   check below enforces the exact change). Record each dependency change here
#   for review.
# - Change open source at Dockerfile level only: rebuild the unmodified upstream
#   tag with a fixed toolchain and raise vulnerable dependency versions with
#   go get, go mod tidy and go mod vendor; never patch program source files.
# - No local COPY/ADD, host-directory build mounts, private package indexes or
#   secret-valued ARG/ENV. Build from stdin with an empty context (command below).
# - Keep test files, reports and exported images outside this repository;
#   functional checks live in .github/workflows/build-images.yml. Never use
#   CVE ignores, severity filtering or --ignore-unfixed to claim a clean image.
# - Re-scan every candidate with a fresh vulnerability DB and retain all findings.
#   No runtime/compiler exceptions: every component must satisfy CVSS v3 = 0.
#   Any v3 score > 0, unknown/malformed assessment, or scanner error blocks.
# - Preserve upstream license notices; an image contains multiple licenses.
# - image.version is <upstream>-<variant>-rN (3.1.1-oss-r1). Main publishes
#   each image.version once as v<image.version>; a published version tag is
#   never re-pointed. Raise rN (-r1 -> -r2) to publish a rebuild of the same
#   upstream version; start again at -r1 for a new upstream tag.
#
# SCAN SCOPE
# Trivy inventories the Debian 13 packages of the distroless base (base-files,
# ca-certificates, media-types, netbase, tzdata, tzdata-legacy) and the Go
# toolchain (stdlib) and modules recorded in the build info of /tempo. It
# matches modules by version only: it does not check whether a vulnerable
# function is reachable, and code that upstream copied into its own packages
# instead of importing a module is not inventoried. Follow the Tempo releases
# (https://github.com/grafana/tempo/releases) and the Go security
# announcements, and move to the newest upstream tag when it carries the fixes.
#
# CHANGES AGAINST THE UPSTREAM IMAGE (docker.io/grafana/tempo:3.1.1), and nothing else
# - /tempo is rebuilt from the v3.1.1 tag with Go 1.27.4 (upstream: Go 1.27.3)
#   and the same build as upstream's "make exe" (CGO_ENABLED=0, GOAMD64=v2,
#   -mod vendor, -ldflags "-X main.Branch=HEAD -X main.Revision=9db7df79d
#   -X main.Version=v3.1.1 -w"), so --version reports v3.1.1 at revision
#   9db7df79d and go1.27.4.
# - Go modules raised with go get, then go mod tidy and go mod vendor; only
#   go.mod, go.sum and vendor/ change (checked below). Raised for findings:
#     github.com/go-jose/go-jose/v4      v4.1.4  -> v4.1.6
#     golang.org/x/net                   v0.60.0 -> v0.62.0
#     golang.org/x/crypto                v0.57.0 -> v0.59.0
#     go.opentelemetry.io/otel/sdk       v1.45.0 -> v1.47.0
#     go.opentelemetry.io/otel/trace     v1.45.0 -> v1.47.0
#     go.opentelemetry.io/otel/sdk/log   v0.21.0 -> v1.47.0
#   Raised by the module graph (minimum versions the modules above require):
#     go.opentelemetry.io/otel           v1.45.0 -> v1.47.0
#     go.opentelemetry.io/otel/metric    v1.45.0 -> v1.47.0
#     go.opentelemetry.io/otel/sdk/metric v1.45.0 -> v1.47.0
#     go.opentelemetry.io/otel/log       v0.21.0 -> v1.47.0
#     golang.org/x/sync                  v0.23.0 -> v0.25.0
#     golang.org/x/sys                   v0.48.0 -> v0.50.0
#     golang.org/x/term                  v0.46.0 -> v0.48.0
#     golang.org/x/text                  v0.42.0 -> v0.44.0
#     golang.org/x/mod                   v0.41.0 -> v0.42.0
#     golang.org/x/tools                 v0.49.0 -> v0.52.0
#     github.com/stretchr/testify        v1.11.1 -> v1.12.1
#   All of them except golang.org/x/mod and golang.org/x/tools are compiled
#   into /tempo. testify v1.12.1 no longer uses github.com/pmezard/go-difflib,
#   so that module is no longer compiled in (it stays in go.mod). The go
#   directive, replace directives and every other module keep their upstream
#   versions; the build info of /tempo differs from upstream's in exactly these
#   modules.
# - Base: gcr.io/distroless/static-debian13 (upstream: static-debian12, whose
#   tzdata has findings). It carries the same kinds of files (base-files,
#   netbase, media-types, tzdata, nsswitch.conf, a CA bundle) in Debian 13
#   versions; Debian 13 splits the legacy zone names into tzdata-legacy and
#   records ca-certificates as a package.
# - /etc/ssl/certs/ca-certificates.crt is the bundle of the base's Debian
#   ca-certificates package; upstream copies over it the bundle of Alpine's
#   ca-certificates package from an unpinned alpine:latest stage.
# - /etc/passwd and /etc/group are made as upstream (busybox addgroup/adduser
#   tempo, uid/gid 10001, in the distroless debug image of the same release);
#   their contents equal upstream's (checked below).
# - /var/tempo is owned by 10001:10001 with mode 0700, as upstream's
#   Dockerfile sets it; the directory in the published upstream image has mode
#   0755.
# - /usr/share/licenses/tempo/ is added (see LICENSE NOTES).
# - Config (ENV PATH and SSL_CERT_FILE, ENTRYPOINT ["/tempo"], no CMD,
#   USER 10001:10001, WORKDIR /, no EXPOSE or VOLUME) equals upstream; upstream
#   has no labels, the labels below are added.
#
# Build (linux/amd64 only; no local build context is sent):
#   docker build --platform linux/amd64 -t tempo-cve:3.1.1-oss-r1 - < tempo/Dockerfile
# Supplementary public scan (run outside this repository):
#   trivy image --scanners vuln --pkg-types os,library --ignorefile '' \
#     --ignore-unfixed=false --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
#     --exit-code 1 tempo-cve:3.1.1-oss-r1
# CI also checks the image config, --version as uid 10001 on a read-only root
# without network, and starts Tempo with a local-storage configuration written
# during the run until /ready answers.
# Not verified: ingesting and querying traces, object-storage backends (S3,
# GCS, Azure), the metrics generator, memberlist clustering and microservice
# targets, TLS, Tempo's upstream test suites against the raised modules, and
# linux/arm64.
#
# Baseline: upstream 3.1.1, platform manifest
#   sha256:24ded48437b982348fdb52d6353d6e0a6ea519e57b0517d6065d419112d4032c
#   (Trivy 0.76.2, DB 2026-11-29): 13 findings, all with a fixed version:
#   3 in Debian 12 tzdata 2026b-0+deb12u1 and 10 in /tempo: stdlib go1.27.3 (1),
#   go-jose/v4 v4.1.4 (3), x/net v0.60.0 (2), x/crypto v0.57.0 (1),
#   otel/sdk, otel/trace v1.45.0 and otel/sdk/log v0.21.0 (1 each).
#   3.1.1 is the newest release.
#
# UPKEEP (a new upstream tag, a new Go or base release, or a new finding)
# 1. Upstream: find the newest release on https://github.com/grafana/tempo/releases
#    and scan docker.io/grafana/tempo:<version> as is (command above, on the
#    upstream tag). If it scans 0, the recipe is not needed: retire it (see
#    README, Upkeep).
# 2. Otherwise set the tag, commit (GitHub git/ref/tags API) and VERSION test,
#    the Revision ldflag (first 9 characters of the commit) and the version
#    tests here and in the CI step. Compare cmd/tempo/Dockerfile and the
#    Makefile (LD_FLAGS, GO_ENV) of the tag with the stages below.
# 3. Use the newest Go release (https://go.dev/dl/) for the golang image and the
#    newest digests of the distroless static-debian13 and static-debian13:debug
#    images (oras manifest fetch --descriptor <ref>); update the debug image
#    in the CI step too.
# 4. Start "go get" from the modules the scan of the new build names, at the
#    lowest release with the fix. Build: the go.mod check prints the real
#    change; confirm it, copy it into the expected list below and into CHANGES
#    above, and update the build-info checks. Drop raises that upstream has
#    already made.
# 5. Update every version in this header, Baseline included, set image.version
#    (new upstream: <version>-oss-r1; same upstream: raise rN), rebuild from an
#    empty context, scan, and open a pull request: CI runs the same build,
#    checks and scan without publishing.

FROM public.ecr.aws/docker/library/golang:1.27.4-trixie@sha256:430985542100b871e108ccc00e8dcc5eef08ca14ee5825e98ebf563d8ffec4ee AS build
ARG TARGETARCH
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v2 LC_ALL=C
RUN <<'SH'
set -eu
test "$TARGETARCH" = amd64
test "$(go env GOVERSION)" = go1.27.4
git clone --quiet --depth 1 --branch v3.1.1 https://github.com/grafana/tempo /src
cd /src
test "$(git rev-parse HEAD)" = 9db7df79d2af105a90d96484e6403e1fda0d011e
test "$(git rev-parse --short=9 HEAD)" = 9db7df79d
test "$(cat VERSION)" = 3.1.1
# "path version" of every requirement, and every other non-empty go.mod line.
modules() {
  awk '/^require \($/ { r = 1; next } r && /^\)$/ { r = 0; next }
       r && NF { print $1 " " $2; next } /^require [^(]/ { print $2 " " $3 }' go.mod | sort
}
others() { awk '/^require \($/ { r = 1; next } r && /^\)$/ { r = 0; next } !r && NF && !/^require /' go.mod; }
modules > /tmp/mod-before
others > /tmp/modfile-before

go get \
  github.com/go-jose/go-jose/v4@v4.1.6 \
  golang.org/x/net@v0.62.0 \
  golang.org/x/crypto@v0.59.0 \
  go.opentelemetry.io/otel/sdk@v1.47.0 \
  go.opentelemetry.io/otel/trace@v1.47.0 \
  go.opentelemetry.io/otel/sdk/log@v1.47.0
go mod tidy
go mod vendor

# Exactly these requirements change; go directive and replaces stay.
modules > /tmp/mod-after
{ comm -23 /tmp/mod-before /tmp/mod-after | sed 's/^/- /'
  comm -13 /tmp/mod-before /tmp/mod-after | sed 's/^/+ /'; } > /tmp/mod-diff
cat > /tmp/mod-expected <<'EOF'
- github.com/go-jose/go-jose/v4 v4.1.4
- github.com/stretchr/testify v1.11.1
- go.opentelemetry.io/otel v1.45.0
- go.opentelemetry.io/otel/log v0.21.0
- go.opentelemetry.io/otel/metric v1.45.0
- go.opentelemetry.io/otel/sdk v1.45.0
- go.opentelemetry.io/otel/sdk/log v0.21.0
- go.opentelemetry.io/otel/sdk/metric v1.45.0
- go.opentelemetry.io/otel/trace v1.45.0
- golang.org/x/crypto v0.57.0
- golang.org/x/mod v0.41.0
- golang.org/x/net v0.60.0
- golang.org/x/sync v0.23.0
- golang.org/x/sys v0.48.0
- golang.org/x/term v0.46.0
- golang.org/x/text v0.42.0
- golang.org/x/tools v0.49.0
+ github.com/go-jose/go-jose/v4 v4.1.6
+ github.com/stretchr/testify v1.12.1
+ go.opentelemetry.io/otel v1.47.0
+ go.opentelemetry.io/otel/log v1.47.0
+ go.opentelemetry.io/otel/metric v1.47.0
+ go.opentelemetry.io/otel/sdk v1.47.0
+ go.opentelemetry.io/otel/sdk/log v1.47.0
+ go.opentelemetry.io/otel/sdk/metric v1.47.0
+ go.opentelemetry.io/otel/trace v1.47.0
+ golang.org/x/crypto v0.59.0
+ golang.org/x/mod v0.42.0
+ golang.org/x/net v0.62.0
+ golang.org/x/sync v0.25.0
+ golang.org/x/sys v0.50.0
+ golang.org/x/term v0.48.0
+ golang.org/x/text v0.44.0
+ golang.org/x/tools v0.52.0
EOF
diff /tmp/mod-expected /tmp/mod-diff
others | diff /tmp/modfile-before -
# No file outside go.mod, go.sum and vendor/ changed.
test -z "$(git status --porcelain --untracked-files=all | cut -c4- | grep -v -e '^go\.mod$' -e '^go\.sum$' -e '^vendor/')"

# Upstream "make exe" for amd64 (Makefile: GO_ENV, GO_OPT, LD_FLAGS).
go build -mod vendor \
  -ldflags "-X main.Branch=HEAD -X main.Revision=$(git rev-parse --short=9 HEAD) -X main.Version=v$(cat VERSION) -w" \
  -o /out/tempo ./cmd/tempo
/out/tempo --version | tee /tmp/version
head -1 /tmp/version | grep -qx 'tempo, version v3.1.1 (branch: HEAD, revision: 9db7df79d)'
grep -qE '^ +go version: +go1\.27\.4$' /tmp/version
go version -m /out/tempo > /tmp/buildinfo
for dep in 'github.com/go-jose/go-jose/v4 v4.1.6' 'golang.org/x/net v0.62.0' 'golang.org/x/crypto v0.59.0' \
           'go.opentelemetry.io/otel v1.47.0' 'go.opentelemetry.io/otel/sdk v1.47.0' 'go.opentelemetry.io/otel/trace v1.47.0' \
           'go.opentelemetry.io/otel/sdk/log v1.47.0'; do
  awk '$1 == "dep" { print $2 " " $3 }' /tmp/buildinfo | grep -qxF "$dep"
done
grep -qE '^\s+build\s+vcs\.revision=9db7df79d2af105a90d96484e6403e1fda0d011e$' /tmp/buildinfo
grep -qE '^\s+build\s+GOAMD64=v2$' /tmp/buildinfo

mkdir -p /out/licenses
cp LICENSE LICENSING.md go.mod go.sum /out/licenses/
cp pkg/tempopb/LICENSE_APACHE2 /out/licenses/LICENSE_APACHE2
cat > /out/licenses/SOURCE <<'EOF'
/tempo in this image is Grafana Tempo 3.1.1 rebuilt from source; it is not
the upstream release binary.

Source: https://github.com/grafana/tempo, tag v3.1.1,
commit 9db7df79d2af105a90d96484e6403e1fda0d011e. No program source file is
changed. The binary is built with Go 1.27.4 after raising dependency versions
with go get, go mod tidy and go mod vendor; go.mod and go.sum in this
directory are the module files it was built with. The upstream tag with these
two files and the public Go module proxy give the complete source of /tempo;
whoever redistributes this image stays responsible for that source remaining
available.
Modified November 2026 (recipe version 3.1.1-oss-r1; the image label
org.opencontainers.image.revision names the recipe commit).
The Go modules compiled into /tempo keep their own licenses; their versions
are in go.mod and go.sum here and their sources are on proxy.golang.org.

Build recipe: https://github.com/ppippi-dev/docker-images-for-cve (tempo/Dockerfile).
License: AGPL-3.0-only (LICENSE); pkg/tempopb is Apache-2.0 (LICENSE_APACHE2),
see LICENSING.md.
EOF
chmod 0755 /out/licenses
chmod 0644 /out/licenses/*
SH

# Same busybox steps as upstream's tempo-setup stage, in the debug image of
# the final base.
FROM gcr.io/distroless/static-debian13:debug@sha256:a97e59debfbb00f104068c1de7d9c6d4163abc117d437d97797ba31b14e9ce9f AS setup
SHELL ["/busybox/sh", "-c"]
RUN <<'SH'
set -eu
/busybox/addgroup -g 10001 -S tempo
/busybox/adduser -u 10001 -S tempo -G tempo
/busybox/mkdir -p /stage/var/tempo
/busybox/chown 10001:10001 /stage/var/tempo
/busybox/chmod 0700 /stage/var/tempo
cat > /tmp/passwd <<'EOF'
root:x:0:0:root:/root:/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin
nonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin
tempo:x:10001:10001:Linux User,,,:/home/tempo:/bin/false
EOF
cat > /tmp/group <<'EOF'
root:x:0:
nobody:x:65534:
tty:x:5:
staff:x:50:
nonroot:x:65532:
tempo:x:10001:tempo
EOF
diff /tmp/passwd /etc/passwd
diff /tmp/group /etc/group
SH

FROM gcr.io/distroless/static-debian13@sha256:4c2cd1dee442c9a99924a378c7c126fac8fef14771579ef567c3f2bdd7a5122a
COPY --from=build /out/tempo /tempo
COPY --from=build /out/licenses/ /usr/share/licenses/tempo/
COPY --from=setup /etc/passwd /etc/passwd
COPY --from=setup /etc/group /etc/group
# The directory is copied as an entry of its parent so that every builder keeps its owner and mode.
COPY --from=setup /stage/var/ /var/
LABEL org.opencontainers.image.source="https://github.com/ppippi-dev/docker-images-for-cve" \
      org.opencontainers.image.version="3.1.1-oss-r1" \
      org.opencontainers.image.base.name="gcr.io/distroless/static-debian13" \
      org.opencontainers.image.base.digest="sha256:4c2cd1dee442c9a99924a378c7c126fac8fef14771579ef567c3f2bdd7a5122a" \
      org.opencontainers.image.description="Grafana Tempo 3.1.1 (AGPL-3.0) rebuilt from the v3.1.1 tag with Go 1.27.4 and raised Go module versions on distroless static-debian13; not the upstream release binary; requires a fresh vulnerability scan before use"
USER 10001:10001
ENTRYPOINT ["/tempo"]
