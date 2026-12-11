# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# LICENSE NOTES
# Rebuild of the kube-rbac-proxy image quay.io/brancz/kube-rbac-proxy:v0.23.1
# (linux/amd64). /usr/local/bin/kube-rbac-proxy is built here from the public
# v0.23.1 tag of https://github.com/brancz/kube-rbac-proxy (commit
# 0766d1dbaf0c2c777887b4ccc3ecaef06e8938b3, checked below) with Go 1.27.5 and
# the raised Go module versions listed under CHANGES. No program source file is
# edited; only go.mod and go.sum change. It is not the upstream release binary.
# The image contains components under several licenses:
# - kube-rbac-proxy is Apache-2.0. The upstream image ships no license file; the
#   LICENSE of the tag is added under /usr/share/licenses/kube-rbac-proxy.
#   The tag has no NOTICE file.
# - The binary is a static Go binary that includes the Go standard library
#   (BSD-3-Clause) and third-party Go modules under their own licenses, e.g.
#   Apache-2.0 (k8s.io, go.opentelemetry.io, google.golang.org/grpc),
#   BSD-3-Clause (golang.org/x, google.golang.org/protobuf) and MIT. As in the
#   upstream image, their license texts are not in the image.
# - The base is distroless static (Debian 13): base-files, ca-certificates,
#   media-types, netbase, tzdata and tzdata-legacy, each with its Debian
#   copyright file under /usr/share/doc/<package>/copyright: GPL-2 for
#   base-files and netbase (files that are their own source), MPL-2.0 for the
#   Mozilla CA data, public domain for tzdata, a permissive notice for
#   media-types. They come unchanged from the distroless base; the Debian source
#   packages of the versions in /var/lib/dpkg/status.d are at
#   https://snapshot.debian.org/.
# A successful CVE scan or functional test does not establish license clearance.
#
# PUBLIC REPOSITORY RULES
# - Track README.md, <open-source-name>/Dockerfile and reviewed build workflows only.
#   Never commit organization data, configuration,
#   hostnames, credentials, certificates, logs, scan reports, SBOMs or image TARs.
# - Use public upstream artifacts only; pin images by digest, source by tag and
#   full commit, and Go modules by exact version (the module check below
#   enforces it). Record each dependency change here for review.
# - Change open source at Dockerfile level only (base image, toolchain,
#   dependency versions); never patch upstream code files.
# - No local COPY/ADD, host-directory build mounts, private package indexes or
#   secret-valued ARG/ENV. Build from stdin with an empty context (command below).
# - Keep test files, reports and exported images outside this repository;
#   functional checks live in .github/workflows/build-images.yml. Never use
#   CVE ignores, severity filtering or --ignore-unfixed to claim a clean image.
# - Re-scan every candidate with a fresh vulnerability DB and retain all findings.
#   No runtime/compiler exceptions: every component must satisfy CVSS v3 = 0.
#   Any v3 score > 0, unknown/malformed assessment, or scanner error blocks.
# - Preserve upstream license notices; an image contains multiple licenses.
# - image.version is <upstream>-<variant>-rN (0.23.1-oss-r2). Main
#   publishes each image.version once as v<image.version>; a published version
#   tag is never re-pointed. Raise rN (-r2 -> -r3) to publish a rebuild of the
#   same upstream image; start again at -r1 for a new upstream tag.
#
# SCAN SCOPE
# Trivy inventories the Debian packages of the distroless base (from
# /var/lib/dpkg/status.d) and the Go modules and Go version recorded in
# /usr/local/bin/kube-rbac-proxy. It matches modules by version, not by the
# packages compiled in. Follow the kube-rbac-proxy releases
# (https://github.com/brancz/kube-rbac-proxy/releases) and the Go security
# announcements, and move to the newest upstream tag when it carries the fixes.
#
# CHANGES AGAINST THE UPSTREAM IMAGE, and nothing else
# - /usr/local/bin/kube-rbac-proxy is rebuilt from the v0.23.1 tag with Go
#   1.27.5 (upstream: Go 1.27.3) and the same build flags as the upstream
#   Makefile (CGO_ENABLED=0, -s -w, the same version stamps), so --version
#   reports v0.23.1. go.mod requirements raised (from -> to):
#     golang.org/x/net                v0.61.0 -> v0.64.0
#     go.opentelemetry.io/otel/sdk    v1.45.0 -> v1.47.0
#     go.opentelemetry.io/otel/trace  v1.45.0 -> v1.47.0
#   and, forced by the module graph:
#     go.opentelemetry.io/otel        v1.45.0 -> v1.47.0
#     go.opentelemetry.io/otel/metric v1.45.0 -> v1.47.0
#     go.opentelemetry.io/otel/log    (none)  -> v1.47.0
#     golang.org/x/crypto             v0.58.0 -> v0.60.0
#     go.yaml.in/yaml/v3              v3.0.4  -> v3.0.5
#     golang.org/x/sync               v0.24.0 -> v0.25.0
#     golang.org/x/sys                v0.49.0 -> v0.50.0
#     golang.org/x/term               v0.47.0 -> v0.48.0
#     golang.org/x/text               v0.43.0 -> v0.44.0
#   The go directive and every other requirement are unchanged; there is no
#   replace directive. Because go.mod and go.sum differ from the tag, the build
#   info records vcs.modified=true and the main module as v0.23.1+dirty
#   (upstream: v0.23.1); vcs.revision is the tag commit.
# - Base: a newer release of the same distroless static Debian 13 nonroot image
#   (base-files 13.8+deb13u7 -> 13.8+deb13u8, tzdata and tzdata-legacy
#   2026e-0+deb13u1 -> 2026f-0+deb13u1; ca-certificates, media-types and netbase
#   unchanged).
# - /usr/share/licenses/kube-rbac-proxy/LICENSE is added (see LICENSE NOTES).
# - Config (ENV, ENTRYPOINT, USER 65532:65532, WORKDIR /home/nonroot, EXPOSE
#   8080) equals upstream; the labels below are added (upstream has none).
# The build fails unless the source is the tag commit, only go.mod and go.sum
# change, the go.mod requirements change exactly as listed and the binary
# reports v0.23.1 built with go1.27.5.
#
# Build (linux/amd64 only; no local build context is sent):
#   docker build --platform linux/amd64 -t kube-rbac-proxy-cve:0.23.1-oss-r2 - < kube-rbac-proxy/Dockerfile
# Supplementary public scan (run outside this repository):
#   trivy image --scanners vuln --pkg-types os,library --ignorefile '' --ignore-unfixed=false \
#     --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL --exit-code 1 \
#     kube-rbac-proxy-cve:0.23.1-oss-r2
# CI also checks the version and help output as uid 65532 on a read-only root
# and starts the proxy without a cluster (a kubeconfig pointing to a closed
# local port): HTTP on 8080, HTTPS with a self-signed certificate and /healthz
# on the proxy endpoints port, 401 for requests without or with an unverifiable
# token, and an ignored path passed to the (absent) upstream.
# Not verified: authentication and authorization against a Kubernetes API
# (TokenReview, SubjectAccessReview), OIDC, client certificates, proxying to a
# live upstream, the upstream unit and e2e tests, and other architectures.
#
# Baseline: upstream v0.23.1, platform manifest
#   sha256:bb7c6fbfbb00cc2892e97fd102b8f01eb19eef09ce216385a7cf68ea7a9e7fac
#   (Trivy 0.76.2, DB 2026-12-10): 14 findings, all in the Go binary and all
#   with a fixed version: 4 in golang.org/x/net v0.61.0 (2 fixed in 0.62.0, 2
#   in 0.64.0), 1 each in go.opentelemetry.io/otel/sdk and otel/trace v1.45.0
#   (fixed in 1.47.0), 1 in golang.org/x/crypto v0.58.0 (fixed in
#   0.58.1-0.20261009181718-2f1f834330b2; v0.59.0 is the first release after
#   it) and 7 in stdlib 1.27.3 (1 fixed in 1.27.4, 6 in 1.27.5). The Debian
#   packages have none. v0.23.1 is the newest release.
#
# UPKEEP (a new upstream tag, a new Go or base release, or a new finding)
# 1. Upstream: find the newest release tag of brancz/kube-rbac-proxy and the
#    index digest of quay.io/brancz/kube-rbac-proxy:<tag> with docker buildx
#    imagetools inspect. Scan it as is (command above, on the upstream tag). If
#    it scans 0, the recipe is not needed: retire it (see README, Upkeep).
# 2. Otherwise resolve the tag to its commit (git ls-remote, the ^{} line) and
#    update the clone, the commit check, the VERSION test and the version
#    stamps. Compare the ldflags with the Makefile of the tag and with
#    "go version -m" of the upstream binary.
# 3. Set the golang image to the newest Go patch release the scan needs and the
#    distroless static-debian13:nonroot index digest to the newest, and update
#    the go version test.
# 4. Put each module the scan names into "go get" at the lowest fixed release
#    and build. The module check prints the real go.mod change; confirm each
#    raised version, then copy the list into the expected list below and into
#    CHANGES above. Drop raises that the new tag already carries.
# 5. Set image.version (new upstream: <version>-oss-r1; same upstream: raise
#    rN), rebuild from an empty context, scan, and open a pull request: CI runs
#    the same build, checks and scan without publishing.

FROM public.ecr.aws/docker/library/golang:1.27.5@sha256:136941523eae697a27517a6ecc060bdb3638096779dc6159a0760eb4f784a0cd AS build
ARG TARGETARCH
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64
RUN <<'SH'
set -eu
test "$TARGETARCH" = amd64
test "$(go env GOVERSION)" = go1.27.5
git clone --quiet --depth 1 --branch v0.23.1 https://github.com/brancz/kube-rbac-proxy /src
cd /src
test "$(git rev-parse HEAD)" = 0766d1dbaf0c2c777887b4ccc3ecaef06e8938b3
test "$(cat VERSION)" = v0.23.1
test ! -e vendor
# "path version" of every require line of go.mod.
requires() {
  awk '/^require \($/ { r = 1; next } r && /^\)$/ { r = 0 } r && $1 != "//" { print $1, $2 } /^require [^(]/ { print $2, $3 }' go.mod | sort
}
requires > /tmp/require-before
grep -E '^(go|toolchain|replace) ' go.mod > /tmp/directives-before || true

go get \
  golang.org/x/net@v0.64.0 \
  go.opentelemetry.io/otel/sdk@v1.47.0 \
  go.opentelemetry.io/otel/trace@v1.47.0
go mod tidy

# Only go.mod and go.sum change, and the requirements change exactly as listed.
test "$(git status --porcelain)" = "$(printf ' M go.mod\n M go.sum')"
grep -E '^(go|toolchain|replace) ' go.mod | diff /tmp/directives-before -
requires > /tmp/require-after
{ comm -23 /tmp/require-before /tmp/require-after | sed 's/^/- /'
  comm -13 /tmp/require-before /tmp/require-after | sed 's/^/+ /'; } > /tmp/require-diff
cat > /tmp/require-expected <<'EOF'
- go.opentelemetry.io/otel v1.45.0
- go.opentelemetry.io/otel/metric v1.45.0
- go.opentelemetry.io/otel/sdk v1.45.0
- go.opentelemetry.io/otel/trace v1.45.0
- go.yaml.in/yaml/v3 v3.0.4
- golang.org/x/crypto v0.58.0
- golang.org/x/net v0.61.0
- golang.org/x/sync v0.24.0
- golang.org/x/sys v0.49.0
- golang.org/x/term v0.47.0
- golang.org/x/text v0.43.0
+ go.opentelemetry.io/otel v1.47.0
+ go.opentelemetry.io/otel/log v1.47.0
+ go.opentelemetry.io/otel/metric v1.47.0
+ go.opentelemetry.io/otel/sdk v1.47.0
+ go.opentelemetry.io/otel/trace v1.47.0
+ go.yaml.in/yaml/v3 v3.0.5
+ golang.org/x/crypto v0.60.0
+ golang.org/x/net v0.64.0
+ golang.org/x/sync v0.25.0
+ golang.org/x/sys v0.50.0
+ golang.org/x/term v0.48.0
+ golang.org/x/text v0.44.0
EOF
diff /tmp/require-expected /tmp/require-diff

# The upstream Makefile target for linux/amd64 with VERSION=v0.23.1 (as its
# release script sets it), GOLDFLAGS and DBG unset.
go build --installsuffix cgo -gcflags="" \
  -ldflags=" -s -w -X k8s.io/component-base/version.gitVersion=v0.23.1 -X k8s.io/component-base/version.gitCommit=$(git rev-parse HEAD) -X k8s.io/component-base/version/verflag.programName=kube-rbac-proxy" \
  -o /out/kube-rbac-proxy github.com/brancz/kube-rbac-proxy/cmd/kube-rbac-proxy
test "$(/out/kube-rbac-proxy --version)" = "kube-rbac-proxy v0.23.1"
test "$(go version /out/kube-rbac-proxy)" = "/out/kube-rbac-proxy: go1.27.5"
go version -m /out/kube-rbac-proxy | grep -E '^\s(mod|build)\s'
rm -rf /tmp/require-* /tmp/directives-before
SH

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build --chmod=0755 /out/kube-rbac-proxy /usr/local/bin/kube-rbac-proxy
COPY --from=build --chmod=0644 /src/LICENSE /usr/share/licenses/kube-rbac-proxy/LICENSE
LABEL org.opencontainers.image.source="https://github.com/ppippi-dev/docker-images-for-cve" \
      org.opencontainers.image.version="0.23.1-oss-r2" \
      org.opencontainers.image.base.name="gcr.io/distroless/static-debian13:nonroot" \
      org.opencontainers.image.base.digest="sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5" \
      org.opencontainers.image.description="kube-rbac-proxy v0.23.1 rebuilt from the upstream tag with Go 1.27.5 and raised Go module versions on distroless static; requires a fresh vulnerability scan before use"
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/kube-rbac-proxy"]
