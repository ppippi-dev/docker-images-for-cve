# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# LICENSE NOTES
# Rebuild of HashiCorp Vault Secrets Operator 1.6.2 (linux/amd64) from the
# public v1.6.2 tag (commit ade4f948881d5d14822f56b44e2de0d6ea8217a6) with Go
# 1.27.4 and raised Go module versions (see CHANGES). Program source files are
# not edited; go.mod and go.sum are. The binary is this rebuild, not the
# upstream release binary, and it is not provided or supported by HashiCorp.
# - Vault Secrets Operator is under the Business Source License 1.1
#   (BUSL-1.1), a source-available license, not an OSI open-source license.
#   Licensor: International Business Machines Corporation (IBM). Licensed
#   Work: Vault Secrets Operator 0.2.0 or later.
#   - Permits: anyone may copy, modify, create derivative works of,
#     redistribute and make non-production use of the Licensed Work; the
#     grant includes the right to modify and to redistribute.
#   - Additional Use Grant: production use is also permitted, unless it
#     offers the Licensed Work to third parties on a hosted or embedded basis
#     in order to compete with IBM's paid versions. A competitive offering is
#     a product offered to third parties on a paid basis (including paid
#     support) that significantly overlaps with the paid versions; products
#     not provided on a paid basis, and hosting or use for internal purposes
#     within an organization (including its affiliates under common control),
#     are not competitive offerings. The licensor's FAQ
#     (https://www.hashicorp.com/license-faq) is named as binding
#     interpretive guidance.
#   - Forbids: production use outside that grant without a commercial license
#     from the licensor; any use in violation of the license terminates the
#     rights under it for this and all other versions. It grants no right in
#     the licensor's trademarks or logos. The work is provided as is, without
#     warranty.
#   - Change Date: four years after the first public distribution of a
#     version; v1.6.2 was published on 2026-10-21, so 2030-10-21. Change
#     License: MPL 2.0. From that date this version is also available under
#     MPL 2.0 and the BUSL-1.1 grant above ends for it.
#   - A redistributor must display the license conspicuously on each original
#     or modified copy, keep every copy and derivative under the same license,
#     and pass it on unchanged: a recipient's use of this image is governed by
#     BUSL-1.1, including the production-use limit above.
#   To that end: the unmodified LICENSE of the tag
#   (checked by SHA-256 in the build) is at
#   /usr/share/licenses/vault-secrets-operator/LICENSE and, as in the upstream
#   image, at /licenses/copyright.txt and
#   /usr/share/doc/vault-secrets-operator/LICENSE.txt; the licenses label is
#   BUSL-1.1; the description label names the tag, the commit and that the
#   binary is a rebuild with raised dependencies; the binary's build info
#   records the commit (vcs.revision) and the changed go.mod and go.sum
#   (vcs.modified=true).
# - /vault-secrets-operator is a static Go binary that includes 120
#   third-party Go modules under their own licenses, e.g. Apache-2.0 (k8s.io,
#   go.opentelemetry.io, go-jose), BSD-3-Clause (golang.org/x,
#   google.golang.org), MIT (go.uber.org/zap, hashicorp/go-hclog) and MPL-2.0
#   (several github.com/hashicorp modules, e.g. vault/api, go-retryablehttp,
#   golang-lru). Each MPL-2.0 module's source is public at the exact version
#   recorded in the build info (go version -m /vault-secrets-operator) and on
#   the Go module proxy. As in the upstream image, these license texts are not
#   in the image.
# - The CRD manifests under /scripts/crds come from chart/crds of the same tag
#   (BUSL-1.1).
# - The distroless static Debian 13 base contains base-files, ca-certificates,
#   media-types, netbase, tzdata and tzdata-legacy under their own licenses
#   (GPL-2.0-or-later, MPL-2.0, public domain and others); their copyright
#   files are kept under /usr/share/doc.
# A successful CVE scan or functional test does not establish license clearance.
#
# PUBLIC REPOSITORY RULES
# - Track README.md, <open-source-name>/Dockerfile and reviewed build workflows only.
#   Never commit organization data, configuration,
#   hostnames, credentials, certificates, logs, scan reports, SBOMs or image TARs.
# - Use public upstream artifacts only; pin images by digest, source by tag and
#   full commit (checked below) and Go modules by exact version (the module
#   check below enforces it). Record each dependency change here for review.
# - Change upstream code at Dockerfile level only (base image, toolchain, raised
#   dependency versions in go.mod/go.sum); never patch upstream program source.
# - No local COPY/ADD, host-directory build mounts, private package indexes or
#   secret-valued ARG/ENV. Build from stdin with an empty context (command below).
# - Keep test files, reports and exported images outside this repository;
#   functional checks live in .github/workflows/build-images.yml. Never use
#   CVE ignores, severity filtering or --ignore-unfixed to claim a clean image.
# - Re-scan every candidate with a fresh vulnerability DB and retain all findings.
#   No runtime/compiler exceptions: every component must satisfy CVSS v3 = 0.
#   Any v3 score > 0, unknown/malformed assessment, or scanner error blocks.
# - Preserve upstream license notices; an image contains multiple licenses.
# - image.version is <upstream>-<variant>-rN (1.6.2-oss-r1). Main
#   publishes each image.version once as v<image.version>; a published version
#   tag is never re-pointed. Raise rN (-r1 -> -r2) to publish a rebuild of the
#   same upstream release; start again at -r1 for a new upstream tag.
#
# SCAN SCOPE
# Trivy inventories the Debian packages of the distroless base (dpkg status
# files) and the Go standard library and modules recorded in the build info of
# /vault-secrets-operator. It does not see code that is not a Go module (the
# CRD manifests) and it reports a Go module by version, not by whether the
# vulnerable package is compiled in. Follow the Vault Secrets Operator releases
# (https://github.com/hashicorp/vault-secrets-operator/releases) and HashiCorp
# security bulletins, and move to the newest upstream tag when they list a fix.
#
# CHANGES AGAINST THE UPSTREAM IMAGE, and nothing else
# - Base: gcr.io/distroless/static-debian13:nonroot of a newer date (Debian
#   13.8) in place of the upstream's distroless static nonroot (Debian 13.7):
#   base-files 13.8+deb13u7 -> 13.8+deb13u8, ca-certificates 20250419 ->
#   20250419+deb13u1, tzdata and tzdata-legacy 2026c-0+deb13u1 -> 2026f;
#   media-types and netbase are unchanged. /usr/lib/os-release is mode 0644
#   in the newer base (0555 upstream); every other path, type, mode and owner
#   equals upstream.
# - /vault-secrets-operator is rebuilt from the v1.6.2 tag with upstream's own
#   build (make ci-build, VERSION=1.6.2, CGO_ENABLED=0, upstream ldflags) and
#   Go 1.27.4 in place of 1.27.3. Go modules raised (go get, then go mod tidy;
#   upstream does not vendor), for the scan:
#     github.com/go-jose/go-jose/v4 v4.1.4 -> v4.1.6
#     go.opentelemetry.io/otel/trace v1.45.0 -> v1.47.0
#     golang.org/x/crypto v0.58.0 -> v0.59.0
#     golang.org/x/net v0.61.0 -> v0.62.0
#   and forced by the module graph:
#     go.opentelemetry.io/otel v1.45.0 -> v1.47.0
#     go.opentelemetry.io/otel/metric v1.45.0 -> v1.47.0
#     go.opentelemetry.io/otel/log (not in the graph before) -> v1.47.0
#     golang.org/x/sync v0.24.0 -> v0.25.0
#     golang.org/x/sys v0.49.0 -> v0.50.0
#     golang.org/x/telemetry v0.0.0-20260924152758-ed294f943157 ->
#       v0.0.0-20261009151841-97e8ea77aa2a
#     golang.org/x/term v0.47.0 -> v0.48.0
#     golang.org/x/text v0.43.0 -> v0.44.0
#     golang.org/x/tools v0.51.0 -> v0.52.0
#   The go directive stays go 1.27.3. --version reports GitVersion 1.6.2 and
#   the tag's commit as upstream, with GitTreeState dirty (go.mod and go.sum
#   differ from the tag), GoVersion go1.27.4 and the BuildDate of this build;
#   the build info records the main module as v1.6.2+dirty and vcs.modified
#   true. go.opentelemetry.io/otel/log is now linked into the binary (120
#   modules; upstream 119); x/telemetry and x/tools are not linked.
# - /scripts (chart/crds of the tag and the upgrade-crds link to the binary),
#   /licenses/copyright.txt and /usr/share/doc/vault-secrets-operator/LICENSE.txt
#   are as upstream; /usr/share/licenses/vault-secrets-operator/LICENSE is added.
# - Config (ENTRYPOINT, USER 65532:65532, WORKDIR /, ENV PATH, SSL_CERT_FILE and
#   BIN_NAME) equals upstream. The upstream labels (name, vendor, maintainer,
#   version, release, revision, summary, description) are replaced by the
#   labels below; the licenses label stays BUSL-1.1.
# The build fails unless the tag resolves to the commit above, LICENSE has the
# checksum below, exactly these module versions change, only go.mod and go.sum
# differ from the tag and the binary reports version 1.6.2.
#
# Build (linux/amd64 only; no local build context is sent):
#   docker build --platform linux/amd64 -t vault-secrets-operator-cve:1.6.2-oss-r1 - < vault-secrets-operator/Dockerfile
# Supplementary public scan (run outside this repository):
#   trivy image --scanners vuln --pkg-types os,library --ignorefile '' \
#     --ignore-unfixed=false --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
#     --exit-code 1 vault-secrets-operator-cve:1.6.2-oss-r1
# CI also checks the image config, runs --version and -help as uid 65532 on a
# read-only root with no network, checks the license files and CRD manifests,
# and runs the upgrade-crds link, which must fail on the missing Kubernetes
# configuration. The manager itself needs a Kubernetes API to start.
# Not verified: the manager against a Kubernetes API and Vault (reconciling
# VaultConnection, VaultAuth and secret resources, leader election, metrics and
# health endpoints, client cache persistence), the CRD upgrade against a
# cluster, upstream test suites, and linux/arm64, s390x and ppc64le.
#
# Baseline: upstream public.ecr.aws/hashicorp/vault-secrets-operator:1.6.2,
#   platform manifest
#   sha256:0e53c94cd2571a535d9aa36657f807c2f683ae9271e58cad203e1dc4318b7f54
#   (Trivy 0.76.2, DB 2026-11-29): 9 findings, all with a fixed version: 1 in
#   the Debian package ca-certificates 20250419 (fixed in 20250419+deb13u1) and
#   8 in /vault-secrets-operator: go-jose/v4 v4.1.4 (3, fixed in 4.1.5 and
#   4.1.6), golang.org/x/net v0.61.0 (2, fixed in 0.62.0), golang.org/x/crypto
#   v0.58.0 (1, fixed in a pseudo-version after 0.58.0; v0.59.0 is the first
#   tag), go.opentelemetry.io/otel/trace v1.45.0 (1, fixed in 1.47.0) and the
#   Go 1.27.3 standard library (1, fixed in 1.27.4). 1.6.2 is the newest release.
#
# UPKEEP (a new upstream tag, a new distroless or Go release, or a new finding)
# 1. Upstream: find the newest release and its image index digest with
#    docker buildx imagetools inspect public.ecr.aws/hashicorp/vault-secrets-operator:<version>.
#    Scan it as is (command above, on the upstream tag). If it scans 0, the
#    recipe is not needed: retire it (see README, Upkeep). Read the LICENSE of
#    the new tag again (parameters, Change Date) before going on.
# 2. Otherwise resolve the v<version> tag to its commit with
#    git ls-remote https://github.com/hashicorp/vault-secrets-operator refs/tags/v<version>
#    and update the tag, commit, VERSION, the version test and the LICENSE
#    checksum below. Read .go-version, the Makefile target ci-build,
#    scripts/ldflags-version.sh and the Dockerfile target release-default of
#    the tag, and follow any change to the build or to the image contents.
# 3. Set the golang image to the newest patch release of the Go line in
#    go.mod and the distroless base to the current static-debian13:nonroot
#    index digest (oras manifest fetch --descriptor <ref> | jq -r .digest).
# 4. Build with an empty "go get" list and the module check reduced to
#    nothing, scan, and put the fixed version of every Go module the scan
#    names into "go get" (the first tagged release at or above it). Build
#    again: the module check prints the real change; copy it into the
#    expected list below and into CHANGES above.
# 5. Update every version in this header too, Baseline included. Set
#    image.version (new upstream: <version>-oss-r1; same upstream: raise rN),
#    rebuild from an empty context, scan, and open a pull request: CI runs the
#    same build, checks and scan without publishing.

FROM public.ecr.aws/docker/library/golang:1.27.4@sha256:5f1b98fa02fe396ebce2a0227a0e08309e11792915b9dd2e1f71053d7e7e6666 AS build
ARG TARGETARCH
ENV GOTOOLCHAIN=local \
    GOOS=linux \
    GOARCH=amd64 \
    VERSION=1.6.2
RUN <<'SH'
set -eu
test "$TARGETARCH" = amd64
test "$(go env GOVERSION)" = go1.27.4
git clone --quiet --depth 1 --branch v1.6.2 https://github.com/hashicorp/vault-secrets-operator /src
cd /src
test "$(git rev-parse HEAD)" = ade4f948881d5d14822f56b44e2de0d6ea8217a6
echo '4e31bc6b759a28b8dead7e149a39e576997056e954c4fbc7990a960c5ecdf4ea  LICENSE' | sha256sum -c -
test "$(cat .go-version)" = 1.27.3
test -z "$(git status --porcelain)"
go list -m all | sort > /tmp/mods-before

go get \
  github.com/go-jose/go-jose/v4@v4.1.6 \
  go.opentelemetry.io/otel/trace@v1.47.0 \
  golang.org/x/crypto@v0.59.0 \
  golang.org/x/net@v0.62.0
go mod tidy

# Only the intended module versions changed, and only go.mod and go.sum.
go list -m all | sort > /tmp/mods-after
{ comm -23 /tmp/mods-before /tmp/mods-after | sed 's/^/- /'
  comm -13 /tmp/mods-before /tmp/mods-after | sed 's/^/+ /'; } > /tmp/mods-diff
cat > /tmp/mods-expected <<'EOF'
- github.com/go-jose/go-jose/v4 v4.1.4
- go.opentelemetry.io/otel v1.45.0
- go.opentelemetry.io/otel/metric v1.45.0
- go.opentelemetry.io/otel/trace v1.45.0
- golang.org/x/crypto v0.58.0
- golang.org/x/net v0.61.0
- golang.org/x/sync v0.24.0
- golang.org/x/sys v0.49.0
- golang.org/x/telemetry v0.0.0-20260924152758-ed294f943157
- golang.org/x/term v0.47.0
- golang.org/x/text v0.43.0
- golang.org/x/tools v0.51.0
+ github.com/go-jose/go-jose/v4 v4.1.6
+ go.opentelemetry.io/otel v1.47.0
+ go.opentelemetry.io/otel/log v1.47.0
+ go.opentelemetry.io/otel/metric v1.47.0
+ go.opentelemetry.io/otel/trace v1.47.0
+ golang.org/x/crypto v0.59.0
+ golang.org/x/net v0.62.0
+ golang.org/x/sync v0.25.0
+ golang.org/x/sys v0.50.0
+ golang.org/x/telemetry v0.0.0-20261009151841-97e8ea77aa2a
+ golang.org/x/term v0.48.0
+ golang.org/x/text v0.44.0
+ golang.org/x/tools v0.52.0
EOF
diff /tmp/mods-expected /tmp/mods-diff
grep -qx 'go 1.27.3' go.mod
if grep -q '^toolchain' go.mod; then exit 1; fi
test "$(git status --porcelain | sort)" = "$(printf ' M go.mod\n M go.sum')"

# Upstream's release build: dist/linux/amd64/vault-secrets-operator and scripts/.
make ci-build BUILD_DIR=dist
out=dist/linux/amd64
"$out/vault-secrets-operator" --version > /tmp/version
grep -q 'GitVersion:"1.6.2", GitCommit:"ade4f948881d5d14822f56b44e2de0d6ea8217a6"' /tmp/version
grep -q 'GoVersion:"go1.27.4", Compiler:"gc", Platform:"linux/amd64"' /tmp/version
test "$(readlink "$out/scripts/upgrade-crds")" = ../vault-secrets-operator
( cd chart/crds && sha256sum * ) > /tmp/crds-src
( cd "$out/scripts/crds" && sha256sum * ) | diff /tmp/crds-src -
rm -f /tmp/mods-* /tmp/crds-src /tmp/version
SH

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /src/dist/linux/amd64/vault-secrets-operator /vault-secrets-operator
COPY --from=build /src/dist/linux/amd64/scripts /scripts
COPY --from=build /src/LICENSE /licenses/copyright.txt
COPY --from=build /src/LICENSE /usr/share/doc/vault-secrets-operator/LICENSE.txt
COPY --from=build /src/LICENSE /usr/share/licenses/vault-secrets-operator/LICENSE
ENV BIN_NAME=vault-secrets-operator
LABEL org.opencontainers.image.source="https://github.com/ppippi-dev/docker-images-for-cve" \
      org.opencontainers.image.version="1.6.2-oss-r1" \
      org.opencontainers.image.licenses="BUSL-1.1" \
      org.opencontainers.image.base.name="gcr.io/distroless/static-debian13:nonroot" \
      org.opencontainers.image.base.digest="sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5" \
      org.opencontainers.image.description="Vault Secrets Operator 1.6.2 rebuilt from tag v1.6.2 (commit ade4f948881d5d14822f56b44e2de0d6ea8217a6) with Go 1.27.4 and raised Go module versions on a newer distroless base; not the upstream release binary; BUSL-1.1; requires a fresh vulnerability scan before use"
WORKDIR /
USER 65532:65532
ENTRYPOINT ["/vault-secrets-operator"]
