# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# LICENSE NOTES
# Source rebuild of the AWS SigV4 Proxy image
# public.ecr.aws/aws-observability/aws-sigv4-proxy:1.13.1 (linux/amd64). The
# binary is built from the public v1.13.1 tag (commit 67b04a6) with a newer Go
# toolchain and one raised Go module (see CHANGES); no program source file is
# edited. It is not the upstream release binary. The image contains:
# - aws-sigv4-proxy, Apache-2.0. LICENSE, NOTICE and THIRD-PARTY of the tag are
#   added under /usr/share/licenses/aws-sigv4-proxy (the upstream image has no
#   license file).
# - Go modules compiled into the binary: github.com/aws/aws-sdk-go and
#   github.com/jmespath/go-jmespath (Apache-2.0), github.com/sirupsen/logrus,
#   gopkg.in/alecthomas/kingpin.v2 and github.com/alecthomas/units (MIT),
#   github.com/alecthomas/template, golang.org/x/sys and the Go standard library
#   (BSD-3-Clause). Their notices are summarised in THIRD-PARTY of the tag; as in
#   the upstream image, their full license texts are not in the image.
# - /etc/ssl/certs/ca-certificates.crt from the Alpine 3.24 package
#   ca-certificates-bundle 20261020-r0 (MPL-2.0 AND MIT; the bundle is Mozilla's
#   CA list under MPL-2.0; package source:
#   https://gitlab.alpinelinux.org/alpine/aports). MPL-2.0 is a file-level
#   copyleft: whoever redistributes the file must keep it under MPL-2.0, make
#   its Source Code Form available and tell recipients so. The file is shipped
#   unmodified and is itself in source (PEM text) form, and the MPL-2.0 text is
#   added as /usr/share/licenses/ca-certificates/MPL-2.0 (the upstream image
#   ships neither).
# A successful CVE scan or functional test does not establish license clearance.
#
# PUBLIC REPOSITORY RULES
# - Track README.md, <open-source-name>/Dockerfile and reviewed build workflows only.
#   Never commit organization data, configuration,
#   hostnames, credentials, certificates, logs, scan reports, SBOMs or image TARs.
# - Use public upstream artifacts only; pin images by digest, source by tag and
#   commit (checked below) and Go modules by exact version and go.sum hash.
#   Record each dependency change here for review.
# - Change open source at Dockerfile level only (base image, toolchain, raised
#   dependency versions); never patch upstream code files. The build fails if
#   anything but go.mod, go.sum and vendor/ differs from the tag.
# - No local COPY/ADD, host-directory build mounts, private package indexes or
#   secret-valued ARG/ENV. Build from stdin with an empty context (command below).
# - Keep test files, reports and exported images outside this repository;
#   functional checks live in .github/workflows/build-images.yml. Never use
#   CVE ignores, severity filtering or --ignore-unfixed to claim a clean image.
# - Re-scan every candidate with a fresh vulnerability DB and retain all findings.
#   No runtime/compiler exceptions: every component must satisfy CVSS v3 = 0.
#   Any v3 score > 0, unknown/malformed assessment, or scanner error blocks.
# - Preserve upstream license notices; an image contains multiple licenses.
# - image.version is <upstream>-<variant>-rN (1.13.1-oss-r2). Main
#   publishes each image.version once as v<image.version>; a published version
#   tag is never re-pointed. Raise rN (-r2 -> -r3) to publish a rebuild of the
#   same upstream release; start again at -r1 for a new upstream tag.
#
# SCAN SCOPE
# The image is FROM scratch, as upstream: it has no OS package database, so
# Trivy inventories the Go binary /aws-sigv4-proxy only (the Go standard
# library and the 7 modules in its build info). The CA bundle is a plain file
# and is not inventoried. Follow the aws-sigv4-proxy releases
# (https://github.com/awslabs/aws-sigv4-proxy/releases) and the Go security
# releases (https://go.dev/doc/devel/release), and rebuild when either lists a
# fix.
#
# CHANGES AGAINST THE UPSTREAM IMAGE, and nothing else
# - /aws-sigv4-proxy is rebuilt from tag v1.13.1
#   (67b04a6023e224a2d06c600e0ebcb0866af00f21) with Go 1.27.5 instead of
#   1.26.9 (the go directive stays go 1.26.9; the scanner lists
#   CVE-2026-97050, encoding/json, as fixed only in Go 1.27.5, so no Go 1.26
#   release scans clean), using the upstream Dockerfile's build:
#   CGO_ENABLED=0 GOOS=linux go build ./cmd/aws-sigv4-proxy, no ldflags
#   (upstream sets no version stamp; the program has no --version flag).
# - golang.org/x/sys v0.21.0 -> v0.44.0 (go get, go mod tidy, go mod vendor).
#   No other module version changes; only go.mod, go.sum and vendor/ differ
#   from the tag. The build info therefore reads mod v1.13.1+dirty and
#   vcs.modified=true with vcs.revision of the tag commit (the upstream binary:
#   v0.0.0-20261009175813-67b04a6023e2, vcs.modified=false).
# - /etc/ssl/certs/ca-certificates.crt is the Alpine 3.24
#   ca-certificates-bundle 20261020-r0 file (118 certificates); the upstream
#   build installed the Alpine ca-certificates of its build date (121
#   certificates). Same path, owner and mode.
# - /usr/share/licenses/aws-sigv4-proxy/{LICENSE,NOTICE,THIRD-PARTY} and
#   /usr/share/licenses/ca-certificates/MPL-2.0 are added (see LICENSE NOTES).
# - Config (ENV, ENTRYPOINT ["./aws-sigv4-proxy"], WORKDIR /, no USER, so root,
#   no EXPOSE; the proxy listens on :8080 by default) equals upstream; the
#   labels below are added (upstream has none).
#
# Build (linux/amd64 only; no local build context is sent):
#   docker build --platform linux/amd64 -t aws-sigv4-proxy-cve:1.13.1-oss-r2 - < aws-sigv4-proxy/Dockerfile
# Supplementary public scan (run outside this repository):
#   trivy image --scanners vuln --pkg-types os,library --ignorefile '' \
#     --ignore-unfixed=false --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
#     --exit-code 1 aws-sigv4-proxy-cve:1.13.1-oss-r2
# The build also runs the upstream unit tests. CI also checks --help on a
# read-only root as root and as uid 65534, and starts the proxy with generated
# dummy credentials and no network: it answers 502 while its upstream is
# unreachable and forwards a SigV4-signed request to a local listener.
# Not verified: requests to real AWS endpoints, credential providers other than
# static environment variables (role assumption, instance and container
# metadata, SSO), TLS to an upstream, and linux/arm64.
#
# Baseline: upstream 1.13.1, platform manifest
#   sha256:18f1812218a6ff25b93a8a66557b78beb055e1e2ee0866ede216d858e7d446a9
#   (Trivy 0.76.2, DB 2026-12-10): 9 findings, all in the Go binary and all with
#   a fixed version: 1 in golang.org/x/sys v0.21.0 (fixed in 0.44.0) and 8 in
#   the Go 1.26.9 standard library (1 fixed in 1.26.10, 1 in 1.26.11, 5 in
#   1.26.12 and 1.27.5, 1 in 1.27.5 only). No OS packages. 1.13.1 is the newest
#   release.
#
# UPKEEP (a new upstream tag, a new Go release, or a new finding)
# 1. Upstream: find the newest tag of awslabs/aws-sigv4-proxy and the index
#    digest of public.ecr.aws/aws-observability/aws-sigv4-proxy:<version> with
#    docker buildx imagetools inspect. Scan it as is (command above, on the
#    upstream tag). If it scans 0, the recipe is not needed: retire it (see
#    README, Upkeep).
# 2. Otherwise resolve the v<version> tag to its commit (git ls-remote) and
#    update the clone, the commit check and the license file checks. Compare
#    the upstream Dockerfile and .github/actions/build-packages for changed
#    build flags and the image config (docker buildx imagetools inspect --raw on
#    the platform manifest's config) for a changed ENTRYPOINT, USER or files.
# 3. Use the newest Go patch release of the line upstream's go.mod names, or
#    of the newer line when the scan lists a fix only there (now 1.27)
#    (public.ecr.aws/docker/library/golang:<version>, index digest) and the
#    newest alpine:3.y digest for the CA bundle; update the version, owner and
#    checksum checks.
# 4. Raise only the modules the scan names, to the fixed version it lists, plus
#    what the module graph then forces. Build: the go.mod and build-info checks
#    print the real change; confirm it, then copy it into the checks below and
#    into CHANGES above. Drop a raise once upstream carries that version.
# 5. Set image.version (new upstream: <version>-oss-r1; same upstream: raise
#    rN), rebuild from an empty context, scan, and open a pull request: CI runs
#    the same build, checks and scan without publishing. Update every version in
#    this header too, Baseline included.

FROM public.ecr.aws/docker/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS ca
RUN <<'SH'
set -eu
test "$(cat /etc/alpine-release)" = 3.24.4
test "$(apk info -W /etc/ssl/certs/ca-certificates.crt 2>/dev/null)" = \
  "/etc/ssl/certs/ca-certificates.crt is owned by ca-certificates-bundle-20261020-r0"
echo '5961c0a3c65459931c023e0075c09733f09aea4ca439cb85bc4a08bb4f3f568b  /etc/ssl/certs/ca-certificates.crt' | sha256sum -c -
test "$(stat -c %u:%g:%a /etc/ssl/certs/ca-certificates.crt)" = 0:0:644
SH

FROM public.ecr.aws/docker/library/golang:1.27.5@sha256:136941523eae697a27517a6ecc060bdb3638096779dc6159a0760eb4f784a0cd AS build
ARG TARGETARCH
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux
RUN <<'SH'
set -eu
test "$TARGETARCH" = amd64
test "$(go env GOVERSION)" = go1.27.5
git clone --quiet --depth 1 --branch v1.13.1 https://github.com/awslabs/aws-sigv4-proxy /src
test "$(git -C /src rev-parse HEAD)" = 67b04a6023e224a2d06c600e0ebcb0866af00f21
test "$(cat /src/VERSION)" = 1.13.1
SH
WORKDIR /src
RUN <<'SH'
set -eu
go get golang.org/x/sys@v0.44.0
go mod tidy
go mod vendor
# Only go.mod, go.sum and vendor/ differ from the tag; program sources are untouched.
changed="$(git status --porcelain --untracked-files=all | cut -c4- \
  | grep -v -e '^go\.mod$' -e '^go\.sum$' -e '^vendor/modules\.txt$' -e '^vendor/golang\.org/x/sys/' || true)"
test -z "$changed"
# Exactly one requirement changed, to a version with the go.sum hash of the public checksum database.
test "$(git diff -U0 go.mod | grep '^[-+][^-+]')" = \
  "$(printf '%s\t%s\n' - 'golang.org/x/sys v0.21.0 // indirect' + 'golang.org/x/sys v0.44.0 // indirect')"
grep -qxF 'golang.org/x/sys v0.44.0 h1:ildZl3J4uzeKP07r2F++Op7E9B29JRUy+a27EibtBTQ=' go.sum
grep -qxF 'golang.org/x/sys v0.44.0/go.mod h1:4GL1E5IUh+htKOUEOaiffhrAeqysfVGipDYzABqnCmw=' go.sum
go test ./...
# The upstream Dockerfile's build command.
go build -o /out/aws-sigv4-proxy ./cmd/aws-sigv4-proxy
go version -m /out/aws-sigv4-proxy > /tmp/buildinfo
head -1 /tmp/buildinfo | grep -qx '/out/aws-sigv4-proxy: go1.27.5'
grep -qx '	mod	github.com/awslabs/aws-sigv4-proxy	v1.13.1+dirty	' /tmp/buildinfo
grep -qx '	build	vcs.revision=67b04a6023e224a2d06c600e0ebcb0866af00f21' /tmp/buildinfo
grep -qx '	build	CGO_ENABLED=0' /tmp/buildinfo
awk '$1 == "dep" { print $2, $3 }' /tmp/buildinfo > /tmp/deps
cat > /tmp/deps-expected <<'EOF'
github.com/alecthomas/template v0.0.0-20190718012654-fb15b899a751
github.com/alecthomas/units v0.0.0-20231202071711-9a357b53e9c9
github.com/aws/aws-sdk-go v1.55.8
github.com/jmespath/go-jmespath v0.4.0
github.com/sirupsen/logrus v1.9.4
golang.org/x/sys v0.44.0
gopkg.in/alecthomas/kingpin.v2 v2.2.6
EOF
diff /tmp/deps-expected /tmp/deps
/out/aws-sigv4-proxy --help 2>&1 | grep -q '^usage: aws-sigv4-proxy \[<flags>\]'
mkdir -p /out/licenses/aws-sigv4-proxy /out/licenses/ca-certificates
cp LICENSE NOTICE THIRD-PARTY /out/licenses/aws-sigv4-proxy/
echo 'fab3dd6bdab226f1c08630b1dd917e11fcb4ec5e1e020e2c16f83a0a13863e85  /usr/share/common-licenses/MPL-2.0' | sha256sum -c -
cp /usr/share/common-licenses/MPL-2.0 /out/licenses/ca-certificates/MPL-2.0
chmod 0755 /out/licenses /out/licenses/aws-sigv4-proxy /out/licenses/ca-certificates
chmod 0644 /out/licenses/*/*
chmod 0755 /out/aws-sigv4-proxy
SH

FROM scratch
COPY --from=ca /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/aws-sigv4-proxy /aws-sigv4-proxy
COPY --from=build /out/licenses/ /usr/share/licenses/
ENV PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
LABEL org.opencontainers.image.source="https://github.com/ppippi-dev/docker-images-for-cve" \
      org.opencontainers.image.version="1.13.1-oss-r2" \
      org.opencontainers.image.licenses="Apache-2.0 AND MIT AND BSD-3-Clause AND MPL-2.0" \
      org.opencontainers.image.description="AWS SigV4 Proxy 1.13.1 rebuilt from the upstream tag with Go 1.27.5 and golang.org/x/sys 0.44.0; requires a fresh vulnerability scan before use"
WORKDIR /
ENTRYPOINT ["./aws-sigv4-proxy"]
