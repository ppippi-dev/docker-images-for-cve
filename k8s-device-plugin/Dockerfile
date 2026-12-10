# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# LICENSE NOTES
# Rebuild of the NVIDIA device plugin for Kubernetes v0.20.2 (Apache-2.0) for
# linux/amd64 on Amazon Linux 2023 minimal. config-manager,
# gpu-feature-discovery, mps-control-daemon and nvidia-device-plugin are built
# from the public tag v0.20.2 (commit 17ab9a55d400ecc8d5a6c781a35f2744907fdd60)
# with the upstream Makefile and flags, Go 1.27.5 in place of upstream's
# 1.27.4 and the Go modules listed under CHANGES raised; no source file is
# changed. The binaries are rebuilds that differ from the upstream release
# binaries; the build checks the toolchain and the raised modules in their Go
# build information. Nothing is taken from the upstream image or from nvcr.io.
# - The plugin is Apache-2.0. Its LICENSE and THIRD_PARTY_NOTICES.md of the tag
#   (the license text of every Go module linked into the four binaries: mostly
#   Apache-2.0, BSD-2/3-Clause, MIT and ISC) are in
#   /usr/share/licenses/k8s-device-plugin; LICENSE also stays in /licenses as
#   upstream. github.com/cyphar/filepath-securejoin is BSD-3-Clause with
#   MPL-2.0 files (pathrs-lite); MPL-2.0 requires that the source of those
#   files stays available: it is in vendor/ of the tag.
# - Amazon Linux RPMs keep their own licenses, including GPL/LGPL (e.g. bash,
#   coreutils-single, glibc, util-linux-core, systemd-libs); their license
#   texts are in /usr/share/licenses. util-linux-core (GPLv2, GPLv2+, LGPLv2+,
#   BSD with advertising, public domain) ships no license file of its own, as
#   packaged by Amazon Linux;
#   the util-linux library texts are in /usr/share/licenses/libmount and the
#   GPL-2.0 text is in other packages' directories (e.g. glibc, dnf). GPL
#   requires that the corresponding source is offered to recipients; the
#   source RPMs of the pinned release (one package per call):
#     docker run --rm -w /tmp <base image below> \
#       dnf download --source --releasever=2023.12.20261209 <name>-<version>
# - The upstream image nvcr.io/nvidia/k8s-device-plugin:v0.20.2 is published on
#   NGC under the NVIDIA AI Product Agreement, and its base
#   nvcr.io/nvidia/distroless/go:v4.2.1 under the NVIDIA Software License
#   Agreement (NGC catalog terms), although the files inside it carry
#   open-source licenses (Debian packages, NVIDIA shell utilities under
#   Apache-2.0, busybox under GPL-2.0). This image is built from neither
#   image and includes no file of that base; its four binaries are built here
#   from the Apache-2.0 source.
# - Not in the image: the NVIDIA driver components (libnvidia-ml.so.1,
#   nvidia-smi, nvidia-cuda-mps-control) are injected from the host by the
#   NVIDIA container toolkit at run time, under the license of the driver.
# A successful CVE scan or functional test does not establish license clearance.
#
# PUBLIC REPOSITORY RULES
# - Track README.md, <open-source-name>/Dockerfile and reviewed build workflows only.
#   Never commit organization data, configuration,
#   hostnames, credentials, certificates, logs, scan reports, SBOMs or image TARs.
# - Use public upstream artifacts only; pin images by digest, source by tag and
#   commit, RPMs by exact version (the package-list check below enforces it).
#   Record each dependency change here for review.
# - Change open source at Dockerfile level only (base image, OS packages, helper
#   binaries, rebuilds of unmodified upstream source); never patch upstream
#   code files.
# - No local COPY/ADD, host-directory build mounts, private package indexes or
#   secret-valued ARG/ENV. Build from stdin with an empty context (command below).
# - Keep test files, reports and exported images outside this repository;
#   functional checks live in .github/workflows/build-images.yml. Never use
#   CVE ignores, severity filtering or --ignore-unfixed to claim a clean image.
# - Re-scan every candidate with a fresh vulnerability DB and retain all findings.
#   No runtime/compiler exceptions: every component must satisfy CVSS v3 = 0.
#   Any v3 score > 0, unknown/malformed assessment, or scanner error blocks.
# - Preserve upstream license notices; an image contains multiple licenses.
# - image.version is <upstream>-<variant>-rN (0.20.2-oss-r2). Main publishes
#   each image.version once as v<image.version>; a published version tag is
#   never re-pointed. Raise rN (-r1 -> -r2) to publish a rebuild of the same
#   upstream version; start again at -r1 for a new upstream tag.
#
# SCAN SCOPE
# Trivy inventories the Amazon Linux RPMs and the Go modules and Go standard
# library of the four binaries (Go build information). The NVIDIA driver
# libraries and tools that the toolkit injects at run time are not in the image
# and are not scanned: keep the host driver current with the NVIDIA security
# bulletins (https://www.nvidia.com/en-us/security/). Follow the plugin releases
# (https://github.com/NVIDIA/k8s-device-plugin/releases).
# No GPU was available to test this image. CI checks the versions, the shared
# libraries, the NVML-not-found start of the plugin, GFD labels without a GPU
# and the MPS shm mount. Before use, test on a GPU node with the NVIDIA
# container toolkit: GPU enumeration and kubelet registration (nvidia.com/gpu
# allocatable), health checks, a pod that runs nvidia-smi, the config-manager
# sidecar against the Kubernetes API, GPU feature discovery labels, MIG,
# time-slicing and the MPS control daemon.
#
# CHANGES AGAINST THE UPSTREAM IMAGE, and nothing else
# - Base: nvcr.io/nvidia/distroless/go:v4.2.1 (Debian 13 libc6, OpenSSL 3.5.7
#   with its FIPS provider and configuration, zlib, zstd, NVIDIA shell
#   utilities) -> Amazon Linux 2023 minimal 2023.12.20261209.0 plus
#   util-linux-core 2.37.4-1.amzn2023.0.7 and its dependency systemd-libs
#   252.23-16.amzn2023. The four binaries need only libc.so.6 (GLIBC_2.34 at
#   most); they do not use OpenSSL.
# - The four binaries are rebuilt from the tag with go1.27.5 (upstream:
#   go1.27.4), CGO_ENABLED=1 and the Makefile's ldflags with version=17ab9a55
#   and the full commit, as the upstream release build sets them; --version
#   prints "17ab9a55" and the commit, as upstream. Go modules raised (go get,
#   go mod tidy, go mod vendor): golang.org/x/net v0.62.0 -> v0.64.0 and what it
#   requires, golang.org/x/sys v0.49.0 -> v0.50.0, golang.org/x/term v0.47.0 ->
#   v0.48.0 and golang.org/x/text v0.43.0 -> v0.44.0. Only go.mod, go.sum and
#   vendor/ differ from the tag.
# - Removed: busybox 1.37.0 (/busybox, /bin/sh -> /busybox/sh) and
#   /usr/bin/shelless_ulimit and /usr/bin/sleep of the NVIDIA shell utilities
#   (Go 1.27.3). /bin/sh is bash; sleep, cat, tail, rm, ln and the other
#   coreutils come from coreutils-single, grep, sed and gawk from their RPMs,
#   mount and umount (used by "mps-control-daemon mount-shm") and kill, nsenter
#   and findmnt from util-linux-core. Other busybox applets (for example ps,
#   wget, vi, ip, tar, gzip, find, xargs, hostname) are not in the image.
# - /etc/passwd and /etc/group are Amazon Linux's (root and system accounts);
#   the upstream nvs user (1000) and /home/nvs are absent. /app is kept
#   (empty, 1000:1000, 0755).
# - ENV OPENSSL_CONF, OPENSSL_MODULES and LD_LIBRARY_PATH are dropped (they name
#   files of the upstream base). PATH (whose /busybox entry no longer exists),
#   SSL_CERT_FILE (here a link to the Amazon Linux CA bundle),
#   NVIDIA_DISABLE_REQUIRE, NVIDIA_VISIBLE_DEVICES and
#   NVIDIA_DRIVER_CAPABILITIES equal upstream.
# - /usr/share/licenses/k8s-device-plugin is added (see LICENSE NOTES).
# - The upstream labels are replaced by the labels below; neither the plugin nor
#   the NVIDIA container toolkit reads them. ENTRYPOINT ["nvidia-device-plugin"]
#   without CMD, USER 0:0 and WORKDIR /app equal upstream; there is no EXPOSE
#   or VOLUME.
# The build fails unless the tag resolves to the commit, only go.mod, go.sum
# and vendor/ change, each binary carries go1.27.5 and the raised modules, and
# exactly the two RPMs are added.
#
# Build (linux/amd64 only; no local build context is sent):
#   docker build --platform linux/amd64 -t k8s-device-plugin-cve:0.20.2-oss-r2 - < k8s-device-plugin/Dockerfile
# Supplementary public scan (run outside this repository):
#   trivy image --scanners vuln --pkg-types os,library --ignorefile '' \
#     --ignore-unfixed=false --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
#     --exit-code 1 k8s-device-plugin-cve:0.20.2-oss-r2
#
# Baseline: upstream v0.20.2, platform manifest
#   sha256:c62cc3a8b7c35422067b0f8f7e9b04c935245d86edf1e16257951bee79f5a5ca
#   (Trivy 0.76.2, DB 2026-12-10): 109 findings. 63 in Debian 13 packages of
#   the base (libc6 32, libssl3t64 15, openssl-provider-fips 15, libzstd1 1),
#   of which 49 have a fixed version and 14 have none; 32 in the four plugin
#   binaries (each: Go standard library 1.27.4, 6, fixed in 1.27.5;
#   golang.org/x/net v0.62.0, 2, fixed in 0.64.0); 14 in the Go standard
#   library 1.27.3 of /usr/bin/shelless_ulimit and /usr/bin/sleep. v0.20.2 is
#   the newest release.
#   gcr.io/distroless/base-debian13 has 28 findings of its own; the Amazon Linux
#   base release above has none.
#
# UPKEEP (a new upstream tag, a new Amazon Linux release, or a new finding)
# 1. Upstream: find the newest release and the index digest of
#    nvcr.io/nvidia/k8s-device-plugin:<tag>; scan it as is (command above, on
#    the upstream tag). If it scans 0, the recipe is not needed: retire it (see
#    README, Upkeep).
# 2. Resolve the tag to its commit (git ls-remote https://github.com/NVIDIA/k8s-device-plugin
#    'refs/tags/<tag>^{}'). Read deployments/container/Dockerfile (the
#    "FROM golang:<version> AS base" line, the final stage's ENV, ENTRYPOINT,
#    USER and copied files) and the Makefile's BUILDFLAGS, and the version
#    label of the upstream image config (the release build passes it as
#    VERSION). Set the golang tag and its index digest from
#    public.ecr.aws/docker/library/golang (step 3) and the tag, commit and
#    VERSION below. Update every version in this header, Baseline included,
#    and the CI step.
# 3. Go: use the newest patch golang tag of the minor that upstream uses, and
#    put each module the scan names into "go get" at its fixed version
#    (GOPROXY is https://proxy.golang.org for that step only; a new upstream
#    tag starts with an empty list). The build prints the real go.mod change;
#    copy it, the go.sum hashes and the module checks of the binaries into the
#    build stage, and list each raised module under CHANGES (from -> to). If
#    upstream's own toolchain and modules scan 0, use them and check the
#    binaries byte for byte against the SHA-256 of the upstream linux/amd64
#    image's files instead.
# 4. Base: use the newest dated -minimal tag and index digest of
#    public.ecr.aws/amazonlinux/amazonlinux and its --releasever. The build
#    prints the real RPM change; confirm it and copy it into the expected list
#    below and into CHANGES above.
# 5. Set image.version (new upstream: <version>-oss-r1; same upstream: raise
#    rN), rebuild from an empty context, scan, and open a pull request: CI runs
#    the same build, checks and scan without publishing.

FROM public.ecr.aws/docker/library/golang:1.27.5@sha256:6db9523eb7ed8157357b9730693b4f860d7b087b22b3beda68c31f222a90f3c4 AS build
ARG TARGETARCH
# The module sources are vendored in the tag; only the raise below downloads.
ENV GOTOOLCHAIN=local GOPROXY=off
RUN <<'SH'
set -eu
test "$TARGETARCH" = amd64
test "$(go env GOVERSION)" = go1.27.5
git clone --quiet --depth 1 --branch v0.20.2 https://github.com/NVIDIA/k8s-device-plugin /build
test "$(git -C /build rev-parse HEAD)" = 17ab9a55d400ecc8d5a6c781a35f2744907fdd60
SH
WORKDIR /build
# Raise the module the scan names through the public module proxy and checksum
# database; go mod tidy raises what it requires.
RUN <<'SH'
set -eu
export GOPROXY=https://proxy.golang.org GOFLAGS=-mod=mod
go get golang.org/x/net@v0.64.0
go mod tidy
go mod vendor
# Only go.mod, go.sum and vendor/ differ from the tag; program sources are untouched.
changed="$(git status --porcelain --untracked-files=all | cut -c4- \
  | grep -v -e '^go\.mod$' -e '^go\.sum$' -e '^vendor/modules\.txt$' \
      -e '^vendor/golang\.org/x/net/' -e '^vendor/golang\.org/x/sys/' || true)"
test -z "$changed"
# Exactly these requirements changed, to versions with the go.sum hashes of the
# public checksum database.
git diff -U0 go.mod | grep '^[-+][^-+]' > /tmp/go-mod-diff
cat > /tmp/go-mod-expected <<'EOF'
-	golang.org/x/net v0.62.0 // indirect
+	golang.org/x/net v0.64.0 // indirect
-	golang.org/x/sys v0.49.0 // indirect
-	golang.org/x/term v0.47.0 // indirect
-	golang.org/x/text v0.43.0 // indirect
+	golang.org/x/sys v0.50.0 // indirect
+	golang.org/x/term v0.48.0 // indirect
+	golang.org/x/text v0.44.0 // indirect
EOF
diff /tmp/go-mod-expected /tmp/go-mod-diff
grep -qxF 'golang.org/x/net v0.64.0 h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM=' go.sum
grep -qxF 'golang.org/x/sys v0.50.0 h1:dkKZEFTEKaLr1sjhs0WiKqoi8Jj5nHbS3Njmx1UoMJs=' go.sum
grep -qxF 'golang.org/x/term v0.48.0 h1:G6UU1eiSB8nl3DzeUGt7Mg+2SctI8tPS6Z5/mBt6cOk=' go.sum
grep -qxF 'golang.org/x/text v0.44.0 h1:YItdp/mQNGnsmrgpcdA5yQ3bnRxCfo/Tj/iByGW9GGo=' go.sum
# The upstream build context excludes .git (.dockerignore), so the binaries
# carry no VCS stamp.
rm -rf /build/.git /tmp/go-mod-*
SH
# Same command and values as the upstream build stage (make PREFIX=/artifacts
# cmds with the VERSION and GIT_COMMIT build arguments of the release build).
RUN <<'SH'
set -eu
mkdir /artifacts
make PREFIX=/artifacts VERSION=17ab9a55 GIT_COMMIT=17ab9a55d400ecc8d5a6c781a35f2744907fdd60 cmds
cd /artifacts
test "$(ls | wc -l)" = 4
for b in config-manager gpu-feature-discovery mps-control-daemon nvidia-device-plugin; do
  go version -m "$b" > /tmp/buildinfo
  head -1 /tmp/buildinfo | grep -qx "$b: go1.27.5"
  grep -qx '	build	CGO_ENABLED=1' /tmp/buildinfo
  grep '	build	-ldflags=' /tmp/buildinfo | grep -F 'gitCommit=17ab9a55d400ecc8d5a6c781a35f2744907fdd60' | grep -qF 'version=17ab9a55'
  # Every golang.org/x module a binary links is at the raised version or not raised.
  awk '$1 == "dep" && $2 ~ /^golang\.org\/x\/(net|sys|term|text)$/ { print $2, $3 }' /tmp/buildinfo > /tmp/deps
  grep -vxE 'golang\.org/x/(net v0\.64\.0|sys v0\.50\.0|term v0\.48\.0|text v0\.44\.0)' /tmp/deps && exit 1
  grep -qx 'golang.org/x/net v0.64.0' /tmp/deps
done
rm -f /tmp/buildinfo /tmp/deps
SH

# The dated tag only documents the digest; AL2023 repositories are locked to
# this image's release, so the pinned RPMs below resolve identically.
FROM public.ecr.aws/amazonlinux/amazonlinux:2023.12.20261209.0-minimal@sha256:9cddb4769c6ef84fc913e64b14bc1986b92e9bf2854d9bdcd18b6015b2cdf8fb
RUN <<'SH'
set -eu
rpm -qa | sort > /tmp/rpm-before
dnf -y --releasever=2023.12.20261209 --setopt=install_weak_deps=0 --nodocs install \
    util-linux-core-2.37.4-1.amzn2023.0.7
# Only the intended packages changed.
rpm -qa | sort > /tmp/rpm-after
{ comm -23 /tmp/rpm-before /tmp/rpm-after | sed 's/^/- /'
  comm -13 /tmp/rpm-before /tmp/rpm-after | sed 's/^/+ /'; } > /tmp/rpm-diff
cat > /tmp/rpm-expected <<'EOF'
+ systemd-libs-252.23-16.amzn2023.x86_64
+ util-linux-core-2.37.4-1.amzn2023.0.7.x86_64
EOF
# The minimal image has no diff; print the real change on a mismatch.
if [ "$(cat /tmp/rpm-diff)" != "$(cat /tmp/rpm-expected)" ]; then cat /tmp/rpm-diff; exit 1; fi
dnf clean all
rm -rf /var/cache/dnf /var/cache/yum /var/log/dnf* /var/log/hawkey.log /tmp/rpm-*
test -z "$(ls -A /tmp)"
command -v sh sleep cat tail mount umount > /dev/null
test "$(readlink -f /etc/ssl/certs/ca-certificates.crt)" = /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem
install -d -m 0755 -o 1000 -g 1000 /app
install -d -m 0755 /licenses /usr/share/licenses/k8s-device-plugin
SH
COPY --from=build /build/LICENSE /licenses/LICENSE
COPY --from=build /build/LICENSE /build/THIRD_PARTY_NOTICES.md /usr/share/licenses/k8s-device-plugin/
COPY --from=build /artifacts/config-manager         /usr/bin/config-manager
COPY --from=build /artifacts/gpu-feature-discovery  /usr/bin/gpu-feature-discovery
COPY --from=build /artifacts/mps-control-daemon     /usr/bin/mps-control-daemon
COPY --from=build /artifacts/nvidia-device-plugin   /usr/bin/nvidia-device-plugin
ENV PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/busybox" \
    SSL_CERT_FILE="/etc/ssl/certs/ca-certificates.crt" \
    NVIDIA_DISABLE_REQUIRE="true" \
    NVIDIA_VISIBLE_DEVICES="all" \
    NVIDIA_DRIVER_CAPABILITIES="compute,utility"
LABEL org.opencontainers.image.source="https://github.com/ppippi-dev/docker-images-for-cve" \
      org.opencontainers.image.version="0.20.2-oss-r2" \
      org.opencontainers.image.base.name="public.ecr.aws/amazonlinux/amazonlinux:2023.12.20261209.0-minimal" \
      org.opencontainers.image.base.digest="sha256:9cddb4769c6ef84fc913e64b14bc1986b92e9bf2854d9bdcd18b6015b2cdf8fb" \
      org.opencontainers.image.description="NVIDIA device plugin for Kubernetes v0.20.2 rebuilt from the upstream tag on Amazon Linux 2023 minimal with Go 1.27.5 and raised golang.org/x modules; requires a fresh vulnerability scan and a GPU node test before use"
WORKDIR /app
USER 0:0
ENTRYPOINT ["nvidia-device-plugin"]
