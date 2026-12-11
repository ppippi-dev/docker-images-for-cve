# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# LICENSE NOTES
# Rebuild of the Grafana OSS 13.4.0 image (linux/amd64). The Go binaries are
# built in this file from public tags with Go 1.27.5 and with the dependency
# versions raised that are listed under CHANGES; no program source file is
# edited. They are not the upstream release binaries:
# - /usr/share/grafana/bin/grafana from https://github.com/grafana/grafana, tag
#   v13.4.0, commit 4382f47d9e675888cc1d547a3c6dd559b255a358.
# - The backends (gpx_*_linux_amd64) of the bundled data source plugins under
#   /usr/share/grafana/data/plugins-bundled, each from its repository
#   https://github.com/grafana/<repository> at the tag of the version the
#   release ships (table in the plugins-build stage, with the full commits).
#   All 15 are rebuilt; the last step of this file removes the tempo backend,
#   so the image holds 14 (see CHANGES).
# Everything else of Grafana (frontend, configuration, plugin frontends, the
# canvas panel) is the unmodified content of the release tarball, pinned by
# SHA-256. The image contains components under several licenses:
# - Grafana is AGPL-3.0-only, with the Apache-2.0 directories listed in
#   LICENSING.md (among them packages/grafana-data, grafana-ui, grafana-runtime
#   and packaging/, which holds run.sh). The plugins are AGPL-3.0-only except
#   cloudwatch (Apache-2.0); each keeps its LICENSE file in its plugin
#   directory, as in the upstream image. AGPL-3.0 requires anyone who conveys
#   this image to provide the Corresponding Source of the AGPL binaries under
#   the same license (section 6), and anyone who runs a modified version for
#   users over a network to offer them that source (section 13). To that end
#   the image carries, under /usr/share/licenses/grafana/: the full
#   AGPL-3.0 text (LICENSE), LICENSING.md, NOTICE.md, the go.mod and go.sum each
#   rebuilt binary was built with (source/), the plugin table with tags and
#   commits (source/plugins/plugins.txt), and SOURCE, which names the upstream
#   tags and commits, states that the binaries are rebuilds with raised
#   dependencies and points to this recipe. The tags, the module files and the
#   public Go module proxy give the complete source; this Dockerfile is the
#   build script. The plugin backends also record their commit (vcs.revision,
#   vcs.modified=true where module files changed) in their Go build info.
# - The binaries include third-party Go modules under their own licenses,
#   mostly Apache-2.0, MIT and BSD-3-Clause, some MPL-2.0 (hashicorp modules)
#   and others; the frontend and plugin bundles include npm packages under
#   their own licenses, with the notices upstream ships (e.g. *.LICENSE.txt in
#   the plugin directories). As in the upstream image, the license texts of the
#   Go modules are not in the image.
# - The glibc 2.40 compatibility libraries under /usr/glibc-compat (the same
#   build upstream downloads) are LGPL-2.1-or-later; as in the upstream image,
#   their license text is not in the image (source: https://ftp.gnu.org/gnu/glibc/).
# - Alpine packages keep their own licenses (including GPL/LGPL: busybox is
#   GPL-2.0, bubblewrap LGPL-2.0-or-later; curl is curl, OpenSSL Apache-2.0,
#   zlib Zlib; Alpine package sources: https://gitlab.alpinelinux.org/alpine/aports).
#   As in the upstream image, their license texts are not in the image.
# A successful CVE scan or functional test does not establish license clearance.
#
# PUBLIC REPOSITORY RULES
# - Track README.md, <open-source-name>/Dockerfile and reviewed build workflows only.
#   Never commit organization data, configuration,
#   hostnames, credentials, certificates, logs, scan reports, SBOMs or image TARs.
# - Use public upstream artifacts only; pin images by digest, source by tag and
#   full commit (checked below), downloads by SHA-256, Alpine packages and Go
#   modules by exact version (the package-list and go.mod checks below enforce
#   the exact change). Record each dependency change here for review.
# - Change open source at Dockerfile level only: rebuild the unmodified upstream
#   tags with a fixed toolchain and raise vulnerable dependency versions with
#   go get and go mod tidy; upgrade OS packages; never patch program source files.
# - No local COPY/ADD, host-directory build mounts, private package indexes or
#   secret-valued ARG/ENV. Build from stdin with an empty context (command below).
# - Keep test files, reports and exported images outside this repository;
#   functional checks live in .github/workflows/build-images.yml. Never use
#   CVE ignores, severity filtering or --ignore-unfixed to claim a clean image.
# - Re-scan every candidate with a fresh vulnerability DB and retain all findings.
#   No runtime/compiler exceptions: every component must satisfy CVSS v3 = 0.
#   Any v3 score > 0, unknown/malformed assessment, or scanner error blocks.
# - Preserve upstream license notices; an image contains multiple licenses.
# - image.version is <upstream>-<variant>-rN (13.4.0-oss-r1). Main publishes
#   each image.version once as v<image.version>; a published version tag is
#   never re-pointed. Raise rN (-r1 -> -r2) to publish a rebuild of the same
#   upstream version; start again at -r1 for a new upstream tag.
#
# SCAN SCOPE
# Trivy inventories the Alpine packages, the Go toolchain (stdlib) and modules
# recorded in the build info of /usr/share/grafana/bin/grafana and of the 14
# plugin backends (gpx_*_linux_amd64). It matches modules by version only: it
# does not check whether a vulnerable function is reachable. Not inventoried:
# - The npm packages compiled into the frontend bundles (public/build) and into
#   the plugin frontends (module.js and chunks): the bundles carry no package
#   metadata. They are the files of the release tarball.
# - The glibc 2.40 compatibility libraries under /usr/glibc-compat, which have
#   no package entry. They are the plain 2.40 release (the build upstream
#   downloads, checked by SHA-256), which predates fixes such as CVE-2025-0395
#   (assert) and CVE-2025-8058 (regcomp). No binary in the image uses them (all
#   Go binaries are static); they serve plugins installed at run time that link
#   glibc dynamically.
# - Plugins Grafana installs at run time. With network access, Grafana's
#   background installer (plugins preinstall_auto_update, on by default, as
#   upstream) checks grafana.com for newer minor versions of the bundled plugins
#   and installs them into /var/lib/grafana/plugins; those are the signed
#   upstream builds with their own findings, and a tempo plugin installed this
#   way brings its backend back. Set GF_PLUGINS_PREINSTALL_AUTO_UPDATE=false to
#   keep the rebuilt backends and the tempo plugin without backend.
# Why the tempo backend is left out (last step of this file): two advisories
# are reported against a module pseudo-version that cannot be raised. The
# backend requires github.com/grafana/tempo, whose v2 and v3 releases are not
# Go module versions (the module path has no /v2 or /v3 suffix), so every
# requirement of it is a pseudo-version below v1.5.1 (here
# v1.5.1-0.20260910130453-bcfe9f230c1d, main-branch commit bcfe9f230c1d of
# 2026-09-10). Trivy compares that with the fixed versions 2.8.4/2.9.2/2.10.2
# (CVE-2026-21728, query DoS) and 2.10.3 (CVE-2026-28377, S3 key in the status
# config endpoint) and reports both, CVSS v3 7.5 (one source rates
# CVE-2026-28377 6.5), whatever commit is required. That commit descends from both fix
# commits on the main branch (650eb1985a07, pull request 6525, and
# bb8ca663db34, pull request 6711), and the backend compiles in only
# github.com/grafana/tempo/pkg/tempopb and its subpackages (protobuf types),
# not the query frontend and S3 backend code those fixes change. No go get
# removes the two findings. Without the last step the image scans exactly
# these two.
# Follow the Grafana security advisories (https://grafana.com/security/), the
# releases of grafana/grafana and of the plugin repositories, and the Go
# security announcements, and move to the newest tags when they carry fixes.
#
# CHANGES AGAINST THE UPSTREAM IMAGE (docker.io/grafana/grafana:13.4.0), and nothing else
# - Assembled as the final-alpine target of the upstream Dockerfile at the tag
#   (same base Alpine 3.24.4, packages, glibc compatibility files, user grafana
#   uid 472 in group root, directories and modes, conf from the tarball, run.sh
#   of the tag), from the release tarball
#   grafana_13.4.0_47910217634_linux_amd64.tar.gz (SHA-256 published on
#   grafana.com); the upstream Dockerfile has the same tarball stage
#   (tgz-builder).
# - Alpine libcrypto3, libssl3 3.5.9-r0 -> 3.5.10-r0, zlib 1.3.2-r1 -> 1.4-r0
#   and busybox, busybox-binsh, ssl_client 1.37.0-r31 -> 1.37.0-r32 (Alpine
#   v3.24 main, signed index), with "apk upgrade --no-scripts" so that
#   /etc/apk/world gets no version pins and the busybox post-upgrade script does
#   not add the klogd account that the upstream image lacks (its applet links
#   are unchanged, checked below); the packages upstream adds (ca-certificates,
#   bubblewrap, curl, tzdata, musl-utils) are installed from the same index at
#   the versions in the package-list check below. /var/cache/apk is empty
#   (upstream's "apk info -vv" after apk add leaves the APKINDEX files there).
# - /usr/share/grafana/bin/grafana is rebuilt from the v13.4.0 tag with Go
#   1.27.5 (upstream: Go 1.27.4) by the Makefile target of the release build
#   (make build-go: CGO_ENABLED=0, -trimpath, -buildvcs=false, ldflags
#   main.version=13.4.0, main.commit, main.buildBranch, main.buildstamp; no
#   build tags, as in the release binary). "grafana server -v" reports
#   "Version 13.4.0 (commit: 4382f47d9e675888cc1d547a3c6dd559b255a358, branch:
#   HEAD)"; the release binary reports commit e360c799eda31299e1a21c9c4054af28750ded35
#   of branch release-13.4.0#patched, which is not public, and the frontend of
#   the tarball was built by upstream from that commit, not from the tag.
#   /.grafana-version follows. Raised in the root go.mod with go get and go mod
#   tidy (only go.mod and go.sum change, checked below):
#     golang.org/x/net      v0.63.0 -> v0.64.0
#   and by the module graph (the minimum version x/net v0.64.0 requires):
#     golang.org/x/crypto   v0.59.0 -> v0.60.0
# - The backends of the 15 bundled data source plugins are rebuilt, each from
#   the tag of the version the release ships, whose Go sources match the
#   go_plugin_build_manifest of the shipped plugin (checked below), with Go
#   1.27.5 (upstream: Go 1.27.3; grafana-azure-monitor-datasource Go 1.27.4)
#   and the plugin SDK's build flags (CGO_ENABLED=0, -tags arrow_json_stdlib,
#   -ldflags "-w -s -extldflags -static" with buildinfo, main.pluginID and
#   main.version; loki, prometheus and tempo with GOFIPS140=v1.26.0 as their
#   upstream builds, which Go 1.27.5 resolves to its frozen module
#   v1.26.0-cd900eea, recorded so in the build info where upstream's says
#   v1.26.0). buildInfoJSON carries the commit time of the tag instead of the
#   build time. Raised with go get and go mod tidy (only go.mod and go.sum
#   change, checked below; requirements a plugin did not have before are marked
#   "new"):
#     all 15: golang.org/x/net -> v0.64.0 (from v0.62.0; from v0.63.0 in
#       grafana-postgresql-datasource, influxdb, jaeger, loki and prometheus)
#     by the graph:
#       cloudwatch 12.11.5, elasticsearch 12.9.7,
#       grafana-azure-monitor-datasource 13.1.1, loki 13.2.6, mssql 13.1.0:
#         golang.org/x/crypto v0.59.0 -> v0.60.0
#       stackdriver 12.6.7: golang.org/x/crypto v0.58.0 -> v0.60.0,
#         x/sys v0.49.0 -> v0.50.0, x/text v0.43.0 -> v0.44.0
#       mysql 13.1.8, tempo 13.5.1, zipkin 12.4.13: x/sys v0.49.0 -> v0.50.0,
#         x/text v0.43.0 -> v0.44.0
#       grafana-pyroscope-datasource 13.0.11, opentsdb 13.0.9: x/text
#         v0.43.0 -> v0.44.0
#       grafana-postgresql-datasource 14.0.0, jaeger 13.0.9, prometheus
#         13.3.2: none
#     influxdb 13.2.0 also:
#       go.opentelemetry.io/otel/sdk, otel/trace v1.45.0 -> v1.47.0; by the
#       graph: otel, otel/metric v1.45.0 -> v1.47.0, otel/log v1.47.0 (new)
#   The go directives, replace directives and every other requirement keep
#   their upstream versions.
# - The rebuilt plugins lose their Grafana signature: MANIFEST.txt, which
#   signs the hashes of every plugin file, no longer matches the backend and is
#   removed (every other plugin file is checked against it first and keeps its
#   bytes). Grafana refuses unsigned plugins unless they are allowed, so the
#   image sets
#   GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS=<the 15 plugin ids>. A deployment
#   that sets this variable or [plugins] allow_loading_unsigned_plugins itself
#   must include these ids (the variable overrides the ini setting); the
#   plugins show as unsigned in the UI and Grafana logs a warning for each. The
#   canvas panel (frontend only) keeps its signature. No plugin is removed.
# - The tempo plugin is kept without its backend (the last step of this file):
#   two advisories are reported against the module pseudo-version its backend
#   requires, which cannot be raised (see SCAN SCOPE). Its rebuilt backend
#   binary is removed and its plugin.json says "backend": false without
#   "executable". With the backend removed, the data source proxy still
#   forwards requests to the Tempo HTTP API; Tempo queries that Grafana runs
#   itself (Explore and dashboard queries, Save & test, resource calls,
#   alerting) do not work. Deleting that step keeps the rebuilt backend; the
#   scan then reports the two findings.
# - /usr/share/licenses/grafana/ is added (see LICENSE NOTES).
# - Config: ENV, ENTRYPOINT ["/run.sh"], no CMD, USER 472, WORKDIR
#   /usr/share/grafana, EXPOSE 3000/tcp and no VOLUME equal upstream, plus
#   GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS. The upstream labels (maintainer,
#   source) are replaced by the labels below.
#
# Build (linux/amd64 only; no local build context is sent):
#   docker build --platform linux/amd64 -t grafana-cve:13.4.0-oss-r1 - < grafana/Dockerfile
# Supplementary public scan (run outside this repository):
#   trivy image --scanners vuln --pkg-types os,library --ignorefile '' \
#     --ignore-unfixed=false --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
#     --exit-code 1 grafana-cve:13.4.0-oss-r1
# CI also checks the image config, "grafana server -v" and "grafana cli
# --version" as uid 472 on a read-only root without network, the license and
# plugin files, and starts Grafana with the default configuration and a
# password made during the run until /api/health reports the database ok; it
# checks that no plugin failed to load, that the 15 data source plugins (tempo
# and prometheus among them) are listed as unsigned, that each of the 14
# backend processes answers /api/plugins/<id>/metrics, that tempo has no
# backend process, that a tempo data source forwards a request through the
# data source proxy (to Grafana's own /api/health) while /api/ds/query on it
# answers "Plugin unavailable", and that canvas is signed.
# Not verified: queries against real data sources other than the Tempo HTTP
# API through the proxy (Prometheus, Loki, SQL and cloud services), alerting,
# the frontend in a browser (including which Tempo views work without the
# backend), plugin installation, external databases, image rendering, TLS,
# Grafana's and the plugins' upstream test suites against the raised modules,
# and linux/arm64.
#
# Baseline: upstream 13.4.0, platform manifest
#   sha256:39ea0b320e028714b493a24fe8b3fc6223bbced72c3af22016fa485e74c0d2f5
#   (Trivy 0.76.2, DB 2026-12-10): 175 findings, all with a fixed version:
#   28 in Alpine libcrypto3, libssl3 3.5.9-r0, zlib 1.3.2-r1 and busybox,
#   busybox-binsh, ssl_client 1.37.0-r31; 8 in bin/grafana (stdlib go1.27.4,
#   golang.org/x/net v0.63.0); 139 in the plugin backends: tempo 11, influxdb
#   11, stackdriver 10, grafana-azure-monitor-datasource 8 and 9 in each of the
#   other 11 (stdlib go1.27.3 and go1.27.4, golang.org/x/net, x/crypto,
#   OpenTelemetry and, in tempo, github.com/grafana/tempo). This recipe: 0.
#   13.4.0 is the newest release. The newest 13.3 release, 13.3.3, scans 169
#   and also has github.com/openfga/openfga v1.18.3 in bin/grafana
#   (CVE-2026-137181, fixed in v1.23.0); raising it there does not compile
#   (OpenFGA v1.23.0 changed its logger interface, which 13.4.0 follows).
#
# UPKEEP (a new upstream tag, a new plugin, Go, Alpine or package release, or a new finding)
# The Alpine index keeps only the newest release of a package, so the
# package-list check fails as soon as Alpine publishes a newer one; then:
# 1. Upstream: find the newest release on https://github.com/grafana/grafana/releases
#    and scan docker.io/grafana/grafana:<version> as is (command above, on the
#    upstream tag). If it scans 0, the recipe is not needed: retire it (see
#    README, Upkeep).
# 2. Otherwise set the tag, commit (GitHub git/ref/tags API) and version tests
#    here and in the CI step, the tarball URL and SHA-256 (grafana.com API
#    /api/grafana/versions/<version>/packages, linux amd64 tar.gz), and compare
#    the Dockerfile and Makefile (build-go, GO_LDFLAGS) of the tag with the
#    stages below, and the image config (oras manifest fetch-config) with the
#    final stage.
# 3. Plugins: read the version of every plugin under data/plugins-bundled of
#    the tarball, and its commit and build settings with go version -m on its
#    backend; put each version, commit, executable and GOFIPS140 into the
#    plugin table and the allow list (here and in the CI step).
# 4. Use the newest Go release for the golang image and the newest digests of
#    the images (oras manifest fetch --descriptor <ref>); put every Alpine
#    package the scan names into "apk upgrade".
# 5. Start "go get" from the modules the scan of the new build names, at the
#    lowest release with the fix. Build: the go.mod and package-list checks
#    print the real changes; confirm them, copy them into the expected lists
#    below and into CHANGES above. Drop raises that upstream has already made.
# 6. Update every version in this header, Baseline included, set image.version
#    (new upstream: <version>-oss-r1; same upstream: raise rN), rebuild from an
#    empty context, scan, and open a pull request: CI runs the same build,
#    checks and scan without publishing.

# Release tarball: frontend, configuration and bundled plugins, as published.
FROM public.ecr.aws/docker/library/alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS tgz
ADD --checksum=sha256:536489fe267a1679697abd4b389223e0ed3a58a94837590ca4cf422ffe8c8d23 \
    https://dl.grafana.com/grafana/release/13.4.0/grafana_13.4.0_47910217634_linux_amd64.tar.gz /tmp/grafana.tar.gz
WORKDIR /tmp/grafana
RUN tar x -z -f /tmp/grafana.tar.gz --strip-components=1 \
 && rm /tmp/grafana.tar.gz \
 && test "$(cat VERSION)" = 13.4.0

# Grafana rebuilt from the v13.4.0 tag with Go 1.27.5 and golang.org/x/net raised.
FROM public.ecr.aws/docker/library/golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS go-base
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64 LC_ALL=C
# "path version" of every go.mod requirement, and every other non-empty go.mod line.
RUN cat > /usr/local/bin/gomod-lines <<'EOF' && chmod 0755 /usr/local/bin/gomod-lines
#!/bin/sh
set -eu
case "$1" in
  modules) awk '/^require \($/ { r = 1; next } r && /^\)$/ { r = 0; next }
                r && NF && !/^\/\// { print $1 " " $2; next } /^require [^(]/ { print $2 " " $3 }' go.mod | sort ;;
  others) awk '/^require \($/ { r = 1; next } r && /^\)$/ { r = 0; next } !r && NF && !/^require /' go.mod ;;
esac
EOF

FROM go-base AS grafana-build
ARG TARGETARCH
RUN <<'SH'
set -eu
test "$TARGETARCH" = amd64
test "$(go env GOVERSION)" = go1.27.5
git clone --quiet --depth 1 --branch v13.4.0 https://github.com/grafana/grafana /src/grafana
cd /src/grafana
test "$(git rev-parse HEAD)" = 4382f47d9e675888cc1d547a3c6dd559b255a358
gomod-lines modules > /tmp/mod-before
gomod-lines others > /tmp/modfile-before
go get golang.org/x/net@v0.64.0
go mod tidy
gomod-lines modules > /tmp/mod-after
{ comm -23 /tmp/mod-before /tmp/mod-after | sed 's/^/- /'
  comm -13 /tmp/mod-before /tmp/mod-after | sed 's/^/+ /'; } > /tmp/mod-diff
cat /tmp/mod-diff
SH
WORKDIR /src/grafana
# Exactly these requirements of the root module change; go directive, replace
# directives, go.work and every other file of the tag stay as they are.
RUN <<'SH'
set -eu
cat > /tmp/mod-expected <<'EOF'
- golang.org/x/crypto v0.59.0
- golang.org/x/net v0.63.0
+ golang.org/x/crypto v0.60.0
+ golang.org/x/net v0.64.0
EOF
diff /tmp/mod-expected /tmp/mod-diff
gomod-lines others | diff /tmp/modfile-before -
test "$(git status --porcelain --untracked-files=all | cut -c4- | tr '\n' ' ')" = "go.mod go.sum "
SH
# The Makefile target of the release build (make build-go: -trimpath,
# -buildvcs=false, ldflags main.version, main.commit, main.buildBranch and
# main.buildstamp from package.json and Git; no build tags, as the build info of
# the release binary shows).
RUN <<'SH'
set -eu
make build-go
./bin/grafana server -v | tee /tmp/version
grep -qx 'Version 13.4.0 (commit: 4382f47d9e675888cc1d547a3c6dd559b255a358, branch: HEAD)' /tmp/version
./bin/grafana cli --version | grep -qx 'grafana version 13.4.0'
go version -m bin/grafana > /tmp/buildinfo
head -1 /tmp/buildinfo | grep -qx 'bin/grafana: go1.27.5'
for dep in 'golang.org/x/net v0.64.0' 'golang.org/x/crypto v0.60.0'; do
  awk '$1 == "dep" { print $2 " " $3 }' /tmp/buildinfo | grep -qxF "$dep"
done
grep -qE '^\s+build\s+CGO_ENABLED=0$' /tmp/buildinfo
grep -qE '^\s+build\s+-trimpath=true$' /tmp/buildinfo
! grep -qE '^\s+build\s+-tags=' /tmp/buildinfo
mkdir -p /out/licenses
cp LICENSE LICENSING.md NOTICE.md /out/licenses/
mkdir -p /out/licenses/source/grafana
cp go.mod go.sum /out/licenses/source/grafana/
SH

# Bundled data source plugin backends, rebuilt from the plugin repositories at
# the tags of the versions in the release tarball, with Go 1.27.5 and raised
# Go modules.
FROM go-base AS plugins-build
# id, repository (github.com/grafana/<repository>), version (tag v<version>),
# tag commit, executable, GOFIPS140 of the upstream build (- for none), raised
# modules (- for none).
RUN cat > /tmp/plugins <<'EOF'
cloudwatch grafana-cloudwatch-datasource 12.11.5 f2ab08b22bedc0de998c7273f3f211d762f31ae2 gpx_grafana_cloudwatch_datasource - golang.org/x/net@v0.64.0
elasticsearch grafana-elasticsearch-datasource 12.9.7 09931a19ab4f3e12a414fd051e143a41fcb65a28 gpx_grafana_elasticsearch_datasource - golang.org/x/net@v0.64.0
grafana-azure-monitor-datasource grafana-azure-monitor-datasource 13.1.1 73d17c843a5cba9ca08aefc4b6c31f2d56054aa2 gpx_grafana-azure-monitor-datasource - golang.org/x/net@v0.64.0
grafana-postgresql-datasource grafana-postgresql-datasource 14.0.0 78a9a9e40448ce55842b9040717b320cacc006ec gpx_grafana_postgresql_datasource - golang.org/x/net@v0.64.0
grafana-pyroscope-datasource grafana-pyroscope-datasource 13.0.11 bf64afd09e06b8f81b7b39cb602aa4015d2c402e gpx_grafana-pyroscope-datasource - golang.org/x/net@v0.64.0
influxdb grafana-influxdb-datasource 13.2.0 012693c206e196e76c3af5b62d601f6e3b88fdfe gpx_grafana_influxdb_datasource - go.opentelemetry.io/otel/sdk@v1.47.0,go.opentelemetry.io/otel/trace@v1.47.0,golang.org/x/net@v0.64.0
jaeger grafana-jaeger-datasource 13.0.9 d4341ae98525d97919b2005f014d2123eee1cf47 gpx_grafana-jaeger-datasource - golang.org/x/net@v0.64.0
loki grafana-loki-datasource 13.2.6 1f717058817bc8f1e959135d08980ed31540fc77 gpx_grafana-loki-datasource v1.26.0 golang.org/x/net@v0.64.0
mssql grafana-mssql-datasource 13.1.0 76021d71db9d8f2b613ae80eb84f72888504fa41 gpx_grafana-mssql-datasource - golang.org/x/net@v0.64.0
mysql grafana-mysql-datasource 13.1.8 86e8be28201b930fd14e188e62da452d2ae1098e gpx_grafana-mysql-datasource - golang.org/x/net@v0.64.0
opentsdb grafana-opentsdb-datasource 13.0.9 58cb1ba06a7c0426bedd10bc12a2c5c4a31fd276 gpx_grafana-opentsdb-datasource - golang.org/x/net@v0.64.0
prometheus grafana-prometheus-datasource 13.3.2 6448787d9fd564f5b8c7b257185d68b5a16bb846 gpx_grafana-prometheus-datasource v1.26.0 golang.org/x/net@v0.64.0
stackdriver grafana-cloudmonitoring-datasource 12.6.7 6037051951b129e8e71bb848d7afbec1e89b1e41 gpx_grafana_cloudmonitoring_datasource - golang.org/x/net@v0.64.0
tempo grafana-tempo-datasource 13.5.1 e6c84c7cedd6428655ff365598e7f118255aa443 gpx_grafana-tempo-datasource v1.26.0 golang.org/x/net@v0.64.0
zipkin grafana-zipkin-datasource 12.4.13 7b2951fe6b6ca5cb215754542f33aa0550b744a9 gpx_grafana-zipkin-datasource - golang.org/x/net@v0.64.0
EOF
COPY --from=tgz /tmp/grafana/data/plugins-bundled /tmp/bundled
RUN <<'SH'
set -eu
: > /tmp/mod-diff
while read -r id repo version commit exe fips modules; do
  src="/src/$id"
  git clone --quiet --depth 1 --branch "v$version" "https://github.com/grafana/$repo" "$src"
  cd "$src"
  test "$(git rev-parse HEAD)" = "$commit"
  grep -q "^  \"version\": \"$version\",$" package.json
  grep -q "\"executable\": \"$exe\"" src/plugin.json
  # The tag holds the Go sources upstream built the shipped backend from
  # (go_plugin_build_manifest of the plugin in the release tarball).
  sed 's/^\([0-9a-f]*\):/\1  /' "/tmp/bundled/$id/go_plugin_build_manifest" | sha256sum -c --quiet
  gomod-lines modules > /tmp/mod-before
  gomod-lines others > "/tmp/modfile-before-$id"
  if [ "$modules" != - ]; then
    go get $(echo "$modules" | tr ',' ' ')
    go mod tidy
  fi
  gomod-lines modules > /tmp/mod-after
  { comm -23 /tmp/mod-before /tmp/mod-after | sed "s|^|$id - |"
    comm -13 /tmp/mod-before /tmp/mod-after | sed "s|^|$id + |"; } >> /tmp/mod-diff
done < /tmp/plugins
cat /tmp/mod-diff
SH
# Exactly these requirements change; go directives, replace directives and
# every other file of the tags stay as they are.
RUN <<'SH'
set -eu
cat > /tmp/mod-expected <<'EOF'
cloudwatch - golang.org/x/crypto v0.59.0
cloudwatch - golang.org/x/net v0.62.0
cloudwatch + golang.org/x/crypto v0.60.0
cloudwatch + golang.org/x/net v0.64.0
elasticsearch - golang.org/x/crypto v0.59.0
elasticsearch - golang.org/x/net v0.62.0
elasticsearch + golang.org/x/crypto v0.60.0
elasticsearch + golang.org/x/net v0.64.0
grafana-azure-monitor-datasource - golang.org/x/crypto v0.59.0
grafana-azure-monitor-datasource - golang.org/x/net v0.62.0
grafana-azure-monitor-datasource + golang.org/x/crypto v0.60.0
grafana-azure-monitor-datasource + golang.org/x/net v0.64.0
grafana-postgresql-datasource - golang.org/x/net v0.63.0
grafana-postgresql-datasource + golang.org/x/net v0.64.0
grafana-pyroscope-datasource - golang.org/x/net v0.62.0
grafana-pyroscope-datasource - golang.org/x/text v0.43.0
grafana-pyroscope-datasource + golang.org/x/net v0.64.0
grafana-pyroscope-datasource + golang.org/x/text v0.44.0
influxdb - go.opentelemetry.io/otel v1.45.0
influxdb - go.opentelemetry.io/otel/metric v1.45.0
influxdb - go.opentelemetry.io/otel/sdk v1.45.0
influxdb - go.opentelemetry.io/otel/trace v1.45.0
influxdb - golang.org/x/net v0.63.0
influxdb + go.opentelemetry.io/otel v1.47.0
influxdb + go.opentelemetry.io/otel/log v1.47.0
influxdb + go.opentelemetry.io/otel/metric v1.47.0
influxdb + go.opentelemetry.io/otel/sdk v1.47.0
influxdb + go.opentelemetry.io/otel/trace v1.47.0
influxdb + golang.org/x/net v0.64.0
jaeger - golang.org/x/net v0.63.0
jaeger + golang.org/x/net v0.64.0
loki - golang.org/x/crypto v0.59.0
loki - golang.org/x/net v0.63.0
loki + golang.org/x/crypto v0.60.0
loki + golang.org/x/net v0.64.0
mssql - golang.org/x/crypto v0.59.0
mssql - golang.org/x/net v0.62.0
mssql + golang.org/x/crypto v0.60.0
mssql + golang.org/x/net v0.64.0
mysql - golang.org/x/net v0.62.0
mysql - golang.org/x/sys v0.49.0
mysql - golang.org/x/text v0.43.0
mysql + golang.org/x/net v0.64.0
mysql + golang.org/x/sys v0.50.0
mysql + golang.org/x/text v0.44.0
opentsdb - golang.org/x/net v0.62.0
opentsdb - golang.org/x/text v0.43.0
opentsdb + golang.org/x/net v0.64.0
opentsdb + golang.org/x/text v0.44.0
prometheus - golang.org/x/net v0.63.0
prometheus + golang.org/x/net v0.64.0
stackdriver - golang.org/x/crypto v0.58.0
stackdriver - golang.org/x/net v0.62.0
stackdriver - golang.org/x/sys v0.49.0
stackdriver - golang.org/x/text v0.43.0
stackdriver + golang.org/x/crypto v0.60.0
stackdriver + golang.org/x/net v0.64.0
stackdriver + golang.org/x/sys v0.50.0
stackdriver + golang.org/x/text v0.44.0
tempo - golang.org/x/net v0.62.0
tempo - golang.org/x/sys v0.49.0
tempo - golang.org/x/text v0.43.0
tempo + golang.org/x/net v0.64.0
tempo + golang.org/x/sys v0.50.0
tempo + golang.org/x/text v0.44.0
zipkin - golang.org/x/net v0.62.0
zipkin - golang.org/x/sys v0.49.0
zipkin - golang.org/x/text v0.43.0
zipkin + golang.org/x/net v0.64.0
zipkin + golang.org/x/sys v0.50.0
zipkin + golang.org/x/text v0.44.0
EOF
diff /tmp/mod-expected /tmp/mod-diff
while read -r id repo version commit exe fips modules; do
  cd "/src/$id"
  gomod-lines others | diff "/tmp/modfile-before-$id" -
  status="$(git status --porcelain --untracked-files=all | cut -c4- | tr '\n' ' ')"
  if [ "$modules" = - ]; then test -z "$status"; else test "$status" = "go.mod go.sum "; fi
done < /tmp/plugins
SH
# The flags of the plugin SDK build (mage build:linux: CGO_ENABLED=0,
# -tags arrow_json_stdlib, -ldflags "-w -s -extldflags -static" with the
# buildinfo, pluginID and version variables), GOFIPS140 as in the plugin's
# Magefile. The build time in buildInfoJSON is the commit time of the tag.
RUN <<'SH'
set -eu
while read -r id repo version commit exe fips modules; do
  cd "/src/$id"
  stamp="$(git log -1 --format=%ct)000"
  if [ "$fips" != - ]; then export GOFIPS140="$fips"; else unset GOFIPS140; fi
  bin="/out/plugins/$id/${exe}_linux_amd64"
  go build -o "$bin" -tags arrow_json_stdlib \
    -ldflags "-w -s -extldflags \"-static\" -X 'github.com/grafana/grafana-plugin-sdk-go/build/buildinfo.buildInfoJSON={\"time\":$stamp,\"pluginID\":\"$id\",\"version\":\"$version\"}' -X 'main.pluginID=$id' -X 'main.version=$version'" \
    ./pkg
  go version -m "$bin" > /tmp/buildinfo
  head -1 /tmp/buildinfo | grep -qx "$bin: go1.27.5"
  grep -qE "^\s+build\s+vcs\.revision=$commit$" /tmp/buildinfo
  # Go 1.27.5 names the frozen v1.26.0 module v1.26.0-cd900eea in the build info.
  if [ "$fips" != - ]; then grep -qE "^\s+build\s+GOFIPS140=$fips(-[0-9a-f]{8})?$" /tmp/buildinfo; fi
  for dep in $(echo "$modules" | tr ',' ' '); do
    [ "$dep" = - ] && continue
    awk '$1 == "dep" { print $2 "@" $3 }' /tmp/buildinfo | grep -qxF "$dep"
  done
  mkdir -p "/out/licenses/source/plugins/$id"
  cp go.mod go.sum "/out/licenses/source/plugins/$id/"
done < /tmp/plugins
cp /tmp/plugins /out/plugins.txt
SH

# Tarball contents with the rebuilt Go binaries in place.
FROM tgz AS tgz-builder
COPY --from=grafana-build /src/grafana/bin/grafana /tmp/new/grafana
COPY --from=plugins-build /tmp/plugins /tmp/new/plugins.txt
COPY --from=plugins-build /out/plugins /tmp/new/plugins
RUN <<'SH'
set -eu
./bin/grafana server -v | grep -q '^Version 13.4.0 '
# Overwrite the binaries in place, so owner and mode stay as in the tarball.
stat -c '%a %u:%g' bin/grafana > /tmp/stat-before
cat /tmp/new/grafana > bin/grafana
stat -c '%a %u:%g' bin/grafana | diff /tmp/stat-before -
./bin/grafana server -v | grep -qx 'Version 13.4.0 (commit: 4382f47d9e675888cc1d547a3c6dd559b255a358, branch: HEAD)'
while read -r id repo version commit exe fips modules; do
  dir="data/plugins-bundled/$id"
  grep -q "\"version\": \"$version\"" "$dir/plugin.json"
  test "$(ls "$dir" | grep '^gpx_')" = "${exe}_linux_amd64"
  # Every file of the plugin is listed with its hash in the signed manifest of
  # the release (CRLF lines), and all except the backend binary stay unchanged.
  tr -d '\r' < "$dir/MANIFEST.txt" |
    sed -n '/^  "files": {$/,/^  }/s/^    "\(.*\)": "\([0-9a-f]*\)",\{0,1\}$/\2  \1/p' > /tmp/manifest
  test "$(wc -l < /tmp/manifest)" = "$(cd "$dir" && find . -type f ! -name MANIFEST.txt | wc -l)"
  ( cd "$dir" && sha256sum -c /tmp/manifest | { ! grep -v ": OK$"; } )
  cat "/tmp/new/plugins/$id/${exe}_linux_amd64" > "$dir/${exe}_linux_amd64"
  # The signature does not cover the rebuilt backend: drop it. The plugin is
  # then unsigned and loads because it is listed in
  # GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS (see the final stage).
  rm "$dir/MANIFEST.txt"
done < /tmp/new/plugins.txt
test "$(ls data/plugins-bundled | tr '\n' ' ')" = "canvas cloudwatch elasticsearch grafana-azure-monitor-datasource grafana-postgresql-datasource grafana-pyroscope-datasource influxdb jaeger loki mssql mysql opentsdb prometheus stackdriver tempo zipkin "
test -f data/plugins-bundled/canvas/MANIFEST.txt
rm -rf /tmp/new /tmp/manifest /tmp/stat-before
SH

# The stages below follow the final-alpine target of the upstream Dockerfile at
# the tag, with the tarball stage above as source of the files.
FROM public.ecr.aws/docker/library/alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS grafana-assets
ENV GF_PATHS_HOME="/usr/share/grafana"
WORKDIR $GF_PATHS_HOME
COPY --from=tgz-builder /tmp/grafana/bin/grafana ./bin/
COPY --from=tgz-builder /tmp/grafana/public ./public
COPY --from=tgz-builder /tmp/grafana/LICENSE ./

FROM public.ecr.aws/docker/library/alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS grafana-plugins
ENV GF_PATHS_HOME="/usr/share/grafana"
WORKDIR $GF_PATHS_HOME
RUN --mount=type=bind,from=tgz-builder,source=/tmp/grafana/data/plugins-bundled,target=/mnt/plugins-bundled \
    mkdir -p data/plugins-bundled \
 && cp -a /mnt/plugins-bundled/. ./data/plugins-bundled/ \
 && chown -R 472:0 data/plugins-bundled \
 && chmod -R 777 data/plugins-bundled

FROM public.ecr.aws/docker/library/alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
ARG TARGETARCH
ARG GF_UID="472"
ARG GF_GID="0"
ENV PATH="/usr/share/grafana/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    GF_PATHS_CONFIG="/etc/grafana/grafana.ini" \
    GF_PATHS_DATA="/var/lib/grafana" \
    GF_PATHS_HOME="/usr/share/grafana" \
    GF_PATHS_LOGS="/var/log/grafana" \
    GF_PATHS_PLUGINS="/var/lib/grafana/plugins" \
    GF_PATHS_PROVISIONING="/etc/grafana/provisioning" \
    GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS="cloudwatch,elasticsearch,grafana-azure-monitor-datasource,grafana-postgresql-datasource,grafana-pyroscope-datasource,influxdb,jaeger,loki,mssql,mysql,opentsdb,prometheus,stackdriver,tempo,zipkin"
WORKDIR $GF_PATHS_HOME
# glibc support for Alpine x86_64, the same build and files as upstream.
ADD --checksum=sha256:708e4413b5ebfee30d32415b9eefb100b0abc9a75610e75ccbbb27737ed0139c \
    https://dl.grafana.com/glibc/glibc-bin-2.40.tar.gz /tmp/glibc-bin-2.40.tar.gz
RUN <<'SH'
set -eu
test "$TARGETARCH" = amd64
test "$(cat /etc/alpine-release)" = 3.24.4
apk info -v | sort > /tmp/apk-before
cp /etc/apk/world /tmp/apk-world-before
links() { find /bin /sbin /usr/bin /usr/sbin -maxdepth 1 -type l -exec stat -c %N {} + | sort; }
links > /tmp/links-before
sha256sum /etc/passwd /etc/group /etc/shadow > /tmp/accounts-before
# The packages of the upstream image; "upgrade" for the base packages with
# findings. The exact versions are enforced by the package-list check below,
# which fails when the index moves. --no-scripts: the busybox post-upgrade
# script would add a klogd account that the upstream image does not have; the
# applet links it re-creates are unchanged (checked below).
apk upgrade --no-cache --no-scripts busybox busybox-binsh ssl_client libcrypto3 libssl3 zlib
sha256sum -c -s /tmp/accounts-before
links | diff /tmp/links-before -
apk add --no-cache ca-certificates bubblewrap curl tzdata musl-utils
apk info -v | sort > /tmp/apk-after
{ comm -23 /tmp/apk-before /tmp/apk-after | sed 's/^/- /'
  comm -13 /tmp/apk-before /tmp/apk-after | sed 's/^/+ /'; } > /tmp/apk-diff
cat > /tmp/apk-expected <<'EOF'
- busybox-1.37.0-r31
- busybox-binsh-1.37.0-r31
- libcrypto3-3.5.9-r0
- libssl3-3.5.9-r0
- ssl_client-1.37.0-r31
- zlib-1.3.2-r1
+ brotli-libs-1.2.1-r0
+ bubblewrap-0.12.0-r0
+ busybox-1.37.0-r32
+ busybox-binsh-1.37.0-r32
+ c-ares-1.34.9-r0
+ ca-certificates-20261020-r0
+ curl-8.23.0-r0
+ libcap2-2.78-r0
+ libcrypto3-3.5.10-r0
+ libcurl-8.23.0-r0
+ libidn2-2.3.8-r0
+ libpsl-0.21.5-r3
+ libssl3-3.5.10-r0
+ libunistring-1.4.2-r0
+ nghttp2-libs-1.70.0-r0
+ ssl_client-1.37.0-r32
+ tzdata-2026f-r0
+ zlib-1.4-r0
+ zstd-libs-1.6.0-r1
EOF
diff /tmp/apk-expected /tmp/apk-diff
{ cat /tmp/apk-world-before; printf '%s\n' bubblewrap ca-certificates curl tzdata; } | sort | diff - /etc/apk/world
tar zxf /tmp/glibc-bin-2.40.tar.gz -C / \
  usr/glibc-compat/lib/ld-linux-x86-64.so.2 \
  usr/glibc-compat/lib/libc.so.6 \
  usr/glibc-compat/lib/libdl.so.2 \
  usr/glibc-compat/lib/libm.so.6 \
  usr/glibc-compat/lib/libpthread.so.0 \
  usr/glibc-compat/lib/librt.so.1 \
  usr/glibc-compat/lib/libresolv.so.2
mkdir /lib64
ln -s /usr/glibc-compat/lib/ld-linux-x86-64.so.2 /lib64
rm -rf /tmp/apk-* /tmp/links-before /tmp/accounts-before /tmp/glibc-bin-2.40.tar.gz /var/cache/apk/*
test -z "$(ls -A /tmp)"
SH
COPY --from=tgz-builder /tmp/grafana/conf ./conf
RUN if [ ! "$(getent group "$GF_GID")" ]; then \
      addgroup -S -g $GF_GID grafana; \
    fi && \
    GF_GID_NAME=$(getent group $GF_GID | cut -d':' -f1) && \
    mkdir -p "$GF_PATHS_HOME/.aws" && \
    adduser -S -u $GF_UID -G "$GF_GID_NAME" grafana && \
    mkdir -p "$GF_PATHS_PROVISIONING/datasources" \
      "$GF_PATHS_PROVISIONING/dashboards" \
      "$GF_PATHS_PROVISIONING/notifiers" \
      "$GF_PATHS_PROVISIONING/plugins" \
      "$GF_PATHS_PROVISIONING/access-control" \
      "$GF_PATHS_PROVISIONING/alerting" \
      "$GF_PATHS_LOGS" \
      "$GF_PATHS_PLUGINS" \
      "$GF_PATHS_HOME/data/plugins-bundled" \
      "$GF_PATHS_DATA" && \
    cp conf/sample.ini "$GF_PATHS_CONFIG" && \
    cp conf/ldap.toml /etc/grafana/ldap.toml && \
    chown -R "grafana:$GF_GID_NAME" "$GF_PATHS_DATA" "$GF_PATHS_HOME/.aws" "$GF_PATHS_LOGS" "$GF_PATHS_PLUGINS" "$GF_PATHS_PROVISIONING" "$GF_PATHS_HOME/data/plugins-bundled" && \
    chmod -R 777 "$GF_PATHS_DATA" "$GF_PATHS_HOME/.aws" "$GF_PATHS_LOGS" "$GF_PATHS_PLUGINS" "$GF_PATHS_PROVISIONING" "$GF_PATHS_HOME/data/plugins-bundled"
COPY --link --from=grafana-assets /usr/share/grafana /usr/share/grafana
COPY --link --from=grafana-plugins /usr/share/grafana/data /usr/share/grafana/data
# License texts and the module files of the rebuilt binaries (see LICENSE NOTES).
COPY --from=grafana-build /out/licenses/ /usr/share/licenses/grafana/
COPY --from=plugins-build /out/licenses/source/plugins/ /usr/share/licenses/grafana/source/plugins/
COPY --from=plugins-build /out/plugins.txt /usr/share/licenses/grafana/source/plugins/plugins.txt
COPY --chmod=0644 <<'EOF' /usr/share/licenses/grafana/SOURCE
The Go binaries in this image are rebuilt from source; they are not the
upstream release binaries. No program source file is changed.

/usr/share/grafana/bin/grafana: https://github.com/grafana/grafana, tag
v13.4.0, commit 4382f47d9e675888cc1d547a3c6dd559b255a358, built with Go 1.27.5
after raising golang.org/x/net with go get and go mod tidy. source/grafana/
holds the go.mod and go.sum it was built with.

/usr/share/grafana/data/plugins-bundled/*/gpx_*_linux_amd64 (all bundled data
source plugins): https://github.com/grafana/<repository>, tag v<version>, at the
commit listed in source/plugins/plugins.txt (id, repository, version, commit,
executable, GOFIPS140, raised modules), built with Go 1.27.5 after raising the
listed modules with go get and go mod tidy. source/plugins/<id>/ holds the
go.mod and go.sum each backend was built with. These plugins are unsigned.

The tags, these module files and the public Go module proxy give the complete
source of the rebuilt binaries; whoever redistributes this image stays
responsible for that source remaining available.
Modified December 2026 (recipe version 13.4.0-oss-r1; the image label
org.opencontainers.image.revision names the recipe commit).

The frontend, the configuration and the plugin frontends are unmodified files
of the release tarball
https://dl.grafana.com/grafana/release/13.4.0/grafana_13.4.0_47910217634_linux_amd64.tar.gz
Upstream built the frontend of that tarball from commit
e360c799eda31299e1a21c9c4054af28750ded35 of its branch release-13.4.0#patched,
not from the tag v13.4.0; this image names no other source for it.

Build recipe: https://github.com/ppippi-dev/docker-images-for-cve (grafana/Dockerfile).
License: AGPL-3.0-only (LICENSE), with the Apache-2.0 parts listed in
LICENSING.md; each plugin keeps its LICENSE file in its plugin directory
(cloudwatch: Apache-2.0, the others: AGPL-3.0-only).
EOF
RUN grafana server -v | sed -e 's/Version //' > /.grafana-version
RUN chmod 644 /.grafana-version
COPY --from=grafana-build --chmod=0775 /src/grafana/packaging/docker/run.sh /run.sh

# LAST STEP: the tempo data source plugin without its backend.
# The rebuilt tempo backend scans two findings that no module raise removes
# (see SCAN SCOPE), so this step removes it and marks the plugin as frontend
# only ("backend": false, no "executable" in its plugin.json). Delete this step
# to keep the rebuilt backend; nothing else in this file depends on it.
# What works: Grafana loads the plugin (unsigned, like the other rebuilt
# plugins) and its frontend, Tempo data sources can be added and provisioned,
# and the data source proxy /api/datasources/proxy/uid/<uid>/<path> forwards
# HTTP requests to the Tempo API with the data source's URL, authentication
# and headers (for example api/v2/traces/<trace id>, api/search, api/echo).
# What does not: everything Grafana runs in the plugin backend. Data source
# queries (/api/ds/query; in Explore and dashboards the trace view, TraceQL
# search and metrics, the service graph) and the data source health check
# (Save & test) answer "Plugin unavailable"; plugin resource calls
# (/api/datasources/uid/<uid>/resources/...), alert rules and recorded queries
# on Tempo and /api/plugins/tempo/metrics fail.
RUN <<'SH'
set -eu
dir=/usr/share/grafana/data/plugins-bundled/tempo
exe=gpx_grafana-tempo-datasource
grep -qx "    \"executable\": \"$exe\"," "$dir/plugin.json"
grep -qx '    "backend": true,' "$dir/plugin.json"
rm "$dir/${exe}_linux_amd64"
# Rewrite in place, so owner and mode stay as for the other plugin files.
stat -c '%a %u:%g' "$dir/plugin.json" > /tmp/stat-before
sed -e "/^    \"executable\": \"$exe\",\$/d" -e 's/^    "backend": true,$/    "backend": false,/' \
  "$dir/plugin.json" > /tmp/plugin.json
cat /tmp/plugin.json > "$dir/plugin.json"
stat -c '%a %u:%g' "$dir/plugin.json" | diff /tmp/stat-before -
test "$(grep -c '"executable"' "$dir/plugin.json")" = 0
grep -qx '    "backend": false,' "$dir/plugin.json"
test -z "$(ls "$dir" | grep '^gpx_')"
cat >> /usr/share/licenses/grafana/SOURCE <<'EOF'

The tempo plugin is included without its backend: its rebuilt
gpx_grafana-tempo-datasource_linux_amd64 (listed in source/plugins/plugins.txt)
is removed and its plugin.json says "backend": false without "executable".
EOF
rm /tmp/plugin.json /tmp/stat-before
test -z "$(ls -A /tmp)"
SH
LABEL org.opencontainers.image.source="https://github.com/ppippi-dev/docker-images-for-cve" \
      org.opencontainers.image.version="13.4.0-oss-r1" \
      org.opencontainers.image.licenses="AGPL-3.0-only AND Apache-2.0" \
      org.opencontainers.image.base.name="public.ecr.aws/docker/library/alpine:3.24.4" \
      org.opencontainers.image.base.digest="sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf" \
      org.opencontainers.image.description="Grafana OSS 13.4.0 with Grafana and the bundled data source plugin backends rebuilt from their upstream tags with Go 1.27.5 and raised Go modules; the rebuilt plugins are unsigned; requires a fresh vulnerability scan before use"
EXPOSE 3000
USER "$GF_UID"
ENTRYPOINT [ "/run.sh" ]
