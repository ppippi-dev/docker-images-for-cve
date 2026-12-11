# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# LICENSE NOTES
# Rebuild of Grafana Tempo 3.1.2 for linux/amd64. /tempo is built in this file
# from the public v3.1.2 tag (commit 91520114b4bf77bb168c53c2e9f02ec4f3462035)
# with Go 1.27.5, with the dependency versions raised that are listed under
# CHANGES and with one program source file, modules/distributor/receiver/shim.go,
# changed by the diff of upstream commit dfe21cec8 of the main branch (see
# CHANGES). It is not the upstream release binary. The image contains
# components under several licenses:
# - Tempo is AGPL-3.0-only; pkg/tempopb (compiled into /tempo) is Apache-2.0
#   (LICENSING.md of the tag). AGPL-3.0 requires anyone who conveys this
#   image to provide the Corresponding Source of /tempo under the same license
#   (section 6), and anyone who runs a modified version for users over a network
#   to offer them that source (section 13). To that end the image carries,
#   under /usr/share/licenses/tempo/: the full AGPL-3.0 text (LICENSE),
#   LICENSING.md, the Apache-2.0 text of pkg/tempopb (LICENSE_APACHE2), the
#   go.mod and go.sum the binary was built with, source.diff (the change of the
#   program source against the tag, outside go.mod, go.sum and vendor/), and
#   SOURCE, which names the upstream tag and commits, states that the binary is
#   a rebuild with raised dependencies and one backported source change, and
#   points to this recipe. The tag, source.diff, the two module files and the
#   public Go module proxy give the complete source; this Dockerfile is the
#   build script. The binary also records the commit (vcs.revision, with
#   vcs.modified=true for the changed files) in its Go build info.
# - /tempo includes about 400 third-party Go modules under their own licenses,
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
# - Change open source at Dockerfile level only: rebuild the upstream tag with a
#   fixed toolchain and raise vulnerable dependency versions with go get, go mod
#   tidy and go mod vendor. A program source file changes only where a raised
#   dependency requires it, and only by the diff of a named upstream commit for
#   that file, fetched and applied in the build and checked by the blob hash of
#   the result; no other program source file differs from the tag (checked
#   below). Never write source changes of your own.
# - No local COPY/ADD, host-directory build mounts, private package indexes or
#   secret-valued ARG/ENV. Build from stdin with an empty context (command below).
# - Keep test files, reports and exported images outside this repository;
#   functional checks live in .github/workflows/build-images.yml. Never use
#   CVE ignores, severity filtering or --ignore-unfixed to claim a clean image.
# - Re-scan every candidate with a fresh vulnerability DB and retain all findings.
#   No runtime/compiler exceptions: every component must satisfy CVSS v3 = 0.
#   Any v3 score > 0, unknown/malformed assessment, or scanner error blocks.
# - Preserve upstream license notices; an image contains multiple licenses.
# - image.version is <upstream>-<variant>-rN (3.1.2-oss-r1). Main publishes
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
# CHANGES AGAINST THE UPSTREAM IMAGE (docker.io/grafana/tempo:3.1.2), and nothing else
# - /tempo is rebuilt from the v3.1.2 tag with Go 1.27.5 (upstream: Go 1.27.4)
#   and the same build as upstream's "make exe" (CGO_ENABLED=0, GOAMD64=v2,
#   -mod vendor, -ldflags "-X main.Branch=HEAD -X main.Revision=91520114b
#   -X main.Version=v3.1.2 -w"), so --version reports v3.1.2 at revision
#   91520114b and go1.27.5.
# - Go modules raised with go get, then go mod tidy and go mod vendor. Raised
#   for findings:
#     golang.org/x/net                                 v0.62.0  -> v0.64.0
#     go.opentelemetry.io/collector/config/configgrpc  v0.153.0 -> v1.71.0
#     go.opentelemetry.io/collector/config/confighttp  v0.153.0 -> v1.71.0
#   configgrpc and confighttp v1.71.0 need the v1.71.0/v0.165.0 Collector
#   modules, and the Collector Contrib modules of the tag do not build against
#   those. So every OpenTelemetry Collector and Collector Contrib module that
#   Tempo requires directly is set to the version the main branch requires at
#   upstream commit f3bfd4e9527139fe4bba7fb36059c4e056acef98 ("fix(deps):
#   update opentelemetry-collector (#8373)", which moved main to configgrpc and
#   confighttp v1.71.0): Collector v1.71.0/v0.165.0, Contrib v0.164.1, ottl
#   v1.3.1 and kafkareceiver v0.161.0. deltatocumulativeprocessor, which
#   prometheus storage/remote imports, is set to v0.161.0, as there. go mod
#   tidy then raises the other requirements to the minimum versions these
#   need (golang.org/x/crypto v0.59.0 -> v0.60.0 among them). In all, 179
#   requirements change version, 12 are added and one is dropped
#   (GoogleCloudPlatform/opentelemetry-operations-go/detectors/gcp); apart
#   from x/net and x/crypto no new version is above the one main requires at
#   f3bfd4e95. The complete list (module, tag version, new version; "-" as
#   new version for a dropped module, an empty tag version for an added one)
#   is the expected list in the build stage below; the build fails if go.mod
#   differs from it. The go directive and replace directives keep their
#   upstream values. One of them, the tag's replace of k8s.io/client-go by
#   v0.36.3, keeps the binary at client-go v0.36.3 although the requirement
#   now reads v0.37.1, next to k8s.io/apimachinery v0.37.1; main has dropped
#   that replace and uses one version for both. The pair builds; its use at
#   run time is not tested here.
# - Program source: modules/distributor/receiver/shim.go gets the diff of
#   upstream commit dfe21cec83d249c8e3244446e1a5678df9eecfc2 ("chore: upgrade
#   OTEL Core and contrib to v1.67.0/v0.161.0 (#8219)", main branch) for that
#   file: 3 lines replaced. In the raised receivers, IncludeMetadata of the
#   zipkin receiver is reached through its ServerConfig field and ThriftHTTP of
#   the jaeger receiver through its Protocols field; the shim of the tag does
#   not compile against them. The shim still sets the same option
#   (IncludeMetadata = true) on the same receivers. The commit also adds a test
#   file and a changelog entry, which are not applied. Only go.mod, go.sum,
#   vendor/ and this file differ from the tag (checked below).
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
#   docker build --platform linux/amd64 -t tempo-cve:3.1.2-oss-r1 - < tempo/Dockerfile
# Supplementary public scan (run outside this repository):
#   trivy image --scanners vuln --pkg-types os,library --ignorefile '' \
#     --ignore-unfixed=false --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
#     --exit-code 1 tempo-cve:3.1.2-oss-r1
# CI also checks the image config, --version as uid 10001 on a read-only root
# without network, the module files and source.diff in the image, and starts
# Tempo with a local-storage configuration written during the run until /ready
# answers, sends one span over OTLP/HTTP and reads it back by its trace ID.
# Tempo's own tests of ./modules/distributor/... (the receiver shim included)
# pass against the raised modules; CI does not run them.
# Not verified: the zipkin, jaeger and kafka receivers and OTLP/gRPC at
# runtime, object-storage backends (S3, GCS, Azure), the metrics generator,
# memberlist clustering and microservice targets, TLS, Tempo's test suites of
# other packages against the raised modules, and linux/arm64.
#
# Baseline: upstream 3.1.2, platform manifest
#   sha256:0bbb23581e6fae1f08479ecf5cca5de12d516570e27947f6b785eb8c077f2c2d
#   (Trivy 0.76.2, DB 2026-12-10): 13 findings, all with a fixed version:
#   3 in Debian 12 tzdata 2026b-0+deb12u1 and 10 in /tempo: stdlib go1.27.4 (6),
#   x/net v0.62.0 (2), and GHSA-vf52-ppm4-c35w in config/configgrpc and
#   config/confighttp v0.153.0 of go.opentelemetry.io/collector (1 each, fixed
#   in 1.71.0). 3.1.2 is the newest release.
#   This rebuild (same Trivy and DB): 0 findings.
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
# 5. Source change: when the new tag requires configgrpc and confighttp v1.71.0
#    or later, drop the shim.go change, the Collector raises and their checks
#    (source.diff, the blob hash and the file-set check go back to go.mod,
#    go.sum and vendor/ only). Otherwise the blob check fails when shim.go of
#    the new tag differs; apply the diff of dfe21cec8 again only if it still
#    applies unchanged, take the new blob hash from "git hash-object", and
#    rerun go test ./modules/distributor/... in the build stage.
# 6. Update every version in this header, Baseline included, set image.version
#    (new upstream: <version>-oss-r1; same upstream: raise rN), rebuild from an
#    empty context, scan, and open a pull request: CI runs the same build,
#    checks and scan without publishing.

FROM public.ecr.aws/docker/library/golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS build
ARG TARGETARCH
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v2 LC_ALL=C
RUN <<'SH'
set -eu
test "$TARGETARCH" = amd64
test "$(go env GOVERSION)" = go1.27.5
git clone --quiet --depth 1 --branch v3.1.2 https://github.com/grafana/tempo /src
cd /src
test "$(git rev-parse HEAD)" = 91520114b4bf77bb168c53c2e9f02ec4f3462035
test "$(git rev-parse --short=9 HEAD)" = 91520114b
test "$(cat VERSION)" = 3.1.2
# "path version" of every requirement, and every other non-empty go.mod line.
modules() {
  awk '/^require \($/ { r = 1; next } r && /^\)$/ { r = 0; next }
       r && NF { print $1 " " $2; next } /^require [^(]/ { print $2 " " $3 }' go.mod | sort
}
others() { awk '/^require \($/ { r = 1; next } r && /^\)$/ { r = 0; next } !r && NF && !/^require /' go.mod; }
modules > /tmp/mod-before
others > /tmp/modfile-before

# Backport: the shim.go part of upstream commit dfe21cec8 (main branch), which
# adapts the receiver shim to the raised Collector Contrib receivers.
backport=dfe21cec83d249c8e3244446e1a5678df9eecfc2
shim=modules/distributor/receiver/shim.go
git fetch --quiet --depth 2 origin "$backport"
test "$(git rev-parse FETCH_HEAD)" = "$backport"
git diff "$backport^" "$backport" -- "$shim" > /tmp/backport.diff
git apply --check /tmp/backport.diff
git apply /tmp/backport.diff
test "$(git hash-object "$shim")" = 44021b070621fa46133b04f062ea7d0700f25465
test "$(git diff --numstat)" = "$(printf '3\t3\t%s' "$shim")"

go get \
  golang.org/x/net@v0.64.0 \
  github.com/open-telemetry/opentelemetry-collector-contrib/exporter/zipkinexporter@v0.164.1 \
  github.com/open-telemetry/opentelemetry-collector-contrib/pkg/ottl@v1.3.1 \
  github.com/open-telemetry/opentelemetry-collector-contrib/pkg/sampling@v0.164.1 \
  github.com/open-telemetry/opentelemetry-collector-contrib/pkg/translator/jaeger@v0.164.1 \
  github.com/open-telemetry/opentelemetry-collector-contrib/processor/deltatocumulativeprocessor@v0.161.0 \
  github.com/open-telemetry/opentelemetry-collector-contrib/processor/filterprocessor@v0.164.1 \
  github.com/open-telemetry/opentelemetry-collector-contrib/processor/spanpruningprocessor@v0.164.1 \
  github.com/open-telemetry/opentelemetry-collector-contrib/receiver/jaegerreceiver@v0.164.1 \
  github.com/open-telemetry/opentelemetry-collector-contrib/receiver/kafkareceiver@v0.161.0 \
  github.com/open-telemetry/opentelemetry-collector-contrib/receiver/zipkinreceiver@v0.164.1 \
  go.opentelemetry.io/collector/client@v1.71.0 \
  go.opentelemetry.io/collector/component@v1.71.0 \
  go.opentelemetry.io/collector/component/componenttest@v0.165.0 \
  go.opentelemetry.io/collector/config/configgrpc@v1.71.0 \
  go.opentelemetry.io/collector/config/confighttp@v1.71.0 \
  go.opentelemetry.io/collector/config/configopaque@v1.71.0 \
  go.opentelemetry.io/collector/config/configoptional@v1.71.0 \
  go.opentelemetry.io/collector/config/configtls@v1.71.0 \
  go.opentelemetry.io/collector/confmap@v1.71.0 \
  go.opentelemetry.io/collector/consumer@v1.71.0 \
  go.opentelemetry.io/collector/exporter@v1.71.0 \
  go.opentelemetry.io/collector/exporter/exporterhelper@v0.165.0 \
  go.opentelemetry.io/collector/exporter/exportertest@v0.165.0 \
  go.opentelemetry.io/collector/exporter/otlpexporter@v0.165.0 \
  go.opentelemetry.io/collector/exporter/otlphttpexporter@v0.165.0 \
  go.opentelemetry.io/collector/otelcol@v0.165.0 \
  go.opentelemetry.io/collector/pdata@v1.71.0 \
  go.opentelemetry.io/collector/pdata/testdata@v0.165.0 \
  go.opentelemetry.io/collector/processor@v1.71.0 \
  go.opentelemetry.io/collector/receiver@v1.71.0 \
  go.opentelemetry.io/collector/receiver/otlpreceiver@v0.165.0 \
  go.opentelemetry.io/collector/service@v0.165.0
go mod tidy
go mod vendor

# Exactly these requirements change ("path tag-version new-version"; "-" as
# new version for a dropped module, an empty tag version for an added one);
# the go directive and replaces stay.
modules > /tmp/mod-after
awk 'NR == FNR { b[$1] = $2; next } { a[$1] = $2 }
     END { for (p in b) if (!(p in a)) print p, b[p], "-"
           for (p in a) if (b[p] != a[p]) print p, (p in b ? b[p] : "-"), a[p] }' \
  /tmp/mod-before /tmp/mod-after | sort > /tmp/mod-diff
cat > /tmp/mod-expected <<'EOF'
cel.dev/expr v0.25.2 v0.25.3
cloud.google.com/go/compute/metadata v0.9.0 v0.10.0
github.com/GoogleCloudPlatform/opentelemetry-operations-go/detectors/gcp v1.33.0 -
github.com/Microsoft/go-winio v0.6.2 v0.6.4
github.com/antchfx/xpath v1.3.6 v1.3.8
github.com/apache/thrift v0.24.0 v0.25.0
github.com/aws/aws-sdk-go-v2 v1.43.4 v1.47.1
github.com/aws/aws-sdk-go-v2/config v1.32.18 v1.33.6
github.com/aws/aws-sdk-go-v2/credentials v1.19.17 v1.20.6
github.com/aws/aws-sdk-go-v2/feature/ec2/imds v1.18.23 v1.20.1
github.com/aws/aws-sdk-go-v2/internal/configsources v1.4.35 v1.5.4
github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.7.35 v2.8.4
github.com/aws/aws-sdk-go-v2/internal/v4a v1.4.36 v1.5.4
github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.15 v1.13.19
github.com/aws/aws-sdk-go-v2/service/internal/presigned-url v1.13.35 v1.14.4
github.com/aws/aws-sdk-go-v2/service/signin v1.5.4 v1.10.1
github.com/aws/aws-sdk-go-v2/service/sso v1.33.4 v1.38.1
github.com/aws/aws-sdk-go-v2/service/ssooidc v1.38.4 v1.43.1
github.com/aws/aws-sdk-go-v2/service/sts v1.45.4 v1.51.1
github.com/aws/smithy-go v1.27.6 v1.28.2
github.com/brunoscheufler/aws-ecs-metadata-go  v0.0.0-20221221133751-67e37ae746cd
github.com/cenkalti/backoff/v7  v7.0.3
github.com/ebitengine/purego v0.10.0 v0.11.2
github.com/elastic/lunes v0.2.0 v0.2.2
github.com/envoyproxy/go-control-plane/envoy v1.39.0 v1.39.1-0.20260819172001-e6e3fd93e4be
github.com/foxboron/go-tpm-keyfiles v0.0.0-20251226215517-609e4778396f v0.0.0-20260902202739-8c9c2d1005f4
github.com/fxamacker/cbor/v2 v2.9.0 v2.9.4
github.com/go-openapi/analysis v0.26.1 v1.0.0
github.com/go-openapi/errors v0.22.8 v0.22.9
github.com/go-openapi/jsonpointer v1.0.0 v1.0.1
github.com/go-openapi/jsonreference v1.0.0 v1.0.1
github.com/go-openapi/loads v0.25.1 v0.25.2
github.com/go-openapi/spec v0.22.10 v1.0.0
github.com/go-openapi/strfmt v0.27.0 v0.27.2
github.com/go-openapi/swag v0.29.1 v0.29.2
github.com/go-openapi/swag/cmdutils v0.29.1 v0.29.2
github.com/go-openapi/swag/conv v0.29.1 v0.29.2
github.com/go-openapi/swag/fileutils v0.29.1 v0.29.2
github.com/go-openapi/swag/jsonutils v0.29.1 v0.29.2
github.com/go-openapi/swag/loading v0.29.1 v0.29.2
github.com/go-openapi/swag/mangling v0.29.1 v0.29.2
github.com/go-openapi/swag/netutils v0.29.1 v0.29.2
github.com/go-openapi/swag/pools v0.29.1 v0.29.2
github.com/go-openapi/swag/stringutils v0.29.1 v0.29.2
github.com/go-openapi/swag/typeutils v0.29.1 v0.29.2
github.com/go-openapi/swag/yamlutils v0.29.1 v0.29.2
github.com/go-openapi/validate v0.26.1 v1.0.0
github.com/google/go-tpm v0.9.8 v0.9.9-0.20260124013517-8f8f42cba0de
github.com/grpc-ecosystem/grpc-gateway/v2 v2.30.0 v2.31.0
github.com/jaegertracing/jaeger-idl v0.10.0 v0.13.1
github.com/klauspost/compress v1.20.2 v1.20.3
github.com/knadh/koanf/maps v0.1.2 v0.1.3
github.com/knadh/koanf/providers/confmap v1.0.0 v1.0.1
github.com/knadh/koanf/v2 v2.3.4 v2.4.1
github.com/lufia/plan9stats v0.0.0-20251013123823-9fd1530e3ec3 v0.0.0-20260330125221-c963978e514e
github.com/open-telemetry/opentelemetry-collector-contrib/exporter/zipkinexporter v0.153.0 v0.164.1
github.com/open-telemetry/opentelemetry-collector-contrib/internal/coreinternal v0.153.0 v0.164.1
github.com/open-telemetry/opentelemetry-collector-contrib/internal/exp/metrics v0.153.0 v0.161.0
github.com/open-telemetry/opentelemetry-collector-contrib/internal/filter v0.153.0 v0.164.1
github.com/open-telemetry/opentelemetry-collector-contrib/internal/kafka v0.153.0 v0.161.0
github.com/open-telemetry/opentelemetry-collector-contrib/pkg/core/xidutils v0.153.0 v0.164.1
github.com/open-telemetry/opentelemetry-collector-contrib/pkg/kafka/configkafka v0.153.0 v0.161.0
github.com/open-telemetry/opentelemetry-collector-contrib/pkg/ottl v0.153.0 v1.3.1
github.com/open-telemetry/opentelemetry-collector-contrib/pkg/ottl/contexts/xprofile  v0.164.1
github.com/open-telemetry/opentelemetry-collector-contrib/pkg/ottl/xottl  v0.164.1
github.com/open-telemetry/opentelemetry-collector-contrib/pkg/pdatautil v0.153.0 v0.161.0
github.com/open-telemetry/opentelemetry-collector-contrib/pkg/sampling v0.153.0 v0.164.1
github.com/open-telemetry/opentelemetry-collector-contrib/pkg/translator/azure v0.153.0 v0.161.0
github.com/open-telemetry/opentelemetry-collector-contrib/pkg/translator/jaeger v0.153.0 v0.164.1
github.com/open-telemetry/opentelemetry-collector-contrib/pkg/translator/zipkin v0.153.0 v0.164.1
github.com/open-telemetry/opentelemetry-collector-contrib/processor/deltatocumulativeprocessor v0.153.0 v0.161.0
github.com/open-telemetry/opentelemetry-collector-contrib/processor/filterprocessor v0.153.0 v0.164.1
github.com/open-telemetry/opentelemetry-collector-contrib/processor/spanpruningprocessor v0.153.0 v0.164.1
github.com/open-telemetry/opentelemetry-collector-contrib/receiver/jaegerreceiver v0.153.0 v0.164.1
github.com/open-telemetry/opentelemetry-collector-contrib/receiver/kafkareceiver v0.153.0 v0.161.0
github.com/open-telemetry/opentelemetry-collector-contrib/receiver/zipkinreceiver v0.153.0 v0.164.1
github.com/pierrec/lz4/v4 v4.1.26 v4.1.33
github.com/power-devops/perfstat v0.0.0-20240221224432-82ca36839d55 v0.0.0-20260805114148-88456608a4f6
github.com/prometheus/client_model v0.6.2 v0.6.3
github.com/prometheus/common v0.70.1 v0.72.1
github.com/prometheus/procfs v0.21.1 v0.22.0
github.com/relvacode/iso8601 v1.7.0 v1.8.0
github.com/shirou/gopsutil/v4 v4.26.4 v4.26.10
github.com/spiffe/go-spiffe/v2 v2.7.0 v2.8.1
github.com/tklauser/go-sysconf v0.3.16 v0.4.0
github.com/tklauser/numcpus v0.11.0 v0.12.0
github.com/twmb/franz-go v1.21.2 v1.21.6
github.com/twmb/murmur3 v1.1.8 v1.2.1
go.opentelemetry.io/collector/client v1.59.0 v1.71.0
go.opentelemetry.io/collector/component v1.59.0 v1.71.0
go.opentelemetry.io/collector/component/componentstatus v0.153.0 v0.165.0
go.opentelemetry.io/collector/component/componenttest v0.153.0 v0.165.0
go.opentelemetry.io/collector/config/configauth v1.59.0 v1.71.0
go.opentelemetry.io/collector/config/configcompression v1.59.0 v1.71.0
go.opentelemetry.io/collector/config/configgrpc v0.153.0 v1.71.0
go.opentelemetry.io/collector/config/confighttp v0.153.0 v1.71.0
go.opentelemetry.io/collector/config/configmiddleware v1.59.0 v1.71.0
go.opentelemetry.io/collector/config/confignet v1.59.0 v1.71.0
go.opentelemetry.io/collector/config/configopaque v1.59.0 v1.71.0
go.opentelemetry.io/collector/config/configoptional v1.59.0 v1.71.0
go.opentelemetry.io/collector/config/configretry v1.59.0 v1.71.0
go.opentelemetry.io/collector/config/configtelemetry v0.153.0 v0.165.0
go.opentelemetry.io/collector/config/configtls v1.59.0 v1.71.0
go.opentelemetry.io/collector/confmap v1.59.0 v1.71.0
go.opentelemetry.io/collector/confmap/xconfmap v0.153.0 v0.165.0
go.opentelemetry.io/collector/connector v0.153.0 v0.165.0
go.opentelemetry.io/collector/connector/connectortest v0.153.0 v0.165.0
go.opentelemetry.io/collector/connector/xconnector v0.153.0 v0.165.0
go.opentelemetry.io/collector/consumer v1.59.0 v1.71.0
go.opentelemetry.io/collector/consumer/consumererror v0.153.0 v0.165.0
go.opentelemetry.io/collector/consumer/consumererror/xconsumererror v0.153.0 v0.165.0
go.opentelemetry.io/collector/consumer/consumertest v0.153.0 v0.165.0
go.opentelemetry.io/collector/consumer/xconsumer v0.153.0 v0.165.0
go.opentelemetry.io/collector/exporter v1.59.0 v1.71.0
go.opentelemetry.io/collector/exporter/exporterhelper v0.153.0 v0.165.0
go.opentelemetry.io/collector/exporter/exporterhelper/xexporterhelper v0.153.0 v0.165.0
go.opentelemetry.io/collector/exporter/exportertest v0.153.0 v0.165.0
go.opentelemetry.io/collector/exporter/otlpexporter v0.153.0 v0.165.0
go.opentelemetry.io/collector/exporter/otlphttpexporter v0.153.0 v0.165.0
go.opentelemetry.io/collector/exporter/xexporter v0.153.0 v0.165.0
go.opentelemetry.io/collector/extension v1.59.0 v1.71.0
go.opentelemetry.io/collector/extension/extensionauth v1.59.0 v1.71.0
go.opentelemetry.io/collector/extension/extensioncapabilities v0.153.0 v0.165.0
go.opentelemetry.io/collector/extension/extensionmiddleware v0.153.0 v0.165.0
go.opentelemetry.io/collector/extension/extensiontest v0.153.0 v0.165.0
go.opentelemetry.io/collector/extension/xextension v0.153.0 v0.165.0
go.opentelemetry.io/collector/featuregate v1.59.0 v1.71.0
go.opentelemetry.io/collector/internal/componentalias v0.153.0 v0.165.0
go.opentelemetry.io/collector/internal/fanoutconsumer v0.153.0 v0.165.0
go.opentelemetry.io/collector/internal/sharedcomponent v0.153.0 v0.165.0
go.opentelemetry.io/collector/internal/telemetry v0.153.0 v0.165.0
go.opentelemetry.io/collector/otelcol v0.153.0 v0.165.0
go.opentelemetry.io/collector/pdata v1.59.0 v1.71.0
go.opentelemetry.io/collector/pdata/pprofile v0.153.0 v0.165.0
go.opentelemetry.io/collector/pdata/testdata v0.153.0 v0.165.0
go.opentelemetry.io/collector/pdata/xpdata v0.153.0 v0.165.0
go.opentelemetry.io/collector/pipeline v1.59.0 v1.71.0
go.opentelemetry.io/collector/pipeline/xpipeline v0.153.0 v0.165.0
go.opentelemetry.io/collector/processor v1.59.0 v1.71.0
go.opentelemetry.io/collector/processor/processorhelper v0.153.0 v0.164.0
go.opentelemetry.io/collector/processor/processorhelper/xprocessorhelper v0.153.0 v0.164.0
go.opentelemetry.io/collector/processor/processortest v0.153.0 v0.165.0
go.opentelemetry.io/collector/processor/xprocessor v0.153.0 v0.165.0
go.opentelemetry.io/collector/receiver v1.59.0 v1.71.0
go.opentelemetry.io/collector/receiver/otlpreceiver v0.153.0 v0.165.0
go.opentelemetry.io/collector/receiver/receiverhelper v0.153.0 v0.165.0
go.opentelemetry.io/collector/receiver/receiverhelper/xreceiverhelper  v0.165.0
go.opentelemetry.io/collector/receiver/receivertest v0.153.0 v0.165.0
go.opentelemetry.io/collector/receiver/xreceiver v0.153.0 v0.165.0
go.opentelemetry.io/collector/service v0.153.0 v0.165.0
go.opentelemetry.io/collector/service/hostcapabilities v0.153.0 v0.165.0
go.opentelemetry.io/contrib/bridges/otelzap v0.20.0 v0.21.0
go.opentelemetry.io/contrib/detectors/aws/ec2/v2  v2.6.0
go.opentelemetry.io/contrib/detectors/aws/ecs  v1.47.0
go.opentelemetry.io/contrib/detectors/aws/eks  v1.47.0
go.opentelemetry.io/contrib/detectors/azure/azurevm  v0.19.0
go.opentelemetry.io/contrib/detectors/gcp v1.44.0 v1.47.0
go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc v0.70.0 v0.72.0
go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp v0.70.0 v0.72.0
go.opentelemetry.io/contrib/otelconf v0.23.0 v0.27.0
go.opentelemetry.io/contrib/propagators/autoprop  v0.72.0
go.opentelemetry.io/contrib/propagators/aws  v1.47.0
go.opentelemetry.io/contrib/propagators/b3 v1.43.0 v1.47.0
go.opentelemetry.io/contrib/propagators/jaeger v1.45.0 v1.47.0
go.opentelemetry.io/contrib/propagators/ot  v1.47.0
go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc v0.21.0 v0.23.0
go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp v0.21.0 v0.23.0
go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc v1.45.0 v1.47.0
go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp v1.45.0 v1.47.0
go.opentelemetry.io/otel/exporters/otlp/otlptrace v1.45.0 v1.47.0
go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc v1.45.0 v1.47.0
go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp v1.45.0 v1.47.0
go.opentelemetry.io/otel/exporters/prometheus v0.67.0 v0.69.0
go.opentelemetry.io/otel/exporters/stdout/stdoutlog v0.21.0 v0.23.0
go.opentelemetry.io/otel/exporters/stdout/stdoutmetric v1.45.0 v1.47.0
go.opentelemetry.io/otel/exporters/stdout/stdouttrace v1.45.0 v1.47.0
go.opentelemetry.io/proto/otlp v1.11.0 v1.11.1
go.yaml.in/yaml/v3 v3.0.5 v3.0.6
golang.org/x/crypto v0.59.0 v0.60.0
golang.org/x/exp v0.0.0-20260727155853-b88d891fe743 v0.0.0-20260908205506-85c1c2202aba
golang.org/x/net v0.62.0 v0.64.0
golang.org/x/oauth2 v0.36.0 v0.37.0
golang.org/x/time v0.15.0 v0.16.0
google.golang.org/genproto/googleapis/api v0.0.0-20260810153831-ec0a7760b754 v0.0.0-20260928230214-8a89bd6388cc
google.golang.org/genproto/googleapis/rpc v0.0.0-20260810153831-ec0a7760b754 v0.0.0-20260928230214-8a89bd6388cc
google.golang.org/grpc v1.83.2 v1.85.0
google.golang.org/protobuf v1.36.12-0.20260120151049-f2248ac996af v1.36.12
k8s.io/apimachinery v0.36.3 v0.37.1
k8s.io/client-go v0.36.3 v0.37.1
k8s.io/kube-openapi v0.0.0-20260721132016-d427ff9ee9ad v0.0.0-20260821135717-be32def86098
sigs.k8s.io/json v0.0.0-20250730193827-2d320260d730 v0.0.0-20260909141634-11ed52e25bc5
sigs.k8s.io/structured-merge-diff/v6 v6.4.1 v6.4.2
EOF
diff /tmp/mod-expected /tmp/mod-diff
others | diff /tmp/modfile-before -
# Only go.mod, go.sum, vendor/ and the backported file differ from the tag.
test "$(git status --porcelain --untracked-files=all | cut -c4- | grep -v '^vendor/')" = \
  "$(printf 'go.mod\ngo.sum\n%s' "$shim")"
git diff -- . ':(exclude)go.mod' ':(exclude)go.sum' ':(exclude)vendor' > /tmp/source.diff
# Same removed and added lines as the upstream commit (line numbers and blob
# ids differ: the parent of dfe21cec8 has other changes in this file).
for d in backport source; do grep -E '^[-+]' "/tmp/$d.diff" | grep -vE '^(---|\+\+\+) ' > "/tmp/$d.lines"; done
diff /tmp/backport.lines /tmp/source.lines
test "$(wc -l < /tmp/source.lines)" = 6

# Upstream "make exe" for amd64 (Makefile: GO_ENV, GO_OPT, LD_FLAGS).
go build -mod vendor \
  -ldflags "-X main.Branch=HEAD -X main.Revision=$(git rev-parse --short=9 HEAD) -X main.Version=v$(cat VERSION) -w" \
  -o /out/tempo ./cmd/tempo
/out/tempo --version | tee /tmp/version
head -1 /tmp/version | grep -qx 'tempo, version v3.1.2 (branch: HEAD, revision: 91520114b)'
grep -qE '^ +go version: +go1\.27\.5$' /tmp/version
go version -m /out/tempo > /tmp/buildinfo
for dep in 'golang.org/x/net v0.64.0' 'golang.org/x/crypto v0.60.0' \
    'go.opentelemetry.io/collector/config/configgrpc v1.71.0' \
    'go.opentelemetry.io/collector/config/confighttp v1.71.0'; do
  awk '$1 == "dep" { print $2 " " $3 }' /tmp/buildinfo | grep -qxF "$dep"
done
grep -qE '^\s+build\s+vcs\.revision=91520114b4bf77bb168c53c2e9f02ec4f3462035$' /tmp/buildinfo
grep -qE '^\s+build\s+vcs\.modified=true$' /tmp/buildinfo
grep -qE '^\s+build\s+GOAMD64=v2$' /tmp/buildinfo

mkdir -p /out/licenses
cp LICENSE LICENSING.md go.mod go.sum /out/licenses/
cp /tmp/source.diff /out/licenses/source.diff
cp pkg/tempopb/LICENSE_APACHE2 /out/licenses/LICENSE_APACHE2
cat > /out/licenses/SOURCE <<'EOF'
/tempo in this image is Grafana Tempo 3.1.2 rebuilt from source; it is not
the upstream release binary.

Source: https://github.com/grafana/tempo, tag v3.1.2,
commit 91520114b4bf77bb168c53c2e9f02ec4f3462035. The binary is built with
Go 1.27.5 after raising dependency versions with go get, go mod tidy and
go mod vendor; go.mod and go.sum in this directory are the module files it
was built with. One program source file is changed: source.diff in this
directory is the change of modules/distributor/receiver/shim.go, the diff of
upstream commit dfe21cec83d249c8e3244446e1a5678df9eecfc2 (main branch) for
that file, which adapts it to the raised receiver modules. The upstream tag
with source.diff, these two files and the public Go module proxy give the
complete source of /tempo; whoever redistributes this image stays responsible
for that source remaining available.
Modified December 2026 (recipe version 3.1.2-oss-r1; the image label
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
      org.opencontainers.image.version="3.1.2-oss-r1" \
      org.opencontainers.image.base.name="gcr.io/distroless/static-debian13" \
      org.opencontainers.image.base.digest="sha256:4c2cd1dee442c9a99924a378c7c126fac8fef14771579ef567c3f2bdd7a5122a" \
      org.opencontainers.image.description="Grafana Tempo 3.1.2 (AGPL-3.0) rebuilt from the v3.1.2 tag with Go 1.27.5, raised Go module versions and the receiver shim change of upstream commit dfe21cec8 on distroless static-debian13; not the upstream release binary; requires a fresh vulnerability scan before use"
USER 10001:10001
ENTRYPOINT ["/tempo"]
