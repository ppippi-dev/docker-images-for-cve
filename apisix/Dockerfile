# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# LICENSE NOTES
# Apache APISIX 3.21.0 (Apache-2.0) on Amazon Linux 2023 minimal for
# linux/amd64. The APISIX and OpenResty trees of the official
# docker.io/apache/apisix:3.21.0-redhat image are copied unmodified onto
# another base; only the stock configuration and plugins are included. The
# image contains:
# - Apache APISIX 3.21.0 and its dashboard UI (Apache-2.0). The UI's JavaScript
#   bundles include third-party libraries under their own licenses, whose
#   texts, as in the official image, are only what the bundles themselves carry.
# - The APISIX runtime 1.4.3 under /usr/local/openresty: OpenResty, nginx and
#   its modules (BSD-2-Clause and similar), LuaJIT and lua-cjson (MIT), OpenSSL
#   3.5.9 (Apache-2.0), PCRE 8.45 (BSD-3-Clause), zlib 1.3.2 (Zlib), Wasmtime
#   0.38.1 (Apache-2.0 WITH LLVM-exception, compiled from Rust crates under
#   their own licenses), and the modules of api7 and Kong named under Sources
#   (Apache-2.0; ngx_multi_upstream_module and mod_dubbo BSD-2-Clause style).
# - 81 Lua rocks under /usr/local/apisix/deps: MIT, Apache-2.0, BSD or
#   public domain, as each rockspec under deps/lib/luarocks/rocks-5.1 states.
#   lrandom contains the Mersenne Twister (BSD-3-Clause).
# - Amazon Linux RPMs (90) under their own licenses, including the GPL/LGPL
#   family (e.g. glibc, bash, gawk, grep, coreutils).
# License texts that the official image does not ship are added under
# /usr/share/licenses/apisix-bundled/, one directory per project, fetched from
# the upstream releases named under Sources. Where a project has no license
# file, its README, which states the license, is added instead; brotli-ffi 0.3
# has neither (its rockspec says MIT/X11). Every license file that the copied
# trees and the RPMs ship is kept. No component under a commercial or
# source-available license was found.
# A successful CVE scan or functional test does not establish license clearance.
#
# Sources
# - APISIX: https://github.com/apache/apisix, tag 3.21.0, commit
#   07446140f87b475330ab86f280b94eaf2aeda020. Dashboard:
#   https://github.com/apache/apisix-dashboard, commit
#   e5e1457ed972a0dc9634a84ee58bb9aa5a6fa4af (.requirements of that tag).
# - APISIX runtime: https://github.com/api7/apisix-build-tools, tag
#   apisix-runtime/1.4.3, commit a582dc4dd467732119f35a05a5ee40b406897b98
#   (build-apisix-runtime.sh names every version below).
#   - OpenResty 1.31.8.1: https://openresty.org/download/openresty-1.31.8.1.tar.gz.
#     apisix-nginx-module patches its nginx 1.31.8 to 1.31.9, so "openresty -v"
#     prints openresty/1.31.9.1; the Lua and nginx modules are those of 1.31.8.1.
#   - OpenSSL 3.5.9: https://github.com/openssl/openssl, tag openssl-3.5.9.
#   - PCRE 8.45: https://sourceforge.net/projects/pcre/files/pcre/8.45/.
#   - zlib 1.3.2: https://github.com/madler/zlib, tag v1.3.2.
#   - Wasmtime 0.38.1: https://github.com/bytecodealliance/wasmtime, tag v0.38.1,
#     commit 9e2adfb34531610d691f74dd3f559bc5b800eb02 (libwasmtime.so is the
#     file of the release archive wasmtime-v0.38.1-x86_64-linux-c-api.tar.xz).
#   - https://github.com/api7: apisix-nginx-module 1.20.4,
#     ngx_multi_upstream_module 1.4.1, mod_dubbo 1.0.2, wasm-nginx-module 0.7.0,
#     lua-var-nginx-module v0.5.3, ngx_http_ffi_client v0.1.3 and
#     lua-resty-limit-traffic v1.2.0 (in place of the OpenResty copy);
#     https://github.com/Kong/lua-resty-events 0.2.0.
# - Lua rocks: the source URL and tag in each rockspec in the image. The
#   commits of those with an added text are in the ADD lines below.
# - OS packages: unmodified Amazon Linux 2023 packages. Their source RPMs come
#   from the Amazon Linux 2023 source repository (amazonlinux-source), one
#   package per call, with the base image below:
#     docker run --rm -w /tmp <base image below> \
#       dnf download --source --releasever=2023.12.20261219 <name>-<version>-<release>
#
# PUBLIC REPOSITORY RULES
# - Track README.md, <open-source-name>/Dockerfile and reviewed build workflows only.
#   Never commit organization data, configuration,
#   hostnames, credentials, certificates, logs, scan reports, SBOMs or image TARs.
# - Use public upstream artifacts only; pin images by digest, RPMs by exact
#   version and downloads by SHA-256. Record each dependency change here for
#   review.
# - Change open source at Dockerfile level only (base image, OS packages,
#   unmodified upstream files); never patch upstream code files.
# - No local COPY/ADD, host-directory build mounts, private package indexes or
#   secret-valued ARG/ENV. Build from stdin with an empty context (command below).
# - Keep test files, reports and exported images outside this repository;
#   functional checks live in .github/workflows/build-images.yml. Never use
#   CVE ignores, severity filtering or --ignore-unfixed to claim a clean image.
# - Re-scan every candidate with a fresh vulnerability DB and retain all findings.
#   No runtime/compiler exceptions: every component the scan inventories must
#   satisfy CVSS v3 = 0. Any v3 score > 0, unknown/malformed assessment, or
#   scanner error blocks. SCAN SCOPE states what the scan cannot see.
# - Preserve upstream license notices; an image contains multiple licenses.
# - image.version is <apisix>-al2023-rN (3.21.0-al2023-r2). Main publishes each
#   image.version once as v<image.version>; a published version tag is never
#   re-pointed. Raise rN (-r1 -> -r2) to publish a rebuild of the same APISIX
#   version; start again at -r1 for a new APISIX version.
#
# SCAN SCOPE
# Trivy inventories the 90 Amazon Linux RPMs only. It does not see anything
# under /usr/local/openresty and /usr/local/apisix, which carry no package
# metadata it reads, so a zero scan says nothing about:
# - OpenResty 1.31.8.1 with the nginx core at 1.31.9, LuaJIT 2.1-20261023,
#   lua-nginx-module 0.10.32rc7, stream-lua-nginx-module 0.0.20rc3,
#   lua-resty-core 0.1.35rc2 and the other modules "openresty -V" lists,
# - OpenSSL 3.5.9, PCRE 8.45 (the last PCRE1 release; upstream ended it),
#   zlib 1.3.2 and Wasmtime 0.38.1,
# - APISIX 3.21.0, its Lua rocks (versions: directory names under
#   /usr/local/apisix/deps/lib/luarocks/rocks-5.1) and the dashboard UI.
# Known limits, read from the upstream advisory pages on 2026-12-24. The bundled
# versions are behind upstream fixes, and APISIX 3.21.0 is the newest release:
# - OpenSSL 3.5.9 is affected by 15 CVEs, all rated Low by OpenSSL. 13 are fixed
#   in 3.5.10 (2026-12-01): CVE-2026-35190, -84785, -84786, -88822, -88823,
#   -95691, -95692, -107493, -107494, -107496, -120666, -121482, -124709. Two
#   are fixed in 3.5.11, not yet released: CVE-2026-95690 and -120664. Red Hat
#   scores 14 of them CVSS v3 3.7 to 7.5 (7.5: -107494 and -124709) and has no
#   score for -120664.
# - nginx 1.31.9 is in the affected range of seven CVEs. CVE-2026-132779 is
#   fixed in 1.31.10; CVE-2026-137663, -141128, -141132, -141133, -141135 and
#   -141138 in 1.31.11. CVSS v3 4.4 to 6.5.
# - zlib 1.3.2: CVE-2026-85091 (non-blocking gzwrite(), CVSS v3 7.4; Red Hat
#   8.1) and further fixes without a CVE are in zlib 1.4.
# - Wasmtime 0.38.1 (2022) is in the affected range of many advisories (OSV,
#   crate wasmtime), e.g. CVE-2023-26489, a guest-controlled out-of-bounds
#   access on x86_64. nginx links the library; it runs guest code only when a
#   WebAssembly plugin is configured (wasm.plugins, unset by default).
# Whether a configuration reaches the affected code is not assessed. If the
# scan inventoried these components, these scores would block publication. This
# recipe does not rebuild the runtime; they change with a new APISIX runtime.
# The Lua rocks and the UI libraries were not checked against advisories.
#
# CHANGES AGAINST THE OFFICIAL -redhat IMAGE
# - Base: Amazon Linux 2023 minimal instead of UBI 9; its glibc (2.34) matches
#   the EL9 build of the binaries. /usr/local/openresty, /usr/local/apisix,
#   /usr/bin/apisix and /docker-entrypoint.sh are the official files.
# - OS packages: libxcrypt and libxslt are added to the base; the other ten
#   packages that the binaries and scripts use are pinned at the version the
#   base has. The dependencies the APISIX RPM declares but no copied file links
#   (openldap-devel, pcre, libyaml-devel headers, which) are absent, as is the
#   RPM entry of APISIX itself.
# - No brotli library (/usr/local/brotli), so the brotli plugin does not load.
#   wget, tar, vi, ps, the openssl command on PATH and Python are absent; curl
#   is in the base.
# - The apisix user and group keep uid and gid 636; the home directory is
#   /usr/local/apisix and the shell /sbin/nologin. /usr/local/apisix belongs to
#   group 636 instead of root.
# - License texts under /usr/share/licenses/apisix-bundled/.
# PATH, WORKDIR, USER, ports, ENTRYPOINT, CMD and STOPSIGNAL are upstream's.
# The build fails if the version of APISIX, OpenResty or OpenSSL is not the one
# named here or an ELF file under the copied trees has an unresolved library.
#
# Build (linux/amd64 only; no local build context is sent):
#   docker build --platform linux/amd64 -t apisix-cve:3.21.0-al2023-r2 - < apisix/Dockerfile
# Supplementary public scan (run outside this repository):
#   trivy image --scanners vuln --pkg-types os,library --ignorefile '' \
#     --ignore-unfixed=false --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
#     --exit-code 1 apisix-cve:3.21.0-al2023-r2
# CI also starts APISIX in standalone mode without network as uid 636 and
# checks a plugin-made answer, a proxied request and the 404 of an unknown path.
#
# Trivy 0.76.2, DB 2026-12-23, linux/amd64, OS packages only:
#   apache/apisix:3.21.0-redhat (UBI 9.9): 682 findings, 132 with a fixed version.
#   This recipe (-r2): 0 findings (90 RPMs).
#
# UPKEEP (a new APISIX release, a new base release, a new finding, or a new
# advisory for a component named in SCAN SCOPE)
# 1. APISIX: set the new -redhat tag's index digest (docker buildx imagetools
#    inspect docker.io/apache/apisix:<v>-redhat) and compare its Config and
#    /docker-entrypoint.sh with this recipe.
# 2. Runtime: APISIX_RUNTIME in .requirements at the APISIX tag names the
#    apisix-build-tools tag; read the component versions from its
#    build-apisix-runtime.sh and wasm-nginx-module's install-wasmtime.sh.
#    Update Sources, SCAN SCOPE, the version checks and the license ADD lines
#    (also for rocks that changed or ship no license file).
# 3. Known limits: re-read https://openssl-library.org/news/vulnerabilities/,
#    https://nginx.org/en/security_advisories.html, https://zlib.net/,
#    https://osv.dev (crates.io, wasmtime) and
#    https://apisix.apache.org/docs/general/security/.
# 4. Base: use the newest dated -minimal tag and index digest of
#    public.ecr.aws/amazonlinux/amazonlinux; update --releasever, the base
#    labels and the RPM versions to those dnf installs there.
# 5. Set image.version, rebuild from an empty context, scan, and open a pull
#    request: CI runs the same build, checks and scan without publishing.
#    Update every version and count in this header.

# The tag only documents the digest: apache/apisix 3.21.0-redhat.
FROM docker.io/apache/apisix:3.21.0-redhat@sha256:6c977781868fb62681d188d17f0a94d4a06016209140656ca0f5c7c5fc78026a AS upstream

# The dated tag only documents the digest; AL2023 repositories are locked to
# this image's release, so the pinned RPMs below resolve identically.
FROM public.ecr.aws/amazonlinux/amazonlinux:2023.12.20261219.0-minimal@sha256:115cd96018a95d1e173735e9f947986b0fe2bd6015e4e3f6e9dea9130f303c65 AS os

# License texts the official image does not ship (see LICENSE NOTES), each from
# the commit of the bundled release's tag, checked by SHA-256.
FROM os AS bundled-licenses
RUN dnf -y --releasever=2023.12.20261219 --setopt=install_weak_deps=0 install \
    findutils tar gzip
ADD --checksum=sha256:b569c63b420f80a4ac8466f2deffe73ed93ab760026532e039c3658409a997f4 \
    https://openresty.org/download/openresty-1.31.8.1.tar.gz /src/openresty.tar.gz
ADD --checksum=sha256:4e6ce03e0336e8b4a3d6c2b70b1c5e18590a5673a98186da90d4f33c23defc09 \
    https://downloads.sourceforge.net/project/pcre/pcre/8.45/pcre-8.45.tar.gz /src/pcre.tar.gz
ADD --checksum=sha256:4b155d67d2246c1ffa7ad7bc466c1ea899bbc40fef0257cc9c03cecbaed4352a \
    https://www.inf.puc-rio.br/~roberto/lpeg/lpeg-1.1.0.tar.gz /src/lpeg.tar.gz
ADD --checksum=sha256:369df1808129aaf9c4dc518a25ac7c165c73e5ea41dfe3dd610f23635329016c \
    https://web.tecgraf.puc-rio.br/~lhf/ftp/lua/ar/lrandom-100.tar.gz /src/lrandom.tar.gz
ADD --checksum=sha256:f314c26b97520df58cc9f29f30dc1f65f3e0235365b6dce0e3b6adc388958aeb \
    https://raw.githubusercontent.com/apache/apisix/07446140f87b475330ab86f280b94eaf2aeda020/LICENSE /out/apisix/LICENSE
ADD --checksum=sha256:25235d29b8c0c24d06a0166b45297b173cf251786cb24a57e91218f23ecdf63c \
    https://raw.githubusercontent.com/apache/apisix/07446140f87b475330ab86f280b94eaf2aeda020/NOTICE /out/apisix/NOTICE
ADD --checksum=sha256:7d5450cb2d142651b8afa315b5f238efc805dad827d91ba367d8516bc9d49e7a \
    https://raw.githubusercontent.com/openssl/openssl/45e844fa2a14ec92d146bd8f5778ac130b6625fb/LICENSE.txt /out/openssl/LICENSE.txt
ADD --checksum=sha256:e32ff4e00d9d94930537635291da39e7e612703334bf6fde8c7f1686fe8a45a2 \
    https://raw.githubusercontent.com/madler/zlib/da607da739fa6047df13e66a2af6b8bec7c2a498/LICENSE /out/zlib/LICENSE
ADD --checksum=sha256:0426e226616d6811d8b00e065689110faca4e1e029c67d4c66709807a22a7bdd \
    https://raw.githubusercontent.com/api7/apisix-nginx-module/be9b5c53efd60060f75055382dfbfd0ba3b7f3a2/LICENSE /out/apisix-nginx-module/LICENSE
ADD --checksum=sha256:0af33011454382edc4d39ace037817247f27ea3746432d7a94601aaa8a662eca \
    https://raw.githubusercontent.com/api7/ngx_multi_upstream_module/1271391a52e947b576ecbfced05d8bedcd22d04f/LICENSE /out/ngx_multi_upstream_module/LICENSE
ADD --checksum=sha256:969192da36cebd9f816830fc35de4afa23ce0095fe57bf79d65bb585c034e08f \
    https://raw.githubusercontent.com/api7/mod_dubbo/4aabf9448fe4a49ca71009af8e03645ee5dadd15/LICENSE /out/mod_dubbo/LICENSE
ADD --checksum=sha256:a6761d2203739bf225fa9eaa2b826135005e8e451432f01fb61e6ec5b8e7a441 \
    https://raw.githubusercontent.com/api7/wasm-nginx-module/0b4b31d6ecfdbc587e8ea455ed6e920a98aadff1/LICENSE /out/wasm-nginx-module/LICENSE
ADD --checksum=sha256:c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4 \
    https://raw.githubusercontent.com/api7/lua-var-nginx-module/dc04c71e14e8a0407831f9019043d7e6da61b3c3/LICENSE /out/lua-var-nginx-module/LICENSE
ADD --checksum=sha256:c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4 \
    https://raw.githubusercontent.com/Kong/lua-resty-events/8448a92cec36ac04ea522e78f6496ba03c9b1fd8/LICENSE /out/lua-resty-events/LICENSE
ADD --checksum=sha256:90aaa15d64971955645f4a92b298809f296a57e4a2e036fbc2c9c54a15bf87dc \
    https://raw.githubusercontent.com/api7/ngx_http_ffi_client/ea8374ddf416ee2553a8aff60189310ca1b6b0c0/LICENSE /out/ngx_http_ffi_client/LICENSE
ADD --checksum=sha256:63b70945acf23f644c0d2d0f150a2b05630d47f0d5d720203bf8b27bc9fb6885 \
    https://raw.githubusercontent.com/kikito/inspect.lua/691eea1fc6346be131e9749150976010f13e84f7/MIT-LICENSE.txt /out/inspect/MIT-LICENSE.txt
ADD --checksum=sha256:9eb952059fdbbd46b1779185fbae8a8fb5c91c4e2ec8fa35d049bc060b9378f2 \
    https://raw.githubusercontent.com/hy05190134/lua-jsonpath/2612f7f2debd046c25d4984b62343469af1647d6/LICENSE.txt /out/jsonpath/LICENSE.txt
ADD --checksum=sha256:f50bc0f3197523b1709f31707425f2de95f8a45534b081a6b564179ab059e850 \
    https://raw.githubusercontent.com/luaposix/luaposix/14043c5086ae738823a5dfbc9170d9e14193fbef/LICENSE /out/luaposix/LICENSE
ADD --checksum=sha256:a3eab8badfcce959ae0c50be4ce460b547785dba61e6dcc6a1dbb8f800a18563 \
    https://raw.githubusercontent.com/brunoos/luasec/4c06287052d68fdbe7429b8f967cdc8ee94aa44a/LICENSE /out/luasec/LICENSE
ADD --checksum=sha256:224afe42d0738eaaeb57ab289466a1c4e77091591e69dbcef2dbb385589f2f41 \
    https://raw.githubusercontent.com/lunarmodules/luasocket/95b7efa9da506ef968c1347edf3fc56370f0deed/LICENSE /out/luasocket/LICENSE
ADD --checksum=sha256:e55b890590d731f07c59e530c95add305a9e2a218e5aaaaba0d826389bf6a640 \
    https://raw.githubusercontent.com/daurnimator/luatz/7d97ab04ead82d873242f80524c966b6bb46fee8/COPYING /out/luatz/COPYING
ADD --checksum=sha256:796d267e51d61652c55694d21108e7352e98b1ed489ab7516acc07102157e08d \
    https://raw.githubusercontent.com/gvvaughan/lyaml/1afb1f870ae486097f79586502f4254d6074afcb/LICENSE /out/lyaml/LICENSE
ADD --checksum=sha256:c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4 \
    https://raw.githubusercontent.com/yangxikun/opentelemetry-lua/e5875d97299f77333535d410682180b79171dff5/LICENSE /out/opentelemetry-lua/LICENSE
ADD --checksum=sha256:7c59cf41c27eda1361bdf71bd61182cadc65103707aab270f55441320dbbfc56 \
    https://raw.githubusercontent.com/lunarmodules/Penlight/e2e5f6477bd060f0d94349662f24ac1ecfdf543e/LICENSE.md /out/penlight/LICENSE.md
ADD --checksum=sha256:d39be8d95a85095dd06146552f7d99c2788bb9a7b0770a902773d773184fa0a0 \
    https://raw.githubusercontent.com/apache/apisix-dashboard/e5e1457ed972a0dc9634a84ee58bb9aa5a6fa4af/LICENSE /out/apisix-dashboard/LICENSE
ADD --checksum=sha256:17ecab84572daf8f4a79440b8b6eaea463305dfca7dbfe6f605c4d0823145bdc \
    https://raw.githubusercontent.com/apache/apisix-dashboard/e5e1457ed972a0dc9634a84ee58bb9aa5a6fa4af/NOTICE /out/apisix-dashboard/NOTICE
ADD --checksum=sha256:841b4435991e83ca16bf8add02072243c7981de3c6fea6cba66de65074b6cfee \
    https://raw.githubusercontent.com/api7/lua-resty-limit-traffic/094d4f08869572c87766eff099b7ea3225d75290/README.md /out/lua-resty-limit-traffic/README.md
ADD --checksum=sha256:00534a99be3296f147ca28d9fe303ff929cbcd596250d658ee78a097d5666089 \
    https://raw.githubusercontent.com/api7/lua-resty-redis-connector/0e516a7612b1521e67d2fc127dfee0e6ee5fc2cf/README.md /out/api7-lua-resty-redis-connector/README.md
ADD --checksum=sha256:97d1e57061767f63191143f21d88bf4cbb765a479c266f95c898c012345fe323 \
    https://raw.githubusercontent.com/iskolbin/lbase64/c261320edbdf82c16409d893a96c28c704aa0ab8/README.md /out/base64/README.md
ADD --checksum=sha256:368e6174f3020a416340ab90c234a9f6f26bb862af94199270ee3e5b3117d4e0 \
    https://raw.githubusercontent.com/Tieske/binaryheap.lua/579662c1ac47bec954f29195a1d5fd9b4d5f5cb6/README.md /out/binaryheap/README.md
ADD --checksum=sha256:cc57b976a569cad4ab9d36212f6eef4737693106a58006739c04fb8613992fc0 \
    https://raw.githubusercontent.com/openresty/lua-resty-balancer/1cd4363c0a239afe4765ec607dcfbbb4e5900eea/README.markdown /out/lua-resty-balancer/README.markdown
ADD --checksum=sha256:97e6c092d80c841ea694f531a4fcb64021e01f6e2510cbb4fa0dedbebe60518b \
    https://raw.githubusercontent.com/utix/lua-resty-cookie/7ee1e7130fff35eb463bc8ac93dd3257b4166637/README.md /out/lua-resty-cookie/README.md
ADD --checksum=sha256:679aed4bd529b5af774c57f9b9a702213d479de673ab9845d91342afc4a3d09a \
    https://raw.githubusercontent.com/tokers/lua-resty-ctxdump/59e04c5aa03f79af3e9b20044899c1f1cf3ca0b9/README.md /out/lua-resty-ctxdump/README.md
ADD --checksum=sha256:bfcb2c21c8e41b09cf4580a0d208b17a19d3eafa55f42149720859ddd908fa41 \
    https://raw.githubusercontent.com/jkeys089/lua-resty-hmac/23da759b69f208576526c8ac21b7c5ad66740321/README.markdown /out/lua-resty-hmac-ffi/README.markdown
ADD --checksum=sha256:a7785fc55a4dc8ae6543563b827de2d49530e1ff531f70f9f31b1b02f55c50e3 \
    https://raw.githubusercontent.com/api7/lua-resty-logger-socket/47a19b15605310d90770f565797c5e40e2ef2259/README.md /out/lua-resty-logger-socket/README.md
ADD --checksum=sha256:2896b2ea97f74de57a9a776d53207051e12c661f0028202264193eb3f9d9b073 \
    https://raw.githubusercontent.com/api7/lua-resty-openapi-validator/101155d00c82d813350340e2bfb479b838da4da7/README.md /out/lua-resty-openapi-validator/README.md
RUN <<'SH'
set -eu
cd /src
# OpenResty: every license file of its bundle, one directory per module.
mkdir openresty pcre lpeg lrandom
tar -xzf openresty.tar.gz -C openresty --strip-components=2 --wildcards \
    'openresty-1.31.8.1/bundle/*/LICENSE' 'openresty-1.31.8.1/bundle/*/COPYRIGHT'
test "$(find openresty -type f | wc -l)" = 13
mkdir -p /out/openresty /out/pcre /out/lpeg /out/lrandom
cp -r openresty/. /out/openresty/
tar -xzf pcre.tar.gz -C pcre --strip-components=1 pcre-8.45/LICENCE
cp pcre/LICENCE /out/pcre/
# lpeg states its license in its manual; lrandom in its README and random.c.
tar -xzf lpeg.tar.gz -C lpeg --strip-components=1 lpeg-1.1.0/lpeg.html
cp lpeg/lpeg.html /out/lpeg/
tar -xzf lrandom.tar.gz -C lrandom --strip-components=1
cp lrandom/README /out/lrandom/
sed -n '1,51p' lrandom/random.c > /out/lrandom/random.c-license-header
grep -q 'Redistributions in binary form' /out/lrandom/random.c-license-header
chmod -R u=rwX,go=rX /out
SH

FROM os
ARG TARGETARCH
RUN <<'SH'
set -eu
test "$TARGETARCH" = amd64
packages='bash-5.2.15-1.amzn2023.0.2 ca-certificates-2025.2.76-1.0.amzn2023.0.5 gawk-5.1.0-3.amzn2023.0.4 grep-3.8-1.amzn2023.0.4 libstdc++-14.2.1-7.amzn2023.0.3 libxcrypt-4.4.33-7.amzn2023 libxml2-2.10.4-1.amzn2023.0.22 libxslt-1.1.43-1.amzn2023.0.3 libyaml-0.2.5-5.amzn2023.0.3 pcre2-10.40-1.amzn2023.0.5 xz-libs-5.2.5-9.amzn2023.0.2 zlib-1.2.11-33.amzn2023.0.6'
dnf -y --releasever=2023.12.20261219 --setopt=install_weak_deps=0 install $packages
rpm -q $packages
dnf clean all
rm -rf /var/cache/dnf /var/cache/yum /var/log/dnf* /var/log/hawkey.log
# The uid and gid of the official image's apisix user.
echo 'apisix:x:636:' >> /etc/group
echo 'apisix:x:636:636::/usr/local/apisix:/sbin/nologin' >> /etc/passwd
SH
COPY --from=upstream /usr/local/openresty /usr/local/openresty
COPY --from=upstream --chown=636:636 /usr/local/apisix /usr/local/apisix
COPY --from=upstream /usr/bin/apisix /usr/bin/apisix
COPY --from=upstream /docker-entrypoint.sh /docker-entrypoint.sh
COPY --from=bundled-licenses /out/ /usr/share/licenses/apisix-bundled/
ENV PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/openresty/luajit/bin:/usr/local/openresty/nginx/sbin:/usr/local/openresty/bin"
WORKDIR /usr/local/apisix
USER apisix
# Read-only checks: versions named in the header, and every library resolves.
RUN <<'SH'
set -eu
build="$(openresty -V 2>&1)"
case "$build" in *'openresty/1.31.9.1'*'built with OpenSSL 3.5.9 '*'APISIX_RUNTIME_VER=1.4.3 '*) ;; *) echo "$build"; exit 1 ;; esac
test -f /usr/local/openresty/pcre/lib/libpcre.so.1.2.13
test -f /usr/local/openresty/zlib/lib/libz.so.1.3.2
test "$(apisix version | tail -1)" = 3.21.0
test "$(ls -d deps/lib/luarocks/rocks-5.1/*/*/ | wc -l)" = 82   # 81 rocks and APISIX itself
shopt -s globstar nullglob
count=0
for file in /usr/local/openresty/** /usr/local/apisix/**; do
    if [ ! -f "$file" ] || [ -L "$file" ]; then continue; fi
    [ "$(head -c 4 "$file" | od -An -tx1 | tr -d ' \n')" = 7f454c46 ] || continue
    count=$((count + 1))
    if ldd "$file" 2>&1 | grep 'not found'; then echo "unresolved: $file"; exit 1; fi
done
test "$count" -gt 50
SH
EXPOSE 9080 9443
STOPSIGNAL SIGQUIT
ENTRYPOINT ["/docker-entrypoint.sh"]
CMD ["docker-start"]

LABEL org.opencontainers.image.source="https://github.com/ppippi-dev/docker-images-for-cve" \
      org.opencontainers.image.version="3.21.0-al2023-r2" \
      org.opencontainers.image.base.name="public.ecr.aws/amazonlinux/amazonlinux:2023.12.20261219.0-minimal" \
      org.opencontainers.image.base.digest="sha256:115cd96018a95d1e173735e9f947986b0fe2bd6015e4e3f6e9dea9130f303c65" \
      org.opencontainers.image.description="Apache APISIX 3.21.0 with its stock configuration and plugins, copied unmodified from the official image onto Amazon Linux 2023 minimal; the bundled OpenSSL, nginx, zlib and Wasmtime are outside the scan and have known CVEs (see the recipe header); requires a fresh vulnerability scan before use"
