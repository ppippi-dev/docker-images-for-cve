# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# LICENSE NOTES
# Library-only base image for linux/amd64: Python 3.12 from Amazon Linux 2023
# minimal and a virtual environment /opt/venv with the 31 PyPI wheels of the pin
# list embedded below (FastAPI 0.136.3, Uvicorn, psycopg, boto3 and their
# dependencies), installed unmodified. No application source is included. The image contains:
# - Amazon Linux RPMs (95) under their own licenses: 53 of the GPL/LGPL family
#   (e.g. glibc, bash, coreutils), and MIT, BSD, Apache-2.0 (OpenSSL), public
#   domain and MPL-2.0 (publicsuffix-list-dafsa). python3.12 is Python-2.0.1,
#   python3.12-libs Python and CC0, and python3.12-pip-wheel (the pip wheel
#   that venv uses) MIT and Python and ASL 2.0 and BSD and ISC and LGPLv2 and
#   MPLv2.0 (sources: see Sources).
# - Python distributions (license metadata of each wheel): MIT 14, BSD-3-Clause
#   7 (click, httpcore, httpx, idna, starlette, uvicorn, and google-re2, whose
#   metadata says BSD License), Apache-2.0 3 (boto3, botocore, s3transfer),
#   PSF-2.0 1 (typing_extensions), BSD-3-Clause and Apache-2.0 1
#   (python-dateutil: per its LICENSE all code is BSD-3-Clause and later
#   contributions are also Apache-2.0), and:
#   - LGPL-3.0-only: psycopg 3.3.9, psycopg-binary 3.3.9 and psycopg-pool
#     3.3.3.
#   - MPL-2.0: certifi 2026.10.23. Its files are themselves the Source Code
#     Form.
#   - Apache-2.0 AND CNRI-Python: regex 2026.5.9.
# - Native code that wheels bundle without its license text. The image adds
#   these texts under /usr/share/licenses/python-fastapi-bundled/ (one
#   directory per project and a README that maps them to the library files),
#   fetched from the upstream tags listed under Sources:
#   - psycopg-binary 3.3.9 ships only the psycopg license (LGPL-3.0, in
#     psycopg_binary-3.3.9.dist-info/licenses/LICENSE.txt). Its 14 files in
#     psycopg_binary.libs/ are libpq (PostgreSQL License), libcrypto and
#     libssl (OpenSSL, Apache-2.0), libgssapi_krb5, libk5crypto, libkrb5,
#     libkrb5support and libcom_err.so.3.0 (MIT Kerberos, MIT and the other
#     terms in its NOTICE), liblber and libldap (OpenLDAP Public License 2.8),
#     libsasl2 (Cyrus SASL, CMU BSD-style), libkeyutils (keyutils,
#     LGPL-2.1-or-later), libcrypt (libxcrypt, LGPL-2.1-or-later and the
#     terms in its LICENSING) and libcom_err.so.2.1 (e2fsprogs com_err,
#     MIT-style terms in its source headers).
#   - google-re2 1.1.20251105 links RE2 (BSD-3-Clause, license shipped),
#     Abseil (Apache-2.0) and pybind11 (BSD-3-Clause) statically into
#     re2/_re2.cpython-312-x86_64-linux-gnu.so.
#   - pydantic_core 2.50.4 contains a native binary compiled from Rust. The
#     wheel is redistributed unmodified as published on PyPI; the crates it is
#     compiled from are those of Cargo.lock at the upstream commit listed
#     under Sources.
# The license files the wheels ship and /usr/share/licenses are kept.
# A successful CVE scan or functional test does not establish license clearance.
#
# Sources
# - psycopg 3.3.9 and psycopg-binary 3.3.9: https://github.com/psycopg/psycopg,
#   tag 3.3.9, commit bced8a8993064a378d5ca852215d99f73f4c6cae (psycopg/, and
#   psycopg_c/ for psycopg-binary, built by .github/workflows/packages-bin.yml
#   with tools/ci/build_libpq.sh at that commit); sdists psycopg-3.3.9 and
#   psycopg_c-3.3.9 on PyPI.
# - psycopg-pool 3.3.3: https://github.com/psycopg/psycopg, tag pool-3.3.3,
#   commit ab5646af17be1e90fb9b8a6a86ae17cfd2d10a22 (psycopg_pool/); sdist
#   psycopg_pool-3.3.3 on PyPI.
# - certifi 2026.10.23: https://github.com/certifi/python-certifi, tag
#   2026.10.23, commit b60466c9f2882d9cf088943c650b0faac06c080c.
# - regex 2026.5.9: https://github.com/mrabarnett/mrab-regex, tag 2026.5.9,
#   commit e57d185bb711729091907b23edac5dcba0426243.
# - pydantic-core 2.50.4: https://github.com/pydantic/pydantic, tag
#   core-v2.50.4, commit ea492e04654ab7f7a1f9287ea912419452ead4dd
#   (pydantic-core/, with its Cargo.lock); sdist pydantic_core-2.50.4 on PyPI.
# - Libraries in psycopg_binary.libs/. "binary": the version is read from the
#   library itself; "hash": auditwheel names a bundled library after the first
#   8 hex digits of the SHA-256 of the original file, and that file was found;
#   "script": only the build script at the psycopg commit above names it.
#   - libpq: PostgreSQL 18.6 (binary), https://github.com/postgres/postgres,
#     tag REL_18_6, commit 724edf9bde9d356724ad384a2e196edc3c9f80f7.
#   - OpenSSL 3.5.9 (binary), https://github.com/openssl/openssl, tag
#     openssl-3.5.9, commit 45e844fa2a14ec92d146bd8f5778ac130b6625fb.
#   - MIT Kerberos 1.22.2 (binary), https://kerberos.org/dist/krb5/1.22/krb5-1.22.2.tar.gz;
#     https://github.com/krb5/krb5, tag krb5-1.22.2-final, commit
#     8570e77819563e036027e1da789d08ec9333ed4d. libcom_err.so.3.0 is the
#     com_err that this krb5 build installs (script).
#   - OpenLDAP 2.6.16 (binary),
#     https://www.openldap.org/software/download/OpenLDAP/openldap-release/openldap-2.6.16.tgz;
#     https://github.com/openldap/openldap (mirror), tag
#     OPENLDAP_REL_ENG_2_6_16, commit b9c1d8f93d7a532b6b17a32b52dfc14530e139f7.
#   - The other four come from the build image, quay.io/pypa/manylinux2014_x86_64
#     2026.08.04-1 (the image cibuildwheel 4.2.0 pins), CentOS 7.9:
#     - Cyrus SASL 2.1.26 (binary, hash: CentOS cyrus-sasl-lib-2.1.26-24.el7_9),
#       https://vault.centos.org/7.9.2009/updates/Source/SPackages/cyrus-sasl-2.1.26-24.el7_9.src.rpm;
#       upstream https://github.com/cyrusimap/cyrus-sasl, tag
#       cyrus-sasl-2.1.26, commit 9a9907b557a9e74cb0f7f1afd1ce1396eee59503.
#     - keyutils 1.5.8 (binary, hash: CentOS keyutils-libs-1.5.8-3.el7),
#       https://vault.centos.org/7.9.2009/os/Source/SPackages/keyutils-1.5.8-3.el7.src.rpm;
#       upstream https://git.kernel.org/pub/scm/linux/kernel/git/dhowells/keyutils.git,
#       tag v1.5.8, commit dd64114721edca5808872190e7e2e927ee2e994c.
#     - e2fsprogs 1.42.9 com_err (hash: CentOS libcom_err-1.42.9-19.el7),
#       https://vault.centos.org/7.9.2009/os/Source/SPackages/e2fsprogs-1.42.9-19.el7.src.rpm;
#       upstream https://github.com/tytso/e2fsprogs, tag v1.42.9, commit
#       036a84710dfe0d9b47cba835b8eba38a06a447ea.
#     - libxcrypt 4.5.2 (hash: libcrypt.so.1 of that image, whose pkg-config
#       file says 4.5.2), built by the image's install-libxcrypt.sh from
#       https://github.com/besser82/libxcrypt/releases/download/v4.5.2/libxcrypt-4.5.2.tar.xz;
#       tag v4.5.2, commit db70b42bd7b2a5b00a8580c8dec0aa66791c950a.
# - Code linked into google-re2 (per MODULE.bazel at the re2 tag; the
#   Abseil symbols name the lts_20250512 release line):
#   - RE2: https://github.com/google/re2, tag 2025-11-05, commit
#     927f5d53caf8111721e734cf24724686bb745f55 (python/ for the wheel).
#   - Abseil 20250512.1: https://github.com/abseil/abseil-cpp, tag 20250512.1,
#     commit 76bb24329e8bf5f39704eb10d21b9a80befa7c81.
#   - pybind11 2.13.6 (through pybind11_bazel 2.13.6):
#     https://github.com/pybind/pybind11, tag v2.13.6, commit
#     a2e59f0e7065404b44dfe92a28aca47ba1378dc4.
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
# - Use public upstream artifacts only; pin images by digest, RPMs and Python
#   wheels by exact version, and fetched license files by commit and SHA-256.
#   Record each dependency change here for review.
# - No local COPY/ADD, host-directory build mounts, private package indexes or
#   secret-valued ARG/ENV. Build from stdin with an empty context (command below).
# - Keep test files, reports and exported images outside this repository;
#   functional checks live in .github/workflows/build-images.yml. Never use
#   CVE ignores, severity filtering or --ignore-unfixed to claim a clean image.
# - Re-scan every candidate with a fresh vulnerability DB and retain all findings.
#   No runtime/compiler exceptions: every component must satisfy CVSS v3 = 0.
#   Any v3 score > 0, unknown/malformed assessment, or scanner error blocks.
# - Preserve upstream license notices; an image contains multiple licenses.
# - image.version is <fastapi>-py<python>-al2023-rN (0.136.3-py3.12-al2023-r2).
#   Main publishes each image.version once as v<image.version>; a published
#   version tag is never re-pointed. Raise rN (-r1 -> -r2) to publish a rebuild
#   with the same FastAPI version (another pin list or base release); start
#   again at -r1 for a new FastAPI version.
#
# SCAN SCOPE
# Trivy inventories the RPM database and the dist-info metadata of each wheel.
# It does not see native code that wheels bundle: the libraries in
# psycopg_binary.libs/ (libpq, OpenSSL, Kerberos, OpenLDAP, Cyrus SASL,
# keyutils, libxcrypt, com_err), RE2 and Abseil inside google-re2, and the Rust
# crates inside pydantic_core. A vulnerability in one of them is reported only
# when an advisory names the wheel. Follow the psycopg, google-re2 and
# pydantic-core releases, and the OpenSSL and PostgreSQL security pages.
#
# CHANGES AGAINST THE BASE IMAGE, and nothing else
# - python3.12 3.12.16 from the repository of the base release, with what it
#   requires: python3.12-libs, python3.12-pip-wheel, expat, gdbm-libs,
#   libxcrypt and mpdecimal. The pip wheel of python3.12-pip-wheel
#   (/usr/share/python3.12-wheels) stays as a file of that RPM.
# - /etc/nsswitch.conf: hosts is "files dns" instead of "files dns
#   myhostname". The module for myhostname is not in the base image, so with it
#   a lookup of an unknown name fails with OSError (EBUSY) instead of
#   socket.gaierror.
# - /opt/venv: python3.12 -m venv, then "pip install --no-cache-dir --no-deps
#   --only-binary :all:" of the embedded pin list, which is mounted into that
#   step and not kept; pip is then removed from the venv. PATH starts with
#   /opt/venv/bin; LANG is C.UTF-8.
# - /opt/deps/lock.sha256 holds the SHA-256 sum of the pin list, as
#   "sha256sum constraints.txt" prints it. A build on this image checks that its
#   own copy is the installed list:
#     COPY constraints.txt ./
#     RUN sha256sum -c /opt/deps/lock.sha256
# - /usr/share/licenses/python-fastapi-bundled/: license texts of bundled
#   native code (see LICENSE NOTES and Sources). Each file is fetched from the
#   upstream tag's commit with a pinned SHA-256; the build fails on a mismatch.
#   For e2fsprogs only the header comments of the five lib/et sources of
#   libcom_err are kept (lib-et-license-headers), as upstream states the
#   com_err license there; the README in that directory is written by this
#   recipe.
# - WORKDIR /opt/deps. User, entrypoint and command are the base ones (root,
#   /bin/bash).
# The build fails if pip check reports a missing or mismatched dependency, a
# wheel requires another package with extras (pip check does not check those),
# pip freeze differs from the pin list by a single character, or pip is left in
# the venv.
#
# Build (linux/amd64 only; no local build context is sent):
#   docker build --platform linux/amd64 -t python-fastapi-cve:0.136.3-py3.12-al2023-r2 - < python-fastapi/Dockerfile
# Supplementary public scan (run outside this repository):
#   trivy image --scanners vuln --pkg-types os,library --ignorefile '' \
#     --ignore-unfixed=false --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
#     --exit-code 1 python-fastapi-cve:0.136.3-py3.12-al2023-r2
# CI also imports the main packages without network as uid 65534, checks that
# pip is absent from the venv, that the bundled license texts are present and
# that /tmp is empty.
#
# This recipe (-r2), Trivy 0.76.2, DB 2026-12-21: 0 findings (95 RPMs, 31
#   Python packages).
#
# UPKEEP (a new pin list, a new base release, or a new finding)
# 1. Pin list: replace the body of the CONSTRAINTS heredoc with the new list,
#    byte for byte: every installed distribution as name==version in pip freeze
#    form, ending with a newline. Update the counts and licenses above, the
#    imports in the CI check and the label when they change.
# 2. When a wheel with bundled native code changes (psycopg-binary,
#    google-re2), find the versions again (the library itself, the auditwheel
#    hash in the file name, the upstream build files) and update the license
#    files, their URLs and checksums, the README of the license directory,
#    LICENSE NOTES and Sources.
# 3. Base: use the newest dated -minimal tag and index digest of
#    public.ecr.aws/amazonlinux/amazonlinux; update --releasever, the base
#    labels and the python3.12 version to the one dnf installs there.
# 4. Set image.version (new FastAPI: <fastapi>-py3.12-al2023-r1; otherwise
#    raise rN), rebuild from an empty context, scan, and open a pull request: CI
#    runs the same build, checks and scan without publishing. Update every
#    version and count in this header, the scan result included.

# The dated tag only documents the digest; AL2023 repositories are locked to
# this image's release, so the pinned RPMs below resolve identically.
FROM public.ecr.aws/amazonlinux/amazonlinux:2023.12.20261219.0-minimal@sha256:115cd96018a95d1e173735e9f947986b0fe2bd6015e4e3f6e9dea9130f303c65 AS os

# The pin list, byte for byte. It is mounted into the install step and never
# stored in a layer of the image; only its SHA-256 sum is kept.
FROM scratch AS lock
COPY <<'CONSTRAINTS' /constraints.txt
annotated-doc==0.0.6
annotated-types==0.8.0
anyio==4.16.0
boto3==1.44.3
botocore==1.44.3
certifi==2026.10.23
click==8.5.1
fastapi==0.136.3
google-re2==1.1.20251105
h11==0.16.0
httpcore==1.0.9
httpx==0.28.1
idna==3.20
jmespath==1.1.0
psycopg==3.3.9
psycopg-binary==3.3.9
psycopg-pool==3.3.3
pydantic==2.14.3
pydantic_core==2.50.4
PyJWT==2.15.1
PyMySQL==1.1.1
python-dateutil==2.9.0.post0
redis==5.3.1
regex==2026.5.9
s3transfer==0.19.3
six==1.17.0
starlette==1.10.0
typing-inspection==0.4.5
typing_extensions==4.16.0
urllib3==2.8.0
uvicorn==0.34.3
CONSTRAINTS

# License texts of native code that wheels in the image bundle without them
# (see LICENSE NOTES and Sources), each from the upstream release the wheel was
# built with, at the commit of its tag, checked by SHA-256.
FROM os AS bundled-licenses
ADD --checksum=sha256:3d6af92ff8a4c2cdf69afb1cf44edea727922f5cd0cf8b5f72b11cdecac8fdfd \
    https://raw.githubusercontent.com/postgres/postgres/724edf9bde9d356724ad384a2e196edc3c9f80f7/COPYRIGHT /out/postgresql/COPYRIGHT
ADD --checksum=sha256:7d5450cb2d142651b8afa315b5f238efc805dad827d91ba367d8516bc9d49e7a \
    https://raw.githubusercontent.com/openssl/openssl/45e844fa2a14ec92d146bd8f5778ac130b6625fb/LICENSE.txt /out/openssl/LICENSE.txt
ADD --checksum=sha256:d37fcb886de2ad1c602f61c99c6893bcbd9a1949f54d9a6bb40d191204eb605e \
    https://raw.githubusercontent.com/krb5/krb5/8570e77819563e036027e1da789d08ec9333ed4d/NOTICE /out/krb5/NOTICE
ADD --checksum=sha256:310fe25c858a9515fc8c8d7d1f24a67c9496f84a91e0a0e41ea9975b1371e569 \
    https://raw.githubusercontent.com/openldap/openldap/b9c1d8f93d7a532b6b17a32b52dfc14530e139f7/LICENSE /out/openldap/LICENSE
ADD --checksum=sha256:5b4dfc20608c4d5d75573e899569b8ee0e06658ebcf14fa14566e309bcbab14c \
    https://raw.githubusercontent.com/openldap/openldap/b9c1d8f93d7a532b6b17a32b52dfc14530e139f7/COPYRIGHT /out/openldap/COPYRIGHT
ADD --checksum=sha256:9d6e5d1632140a6c135b251260953650d17d87cd1124f87aaf72192aa4580d4b \
    https://raw.githubusercontent.com/cyrusimap/cyrus-sasl/9a9907b557a9e74cb0f7f1afd1ce1396eee59503/COPYING /out/cyrus-sasl/COPYING
ADD --checksum=sha256:0d15593e3a8ad90917f8509b5ac1e4b5e5d196434a68029aa9dc0858a4a4c521 \
    https://git.kernel.org/pub/scm/linux/kernel/git/dhowells/keyutils.git/plain/LICENCE.LGPL?id=dd64114721edca5808872190e7e2e927ee2e994c /out/keyutils/LICENCE.LGPL
ADD --checksum=sha256:dc626520dcd53a22f727af3ee42c770e56c97a64fe3adb063799d8ab032fe551 \
    https://raw.githubusercontent.com/besser82/libxcrypt/db70b42bd7b2a5b00a8580c8dec0aa66791c950a/COPYING.LIB /out/libxcrypt/COPYING.LIB
ADD --checksum=sha256:9144e66d8140feb84f0e4e344906ac425378896320032e0248567ef195cf0135 \
    https://raw.githubusercontent.com/besser82/libxcrypt/db70b42bd7b2a5b00a8580c8dec0aa66791c950a/LICENSING /out/libxcrypt/LICENSING
ADD --checksum=sha256:680f852df303874fe9c722283a7da571ae9a0477768df8af1e363298e2adc51e \
    https://raw.githubusercontent.com/tytso/e2fsprogs/036a84710dfe0d9b47cba835b8eba38a06a447ea/COPYING /out/e2fsprogs/COPYING
# e2fsprogs states the com_err license in the headers of the five lib/et
# sources that make up libcom_err; only those header comments are kept.
ADD --checksum=sha256:ef9b578651faca5d73e54466b85abf99717049e9429620657f088ab3ae8c8819 \
    https://raw.githubusercontent.com/tytso/e2fsprogs/036a84710dfe0d9b47cba835b8eba38a06a447ea/lib/et/error_message.c /src/et/error_message.c
ADD --checksum=sha256:80f5684d5d807446e73800e65d537885a4c9554cecdc4278356c888f6b53d3bb \
    https://raw.githubusercontent.com/tytso/e2fsprogs/036a84710dfe0d9b47cba835b8eba38a06a447ea/lib/et/et_name.c /src/et/et_name.c
ADD --checksum=sha256:a3778ab4ed4a3fdae15aaeb4ab2020b706770c8782928532ad0969c33ead009c \
    https://raw.githubusercontent.com/tytso/e2fsprogs/036a84710dfe0d9b47cba835b8eba38a06a447ea/lib/et/init_et.c /src/et/init_et.c
ADD --checksum=sha256:873d31d80fa2f930d13b3fb600159663d54861af0abb937c1b879b74e11db0ab \
    https://raw.githubusercontent.com/tytso/e2fsprogs/036a84710dfe0d9b47cba835b8eba38a06a447ea/lib/et/com_err.c /src/et/com_err.c
ADD --checksum=sha256:cb66eb65578da4af855a80a08d8e37e6131222c76f3c9390bd710d1b36efa87d \
    https://raw.githubusercontent.com/tytso/e2fsprogs/036a84710dfe0d9b47cba835b8eba38a06a447ea/lib/et/com_right.c /src/et/com_right.c
ADD --checksum=sha256:c79a7fea0e3cac04cd43f20e7b648e5a0ff8fa5344e644b0ee09ca1162b62747 \
    https://raw.githubusercontent.com/abseil/abseil-cpp/76bb24329e8bf5f39704eb10d21b9a80befa7c81/LICENSE /out/abseil-cpp/LICENSE
ADD --checksum=sha256:83965b843b98f670d3a85bd041ed4b372c8ec50d7b4a5995a83ac697ba675dcb \
    https://raw.githubusercontent.com/pybind/pybind11/a2e59f0e7065404b44dfe92a28aca47ba1378dc4/LICENSE /out/pybind11/LICENSE
RUN <<'SH'
set -eu
for f in error_message.c et_name.c init_et.c com_err.c com_right.c; do
    printf '==> lib/et/%s <==\n' "$f"
    awk 'NR == 1, /\*\//' "/src/et/$f"
    echo
done > /out/e2fsprogs/lib-et-license-headers
test "$(grep -c '^==> lib/et/' /out/e2fsprogs/lib-et-license-headers)" = 5
rm -rf /src
cat > /out/README <<'EOF_README'
License texts of native code that wheels in /opt/venv bundle without them.
Each directory holds files of the upstream release named here; the image
recipe fetches them from the tag's commit and checks their SHA-256.

psycopg-binary 3.3.9, site-packages/psycopg_binary.libs/:
  postgresql/  libpq-*.so.5.18                       PostgreSQL 18.6
  openssl/     libcrypto-*.so.3, libssl-*.so.3        OpenSSL 3.5.9
  krb5/        libgssapi_krb5-*, libk5crypto-*,       MIT Kerberos 1.22.2
               libkrb5-*, libkrb5support-*,
               libcom_err-*.so.3.0
  openldap/    liblber-*, libldap-*                   OpenLDAP 2.6.16
  cyrus-sasl/  libsasl2-*                             Cyrus SASL 2.1.26
  keyutils/    libkeyutils-*                          keyutils 1.5.8
  libxcrypt/   libcrypt-*                             libxcrypt 4.5.2
  e2fsprogs/   libcom_err-*.so.2.1                    e2fsprogs 1.42.9
               (its com_err license is in the headers of the lib/et
               sources, collected in lib-et-license-headers)

google-re2 1.1.20251105, site-packages/re2/_re2.*.so (linked statically):
  abseil-cpp/  Abseil 20250512.1
  pybind11/    pybind11 2.13.6
EOF_README
chmod -R u=rwX,go=rX /out
SH

FROM os
ARG TARGETARCH
RUN <<'SH'
set -eu
test "$TARGETARCH" = amd64
dnf -y --releasever=2023.12.20261219 --setopt=install_weak_deps=0 install \
    python3.12-3.12.16-2.amzn2023.0.2
rpm -q python3.12-3.12.16-2.amzn2023.0.2
dnf clean all
rm -rf /var/cache/dnf /var/cache/yum /var/log/dnf* /var/log/hawkey.log
# See CHANGES: host lookups use files and DNS only.
sed -i 's/^hosts:.*/hosts:      files dns/' /etc/nsswitch.conf
test "$(grep '^hosts:' /etc/nsswitch.conf)" = 'hosts:      files dns'
SH
ENV PATH="/opt/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    LANG="C.UTF-8"
WORKDIR /opt/deps
# Exactly the listed wheels, without dependency resolution (--no-deps) and
# without source builds (--only-binary). The checks below fail the build if the
# list is incomplete or inconsistent.
RUN --mount=from=lock,source=/constraints.txt,target=/run/lock/constraints.txt <<'SH'
set -eu
cp /run/lock/constraints.txt constraints.txt
python3.12 -m venv /opt/venv
pip install --no-cache-dir --no-deps --only-binary :all: -r constraints.txt
# Every declared dependency is installed in a matching version.
pip check
# pip check ignores dependencies that need an extra of another package
# (name[extra]); none may be declared.
python -I - <<'PY'
import importlib.metadata as metadata
import sys
found = sorted({dist.metadata['Name'] + ' requires ' + req
                for dist in metadata.distributions() for req in dist.requires or []
                if 'extra ==' not in req and '[' in req.split(';')[0]})
print(*found, sep='\n')
sys.exit(bool(found))
PY
# The installed set equals the list, line for line.
pip freeze > /tmp/freeze.txt
python -I - constraints.txt /tmp/freeze.txt <<'PY'
import difflib
import sys
listed, frozen = (open(path).read().splitlines() for path in sys.argv[1:3])
diff = list(difflib.unified_diff(listed, frozen, 'list', 'pip freeze', lineterm=''))
print(*diff, sep='\n')
sys.exit(bool(diff))
PY
rm /tmp/freeze.txt
# pip is not needed after the install.
pip uninstall -y pip
test -z "$(ls /opt/venv/bin | grep '^pip')"
python -I -c 'import importlib.util, sys; sys.exit(importlib.util.find_spec("pip") is not None)'
sha256sum constraints.txt > lock.sha256
rm constraints.txt
test "$(ls -A /opt/deps)" = lock.sha256
SH

COPY --from=bundled-licenses /out/ /usr/share/licenses/python-fastapi-bundled/

LABEL org.opencontainers.image.source="https://github.com/ppippi-dev/docker-images-for-cve" \
      org.opencontainers.image.version="0.136.3-py3.12-al2023-r2" \
      org.opencontainers.image.base.name="public.ecr.aws/amazonlinux/amazonlinux:2023.12.20261219.0-minimal" \
      org.opencontainers.image.base.digest="sha256:115cd96018a95d1e173735e9f947986b0fe2bd6015e4e3f6e9dea9130f303c65" \
      org.opencontainers.image.description="Library-only base image: Python 3.12 from Amazon Linux 2023 minimal with a virtual environment in /opt/venv of 31 pinned PyPI wheels (FastAPI 0.136.3 and the packages listed in the image header), without pip; requires a fresh vulnerability scan before use"
