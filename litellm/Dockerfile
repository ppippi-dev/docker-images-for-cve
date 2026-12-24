# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# LICENSE NOTES
# LiteLLM 1.110.4 (proxy server) for linux/amd64, the official image
# ghcr.io/berriai/litellm-non_root without the parts under LiteLLM's commercial
# license. The LICENSE of the source tree is MIT for everything outside its
# enterprise/ directory; enterprise/LICENSE.md forbids copying, publishing and
# distributing what is inside it. Left out of this image:
# - /app/enterprise: the enterprise/ directory itself, with the archived wheels
#   and sdists of litellm-enterprise in its dist/;
# - the Python package litellm-enterprise 0.1.83.post2 (LicenseRef-Proprietary).
# LiteLLM imports both behind "except ImportError" and starts without them;
# what they provide is unavailable (see CHANGES). No license check of LiteLLM is
# changed. Files outside enterprise/ whose name has that word
# (litellm/proxy/enterprise_billing, an example configuration) are MIT and kept,
# and so is the admin UI: upstream builds it from ui/litellm-dashboard only,
# which can show enterprise features but holds no file of enterprise/.
# The final image is one copied layer, so no lower layer holds removed files.
# The image contains:
# - Wolfi packages (57) under their own licenses, listed by "apk list -I":
#   GPL-3.0-or-later (bash, gdbm, readline, xz), GPL-2.0-only (apk-tools,
#   busybox), GPL with the GCC exception (libgcc, libstdc++), LGPL-2.1-or-later
#   (glibc, alsa-lib, libsndfile, libxcrypt), several (libuuid, libflac), and
#   MIT, BSD, Apache-2.0 (OpenSSL), MPL-2.0, PSF-2.0 and public domain.
# - Python distributions (203): MIT, BSD, Apache-2.0, ISC, PSF-2.0, Unlicense,
#   and LGPL-3.0-only (psycopg, psycopg-binary 3.3.6), MPL-2.0 (certifi, tqdm
#   with MIT, meteorjson with Apache-2.0 or MIT, meteorjson-orjson), ZPL-2.1
#   (RestrictedPython) and CNRI-Python (regex, with Apache-2.0).
# - Prisma CLI and engines (Apache-2.0), PgBouncer 1.26.0 (ISC), Node.js 26
#   (MIT and the licenses in its LICENSE file) and the admin UI bundle.
# - Native code inside wheels, among it libsndfile (soundfile, LGPL-2.1), libpq,
#   OpenSSL 3.5.8, MIT Kerberos 1.15.1, OpenLDAP, Cyrus SASL, keyutils, libxcrypt,
#   com_err, libselinux and PCRE (psycopg-binary), RE2 with Abseil and
#   pybind11 (google-re2), libxml2 and libxslt (lxml, xmlsec).
# License texts: the ones the packages ship are kept. The upstream image ships
# none for most OS packages, Node.js, PgBouncer and some wheels; the recipe adds
# them under /usr/share/licenses/litellm-bundled/: spdx/ holds the standard texts
# of the copyleft and other licenses the OS packages name, one directory per
# project the texts of the others, and admin-ui/THIRD_PARTY_NOTICES.txt the
# notices of the npm packages in the UI's lock file. Copyright notices of the
# permissively licensed OS packages are not included; their sources hold them.
# A successful CVE scan or functional test does not establish license clearance.
#
# Sources
# - LiteLLM: https://github.com/BerriAI/litellm, tag v1.110.4, commit
#   92f40556109b96aba18581d0737c48c4f94c9c3a (Dockerfile:
#   docker/Dockerfile.non_root).
# - OS packages: unmodified packages of https://apk.cgr.dev/chainguard. The
#   SPDX file of each package in /var/lib/db/sbom names its upstream source; build
#   definitions: https://github.com/wolfi-dev/os.
# - Python distributions: https://pypi.org/project/<name>/<version>/ (sdists).
#   Added or replaced here:
#   - meteorjson 3.13.0 and meteorjson-orjson 0.1.0:
#     https://github.com/trailofbits/meteorjson, tag v3.13.0, commit
#     bdfa9aea7d3fc5b83f776465f6f19f447631c641 (orjson-compat/ for the second).
#   - filelock 4.3.3: https://github.com/tox-dev/filelock, commit
#     a646a48add68f316d52e87c80dd3ab1c91581c3f.
#   - semver 3.1.3: https://github.com/python-semver/python-semver, commit
#     14091f72a17d152c68c7a543495276f516f32fc9.
#   - pypdf 7.2.0: https://github.com/py-pdf/pypdf, commit
#     1aa10eccead290884dde46849bead23ed0fdee2a.
#   - google-re2 1.1.20251105: https://github.com/google/re2, tag 2025-11-05,
#     commit 927f5d53caf8111721e734cf24724686bb745f55 (python/).
# - psycopg-binary: https://github.com/psycopg/psycopg, tag 3.3.6 (psycopg_c/,
#   tools/ci/ for the bundled libraries).
#
# PUBLIC REPOSITORY RULES
# - Track README.md, <open-source-name>/Dockerfile and reviewed build workflows only.
#   Never commit organization data, configuration,
#   hostnames, credentials, certificates, logs, scan reports, SBOMs or image TARs.
# - Use public upstream artifacts only; pin images by digest, OS packages by
#   exact version, and wheels, source archives and license files by SHA-256.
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
# - Nothing of enterprise/ or litellm-enterprise may enter the image, in any layer.
# - image.version is <litellm>-oss-rN (1.110.4-oss-r1). Main publishes each
#   image.version once as v<image.version>; a published version tag is never
#   re-pointed. Raise rN to publish a rebuild of the same LiteLLM version.
#
# SCAN SCOPE
# Trivy inventories the Wolfi package database, the dist-info metadata of the
# Python distributions and the package.json files of the Prisma CLI. It does not
# see: PgBouncer (built from source by upstream), the native Prisma engines, code
# compiled or bundled into wheels (listed above; also the Rust crates in
# LiteLLM's own extension, pydantic-core, tokenizers, polars and others), the npm
# code in the admin UI bundle and in the Prisma CLI bundle, the wheel archives in
# /app/litellm-proxy-extras/dist and /usr/share/python-wheels. An issue in one of
# them is reported only when an advisory names the package around it.
# meteorjson is a fork: an advisory for orjson does not name it by itself. Follow
# its releases and SECURITY.md.
#
# CHANGES AGAINST THE UPSTREAM IMAGE, and nothing else
# - Removed for their license: /app/enterprise and litellm-enterprise. Not
#   available without them: the managed files and managed vector stores hooks,
#   tag-based hook modes, the e-mail, PagerDuty, LLM Guard, Llama Guard and
#   secret detection callbacks, the generic API logger, custom SSO handlers and
#   the enterprise routes.
# - Removed: ddtrace 4.15.6 and ddtrace-internal 0.1.0. The metadata and files of
#   the second state no license, and the first requires it. LiteLLM uses a no-op
#   tracer without them; USE_DDTRACE=true or USE_DDPROFILER=true does not work.
# - orjson 3.13.0 -> meteorjson 3.13.0. orjson has four open advisories
#   (CVE-2026-120506, CVE-2026-111182, CVE-2026-111186, CVE-2026-111189) and no
#   fixed release. meteorjson is the fork of orjson 3.13.0 by Trail of Bits with
#   the fixes and the same API; LiteLLM itself moved to it later (commit
#   c173d8430b31d01a95fc7b1ba4c668d35616978d). Here LiteLLM's files stay as they
#   are: meteorjson-orjson, the compatibility package of the same project,
#   answers "import orjson" with meteorjson through a .pth file in site-packages.
#   Python options that skip site-packages (-S) disable it. The fork is announced
#   as maintained until 2027-05-31.
# - filelock 4.2.4 -> 4.3.3, semver 3.1.0 -> 3.1.3 and pypdf 6.21.4 -> 7.2.0.
#   pypdf is above LiteLLM 1.110.4's own bound (<7.0); no 6.x release has the
#   fix, and LiteLLM 1.115.0 ships 7.2.0.
# - Added: google-re2 1.1.20251105 in the same site-packages, a regular
#   expression engine with linear-time matching. LiteLLM does not import it.
# - Wolfi: glibc, its locale, loader and libcrypt packages 2.44-r17 -> 2.44-r39,
#   OpenSSL 4.0.3-r8 -> 4.0.4-r6, Node.js 26.13.1-r1 -> 26.15.1-r0. The new
#   OpenSSL packages require five metadata packages (PQC-*, wolfi-openssl-cbom).
# - /usr/share/licenses/litellm-bundled added (see LICENSE NOTES).
# - All layers copied into one; environment, user (65534), working directory,
#   port, entrypoint and command are set again to the upstream values.
# The build fails if another OS package or Python distribution changes, a file of
# LiteLLM's wheel differs from its RECORD, or a path with "enterprise" in its
# name remains other than the two MIT ones.
# LiteLLM's metadata still names orjson, litellm-enterprise, ddtrace and pypdf<7.0,
# so "pip check" reports those four.
#
# Build (linux/amd64 only; no local build context is sent):
#   docker build --platform linux/amd64 -t litellm-cve:1.110.4-oss-r1 - < litellm/Dockerfile
# Supplementary public scan (run outside this repository):
#   trivy image --scanners vuln --pkg-types os,library --ignorefile '' \
#     --ignore-unfixed=false --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
#     --exit-code 1 litellm-cve:1.110.4-oss-r1
# CI also checks every image layer for the removed paths, starts the proxy
# without network and calls it with a mock model.
#
# Baseline, upstream image: 129 findings, 125 with a fixed version: OS 93 (glibc
#   36, OpenSSL 39, Node.js 18), Python 36 (filelock 30, orjson 4 without a fix,
#   pypdf 1, semver 1).
# This recipe (-r1), Trivy DB of 2026-12-23: 0 findings (57 OS packages, 203
#   Python distributions, 4 npm packages).
#
# UPKEEP (a new LiteLLM version or a new finding)
# 1. Read LICENSE and enterprise/LICENSE.md at the new tag and look for other
#    enterprise directories (later versions moved it to litellm/enterprise). Update
#    the removals and the list of paths that may remain.
# 2. Scan the new upstream image. Drop each replacement that upstream ships fixed;
#    drop meteorjson-orjson once LiteLLM imports meteorjson itself.
# 3. Update the digest, LITELLM_RELEASE_TAG, the other ENV values (compare with
#    docker image inspect), the source archive of the UI notices, the expected
#    package lists and the versions of the bundled libraries above.
# 4. The Wolfi repository drops old package versions; when a pinned one is gone,
#    pin the current one, raise rN and scan again.
# 5. Set image.version, rebuild from an empty context, scan, and open a pull
#    request. Update every version and count in this header.

FROM ghcr.io/berriai/litellm-non_root@sha256:c626bac46847bc539118c252a63c430728088e1cd0707ca39ff4ed5f7868057a AS upstream

FROM scratch AS wheels
ADD --checksum=sha256:a03c1dac54ffe24bd0e8478b37aa19d8f89186a9ccc90e2acac88ad809deb3b3 \
    https://files.pythonhosted.org/packages/89/27/26e0ff3ad56081f0b33527ca308ff7ca75bbb6783013f63ba4f1f6cfa894/filelock-4.3.3-py3-none-any.whl /
ADD --checksum=sha256:3d0612c1d1e7fd52371329f466b0de4a84ffb57fc082b546b9d90657ce77b835 \
    https://files.pythonhosted.org/packages/6c/9b/62a54478970a9a56b08cef0fb95d8fd1ae22f4859565bcb3fea0395ed92d/semver-3.1.3-py3-none-any.whl /
ADD --checksum=sha256:5edb9b033dd55cecead9303370e6854c1a3b979669bde1c46024cde0228405b1 \
    https://files.pythonhosted.org/packages/9d/b5/36b52010264f40f35fcd469f62586c0d88753c16682f2e156c42347f884b/pypdf-7.2.0-py3-none-any.whl /
ADD --checksum=sha256:060c6f30fbd96e9413ff34a5320c3074b50e8624c4e5521c01f02579773c0eaf \
    https://files.pythonhosted.org/packages/4e/06/185cbd94548966d0d6b2818c2eb2dc0437d43b55c6b68593e6b14e9ca990/meteorjson-3.13.0-cp313-cp313-manylinux2014_x86_64.manylinux_2_17_x86_64.whl /
ADD --checksum=sha256:a6fb3a285d6a8388b5aaf9de3ff721acedcb3b195a98c9767f4ede9998e6db40 \
    https://files.pythonhosted.org/packages/7e/27/8a3aabac89abee7eac62dec376244d9433224db29dbe7dfe4b9ca708f4c8/meteorjson_orjson-0.1.0-py3-none-any.whl /
ADD --checksum=sha256:a52cb204e49d20cdbb66faf394d57f476e96c39c23a328442ab0194fc6bd1a2b \
    https://files.pythonhosted.org/packages/f0/8c/23075e589038284c9487f41cde531d35873f9da622fb4ac7d1d97bd9086e/google_re2-1.1.20251105-1-cp313-cp313-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl /

# License texts of components that the upstream image ships without them (see
# LICENSE NOTES), each from a pinned upstream commit, checked by SHA-256.
FROM scratch AS license-texts
ADD --checksum=sha256:074e6e32c86a4c0ef8b3ed25b721ca23aca83df277cd88106ef7177c354615ff \
    https://raw.githubusercontent.com/spdx/license-list-data/d46e94e2c78ceede1cfc63cfa0396472d2798d4c/text/Apache-2.0.txt /out/spdx/Apache-2.0.txt
ADD --checksum=sha256:7103d4f7f7e2f8ce10d282a05e0689637f8d6d9ef7b399d808d1da313e69b960 \
    https://raw.githubusercontent.com/spdx/license-list-data/d46e94e2c78ceede1cfc63cfa0396472d2798d4c/text/GCC-exception-3.1.txt /out/spdx/GCC-exception-3.1.txt
ADD --checksum=sha256:da37ffd5fcdf0a7d76af862a4330ea1076e1443b51782b2f912148357b7acabe \
    https://raw.githubusercontent.com/spdx/license-list-data/d46e94e2c78ceede1cfc63cfa0396472d2798d4c/text/GPL-1.0-only.txt /out/spdx/GPL-1.0-only.txt
ADD --checksum=sha256:aaf135472f81c5b4a0dca9367e5bb5e9750032b5bebe5442b36e4c0a47430df3 \
    https://raw.githubusercontent.com/spdx/license-list-data/d46e94e2c78ceede1cfc63cfa0396472d2798d4c/text/GPL-2.0-only.txt /out/spdx/GPL-2.0-only.txt
ADD --checksum=sha256:fb981668c18a279e285fc4d83fba1e836cc84dd4daa73c9697d3cfd2d8aca6e0 \
    https://raw.githubusercontent.com/spdx/license-list-data/d46e94e2c78ceede1cfc63cfa0396472d2798d4c/text/GPL-3.0-only.txt /out/spdx/GPL-3.0-only.txt
ADD --checksum=sha256:5749785c8bdefafcb5d798270ed0a967036fe2ca63dcedade1627565dfef81d2 \
    https://raw.githubusercontent.com/spdx/license-list-data/d46e94e2c78ceede1cfc63cfa0396472d2798d4c/text/LGPL-2.1-only.txt /out/spdx/LGPL-2.1-only.txt
ADD --checksum=sha256:66a3107d5ad6a058aab753eaac2047ccb2ed0e39465dd0fe5844da3e300d5172 \
    https://raw.githubusercontent.com/spdx/license-list-data/d46e94e2c78ceede1cfc63cfa0396472d2798d4c/text/MPL-2.0.txt /out/spdx/MPL-2.0.txt
ADD --checksum=sha256:592db1199aab67aafe4515db9808b420db122083807c5329b2f061951e79acbe \
    https://raw.githubusercontent.com/spdx/license-list-data/d46e94e2c78ceede1cfc63cfa0396472d2798d4c/text/blessing.txt /out/spdx/blessing.txt
ADD --checksum=sha256:0a56dbabe7d2ff65dea26e8b795fe42c6204a192b974d8e9304fe356ccda9fd1 \
    https://raw.githubusercontent.com/spdx/license-list-data/d46e94e2c78ceede1cfc63cfa0396472d2798d4c/text/bzip2-1.0.6.txt /out/spdx/bzip2-1.0.6.txt
ADD --checksum=sha256:1566d3e45ef9276ddbf693d9eb7e4fa60d25261c13f9feebb800158294d88cc8 \
    https://raw.githubusercontent.com/nodejs/node/941629326e97614302fbb7094fc4881da338ca26/LICENSE /out/nodejs/LICENSE
ADD --checksum=sha256:af68760b7e2115d97b35680d5f84c0096857d581e8c19c5f7642cfe98eda9f4c \
    https://raw.githubusercontent.com/pgbouncer/pgbouncer/7d38761c8f6c757238fde9f942cf9fe0cd272ae3/COPYRIGHT /out/pgbouncer/COPYRIGHT
ADD --checksum=sha256:c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4 \
    https://raw.githubusercontent.com/huggingface/tokenizers/7f1623b90b5adfb9bc327d4c3468d2f70bbce262/LICENSE /out/tokenizers/LICENSE
ADD --checksum=sha256:c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4 \
    https://raw.githubusercontent.com/open-telemetry/opentelemetry-python-contrib/a34b6fa56948bebb539cfece22adf5d022cc3c19/LICENSE /out/opentelemetry-python-contrib/LICENSE
ADD --checksum=sha256:3d6af92ff8a4c2cdf69afb1cf44edea727922f5cd0cf8b5f72b11cdecac8fdfd \
    https://raw.githubusercontent.com/postgres/postgres/724edf9bde9d356724ad384a2e196edc3c9f80f7/COPYRIGHT /out/postgresql/COPYRIGHT
ADD --checksum=sha256:7d5450cb2d142651b8afa315b5f238efc805dad827d91ba367d8516bc9d49e7a \
    https://raw.githubusercontent.com/openssl/openssl/f4dc4d58b48d346a8270183f89acf826d459b0ca/LICENSE.txt /out/openssl/LICENSE.txt
ADD --checksum=sha256:f83512c49bc8cbc44ca6b8783e989a03b4051508b30563b3f9d7956eefae9151 \
    https://raw.githubusercontent.com/krb5/krb5/b9ad6c49505c96a088326b62a52568e3484f2168/NOTICE /out/krb5/NOTICE
ADD --checksum=sha256:9d6e5d1632140a6c135b251260953650d17d87cd1124f87aaf72192aa4580d4b \
    https://raw.githubusercontent.com/cyrusimap/cyrus-sasl/9a9907b557a9e74cb0f7f1afd1ce1396eee59503/COPYING /out/cyrus-sasl/COPYING
ADD --checksum=sha256:dc626520dcd53a22f727af3ee42c770e56c97a64fe3adb063799d8ab032fe551 \
    https://raw.githubusercontent.com/besser82/libxcrypt/db70b42bd7b2a5b00a8580c8dec0aa66791c950a/COPYING.LIB /out/libxcrypt/COPYING.LIB
ADD --checksum=sha256:9144e66d8140feb84f0e4e344906ac425378896320032e0248567ef195cf0135 \
    https://raw.githubusercontent.com/besser82/libxcrypt/db70b42bd7b2a5b00a8580c8dec0aa66791c950a/LICENSING /out/libxcrypt/LICENSING
ADD --checksum=sha256:680f852df303874fe9c722283a7da571ae9a0477768df8af1e363298e2adc51e \
    https://raw.githubusercontent.com/tytso/e2fsprogs/036a84710dfe0d9b47cba835b8eba38a06a447ea/COPYING /out/e2fsprogs/COPYING
ADD --checksum=sha256:c79a7fea0e3cac04cd43f20e7b648e5a0ff8fa5344e644b0ee09ca1162b62747 \
    https://raw.githubusercontent.com/abseil/abseil-cpp/76bb24329e8bf5f39704eb10d21b9a80befa7c81/LICENSE /out/abseil-cpp/LICENSE
ADD --checksum=sha256:83965b843b98f670d3a85bd041ed4b372c8ec50d7b4a5995a83ac697ba675dcb \
    https://raw.githubusercontent.com/pybind/pybind11/a2e59f0e7065404b44dfe92a28aca47ba1378dc4/LICENSE /out/pybind11/LICENSE
ADD --checksum=sha256:310fe25c858a9515fc8c8d7d1f24a67c9496f84a91e0a0e41ea9975b1371e569 \
    https://raw.githubusercontent.com/openldap/openldap/b9c1d8f93d7a532b6b17a32b52dfc14530e139f7/LICENSE /out/openldap/LICENSE
ADD --checksum=sha256:5b4dfc20608c4d5d75573e899569b8ee0e06658ebcf14fa14566e309bcbab14c \
    https://raw.githubusercontent.com/openldap/openldap/b9c1d8f93d7a532b6b17a32b52dfc14530e139f7/COPYRIGHT /out/openldap/COPYRIGHT
ADD --checksum=sha256:86657b4c0fe868d7cbd977cb04c63b6c667e08fa51595a7bc846ad4bed8fc364 \
    https://raw.githubusercontent.com/SELinuxProject/selinux/2b69984b0c13203a022d38497c1cc427f279ca78/libselinux/LICENSE /out/libselinux/LICENSE
ADD --checksum=sha256:51b3dea44f63338b84b9c97b3d793826a8397309068cf9379a423216ab8ea5b2 \
    https://raw.githubusercontent.com/PCRE2Project/pcre1/c52be808155d837c54fd1bfde3d2b21e4d8900f7/LICENCE /out/pcre/LICENCE

# The browser bundle of the admin UI carries no notices for the npm packages it
# was built from. Collect them from the packages of the UI's own lock file; no
# package leaves this stage, only the text file.
FROM node:24.19-alpine3.24@sha256:d32cdf619f63fe0471182d08996dd516c6275bb5fd31ae06e55a570bd9e1ad43 AS ui-notices
ADD --checksum=sha256:4efa560148a0dde39f57649ca68ac662f09b4e7c0bb2cba6c43669781114bf18 \
    https://codeload.github.com/BerriAI/litellm/tar.gz/92f40556109b96aba18581d0737c48c4f94c9c3a /tmp/litellm.tar.gz
RUN <<'SH'
set -eu
top=litellm-92f40556109b96aba18581d0737c48c4f94c9c3a/ui/litellm-dashboard
mkdir -p /src /out
tar -xzf /tmp/litellm.tar.gz -C /src --strip-components=3 \
    "$top/package.json" "$top/package-lock.json" "$top/vendor" "$top/src/components/chat/moyai"
cd /src
npm ci --omit=dev --ignore-scripts --no-audit --no-fund
cat > /tmp/notices.cjs <<'JS'
const fs = require("fs"), path = require("path");
const lock = JSON.parse(fs.readFileSync("package-lock.json", "utf8")).packages;
const wanted = /^(licen[cs]e|notice|copying|ofl)([._-]|$)/i;
const out = ["License notices of the npm packages in the lock file of the LiteLLM admin UI",
  "(production dependencies). A package listed here is not necessarily part of",
  "the browser bundle.", ""];
let count = 0;
for (const dir of Object.keys(lock).filter((p) => p.startsWith("node_modules/")).sort()) {
  if (!fs.existsSync(path.join(dir, "package.json"))) continue;
  const pkg = JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf8"));
  const files = fs.readdirSync(dir).filter((f) => wanted.test(f) && fs.statSync(path.join(dir, f)).isFile()).sort();
  if (pkg.name === "@litellm/lens-ui") files.push("public/assets/logos/coding-agent-logos.LICENSE");
  out.push("=".repeat(78), pkg.name + "@" + pkg.version, "Declared license: " + JSON.stringify(pkg.license ?? null));
  if (!files.length) out.push("The package ships no license file.");
  for (const f of files) out.push("--- " + f + " ---", fs.readFileSync(path.join(dir, f), "utf8"));
  count += 1;
}
if (count < 50) throw new Error("only " + count + " packages");
fs.writeFileSync("/out/THIRD_PARTY_NOTICES.txt", out.join("\n") + "\n");
JS
node /tmp/notices.cjs
cp src/components/chat/moyai/FONT-LICENSE.txt /out/moyai-FONT-LICENSE.txt
cp src/components/chat/moyai/LICENSE.txt /out/moyai-LICENSE.txt
SH

FROM upstream AS patched
USER 0
RUN --mount=type=bind,from=wheels,target=/wheels <<'SH'
set -eu
test "$(uname -m)" = x86_64
apk info -v | sort > /tmp/before
apk add --no-cache \
    glibc-2.44=2.44-r39 glibc-2.44-locale-posix=2.44-r39 \
    ld-linux-2.44=2.44-r39 libcrypt1-2.44=2.44-r39 \
    openssl-4.0=4.0.4-r6 openssl-4.0-libcrypto=4.0.4-r6 openssl-4.0-libssl=4.0.4-r6 \
    nodejs-26=26.15.1-r0
apk info -v | sort > /tmp/after
# Exactly these packages differ from the upstream image afterwards.
cat > /tmp/expected <<'EOF_PACKAGES'
PQC-MLDSA-1-r0
PQC-MLKEM-1-r0
PQC-RFC-10024-1-r0
PQC-SLHDSA-1-r0
glibc-2.44-2.44-r39
glibc-2.44-locale-posix-2.44-r39
ld-linux-2.44-2.44-r39
libcrypt1-2.44-2.44-r39
nodejs-26-26.15.1-r0
openssl-4.0-4.0.4-r6
openssl-4.0-libcrypto-4.0.4-r6
openssl-4.0-libssl-4.0.4-r6
wolfi-openssl-cbom-1-r0
EOF_PACKAGES
grep -vxFf /tmp/before /tmp/after > /tmp/changed
diff /tmp/expected /tmp/changed

# The pip wheel of the OS package py3-pip-wheel runs from its archive and is
# never installed. pip removes each old distribution by its own file list.
site=/app/.venv/lib/python3.13/site-packages
pip() { PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$(echo /usr/share/python-wheels/pip-*.whl)" python -m pip --no-cache-dir --disable-pip-version-check "$@"; }
pip freeze --all | sort > /tmp/py-before
pip uninstall --yes --root-user-action=ignore \
    orjson litellm-enterprise ddtrace ddtrace-internal
pip install --root-user-action=ignore --no-index --no-deps --no-compile /wheels/*.whl
pip freeze --all | sort > /tmp/py-after
cut -d' ' -f1 /tmp/py-before > /tmp/py-b
cut -d' ' -f1 /tmp/py-after > /tmp/py-a
cat > /tmp/py-expected <<'EOF_PYTHON'
- ddtrace-internal==0.1.0
- ddtrace==4.15.6
- filelock==4.2.4
- litellm-enterprise
- orjson==3.13.0
- pypdf==6.21.4
- semver==3.1.0
+ filelock
+ google-re2
+ meteorjson
+ meteorjson-orjson
+ pypdf
+ semver
EOF_PYTHON
{ grep -vxFf /tmp/py-a /tmp/py-b | sed 's/^/- /'; grep -vxFf /tmp/py-b /tmp/py-a | sed 's/^/+ /'; } > /tmp/py-changed
diff /tmp/py-expected /tmp/py-changed

# Everything under LiteLLM's commercial license: the enterprise/ directory of
# the source tree (with its archived wheels and sdists) and the
# litellm-enterprise package. What remains with that word in its name is
# outside enterprise/ and MIT.
rm -rf /app/enterprise
rm -rf "$site/litellm_enterprise"
find / -xdev -iname '*enterprise*' | sort > /tmp/left
cat > /tmp/left-expected <<EOF_LEFT
$site/litellm/proxy/enterprise_billing
$site/litellm/proxy/example_config_yaml/enterprise_config.yaml
EOF_LEFT
diff /tmp/left-expected /tmp/left

# As upstream leaves them; its two root-owned entries keep group 0.
find /app/.venv -user 0 -not -path '*/litellm_proxy_extras/*' -exec chown -h 65534:65533 {} +

# LiteLLM's own files are the ones its wheel recorded.
python -I - <<'PY'
import base64, csv, hashlib, pathlib
site = pathlib.Path("/app/.venv/lib/python3.13/site-packages")
seen = 0
for name, digest, _ in csv.reader(open(site / "litellm-1.110.4.dist-info/RECORD")):
    if digest:
        kind, want = digest.split("=", 1)
        got = base64.urlsafe_b64encode(hashlib.new(kind, (site / name).read_bytes()).digest()).rstrip(b"=").decode()
        assert got == want, name
        seen += 1
assert seen > 1000, seen
PY
rm -rf /tmp/* /root/.cache /var/cache/apk/*
SH
COPY --from=license-texts --chmod=0644 /out /usr/share/licenses/litellm-bundled
COPY --from=ui-notices --chmod=0644 /out /usr/share/licenses/litellm-bundled/admin-ui
RUN find /usr/share/licenses/litellm-bundled -type d -exec chmod 0755 {} +

# One layer: the removed files stay in no lower layer of the image.
FROM scratch
COPY --from=patched / /
ENV PATH=/app/.venv/bin:/usr/local/sbin:/usr/local/bin:/usr/bin:/usr/sbin:/sbin:/bin \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    LITELLM_RELEASE_TAG=v1.110.4 \
    PRISMA_BINARY_CACHE_DIR=/opt/prisma/binaries \
    PRISMA_CLI_PATH=/opt/prisma/binaries/node_modules/.bin/prisma \
    PRISMA_CLI_QUERY_ENGINE_TYPE=binary \
    HOME=/app \
    LITELLM_NON_ROOT=true \
    PRISMA_SKIP_POSTINSTALL_GENERATE=1 \
    PRISMA_HIDE_UPDATE_MESSAGE=1 \
    PRISMA_ENGINES_CHECKSUM_IGNORE_MISSING=1 \
    PRISMA_OFFLINE_MODE=true
WORKDIR /app
USER 65534
EXPOSE 4000/tcp
ENTRYPOINT ["/app/docker/prod_entrypoint.sh"]
CMD ["--port", "4000"]
LABEL org.opencontainers.image.source="https://github.com/ppippi-dev/docker-images-for-cve" \
      org.opencontainers.image.version="1.110.4-oss-r1" \
      org.opencontainers.image.base.name="ghcr.io/berriai/litellm-non_root:v1.110.4" \
      org.opencontainers.image.base.digest="sha256:c626bac46847bc539118c252a63c430728088e1cd0707ca39ff4ed5f7868057a" \
      org.opencontainers.image.description="LiteLLM 1.110.4 without its commercially licensed parts, with upgraded Wolfi and Python packages; requires a fresh vulnerability scan before use"
