# docker-images-for-cve

Recipes that rebuild public open-source container images so that a
vulnerability scan of the result reports no finding with a CVSS v3 base score
above zero. Each recipe is one `<name>/Dockerfile`. The workflow
`.github/workflows/build-images.yml` builds it from an empty context, runs the
recipe's checks, scans it with Trivy and publishes it to
`ghcr.io/ppippi-dev/<name>`. Only the newest version of each image is kept.

## Rules

- Inputs are public upstream artifacts only, each pinned: images by digest,
  downloads by SHA-256, OS packages and Python wheels by exact version,
  source by tag and a commit the build verifies, Go modules by exact version.
- Open source is changed at Dockerfile level only. Allowed: swap the base
  image, upgrade vulnerable OS packages, replace or remove a vulnerable helper
  binary, install a published fixed wheel of a vulnerable Python package in
  place of the shipped one, replace a library that has no fixed release with a
  maintained drop-in fork, leave out components under a commercial license or
  without a stated license, add a public library that the recipe header names,
  remove development files of dependencies that the build tool never reads,
  reinstall unmodified upstream packages on a clean base, rebuild upstream
  source at a pinned tag and commit with a fixed toolchain, and in that
  rebuild raise the versions of vulnerable dependencies to exact versions (for
  Go: `go get`, `go mod tidy` and, where upstream vendors, `go mod vendor`).
  Where a raised dependency breaks the build, the rebuild may apply, file by
  file, the diff of a named upstream commit that adapts that file to it. The
  commit must be merged to the default branch of the same upstream repository;
  the build fetches it by full hash and checks the resulting file by blob
  hash; and the change is dropped as soon as an upstream release carries it.
  The recipe header lists every raised dependency and every such file with its
  commit, and the build fails if anything else changes. Not allowed: any other
  edit of upstream program source files.
- Nothing of any private project or organization in files, commit messages or
  branch names: no host, registry, account, cluster, namespace, environment,
  team, internal system or process names, no configuration values of a
  deployment, no credentials, local paths, logs or scan reports. Write in
  English, in the plain style of the existing files, about the recipes and
  their upstream projects only.
- The README and recipe headers state the present state only; history belongs
  in commit messages.
- Track this README, the recipes (`<name>/Dockerfile`) and the reviewed
  workflows only. Keep test files and reports outside the repository and
  exported images out of the Git tree: image tars are release files only (see
  Release files). Functional checks live in `build-images.yml`.
- No ignore files, severity filters or `--ignore-unfixed`. Every finding of a
  fresh scan is kept; any CVSS v3 score above zero, or a missing or invalid v3
  assessment, blocks publication.
- Upstream license notices are kept. Each recipe header lists the licenses of
  what the image contains.
- Each package keeps one version, the newest published `v<version>`. Every
  main run of `build-images.yml` for a recipe (push or manual) deletes all
  other versions of its package once `v<version>` pulls anonymously (see step
  9).
- Merging to main publishes immediately and publicly. Judge the license
  conditions of the image contents before merging.
- Before every push, read the full diff, the commit message and the branch
  name against the rules above.

## Recipes

| Name | Upstream | What the recipe changes |
|---|---|---|
| `vllm` | vLLM 0.34.0 | Unmodified PyPI wheels, hash-locked, on Amazon Linux 2023 minimal; setuptools raised above vLLM's cap and tilelang above its exact pin; `VLLM_USE_AOT_COMPILE=0` by default. |
| `postgres` | `postgres:16.16-alpine3.24` | Upgrades Alpine busybox and krb5-libs and replaces gosu with Alpine's su-exec; PostgreSQL files unchanged. |
| `nginx-ingress` | `public.ecr.aws/nginx/nginx-ingress:5.8.2-alpine` | Rebuilds the controller from the v5.8.2 tag with Go 1.27.5 and golang.org/x/net raised to 0.64.0; Alpine packages, nginx, modules and templates unchanged. |
| `tempo` | Grafana Tempo 3.1.2 (`docker.io/grafana/tempo:3.1.2`) | Rebuilds `/tempo` from the v3.1.2 tag with Go 1.27.5, golang.org/x/net raised to 0.64.0 and the OpenTelemetry Collector modules raised to the versions of the upstream main branch (configgrpc and confighttp 1.71.0, and what they require), with the receiver shim change of upstream commit dfe21cec8 that they need; distroless static-debian13 base in place of static-debian12. |
| `aws-sigv4-proxy` | AWS SigV4 Proxy 1.13.1 (`public.ecr.aws/aws-observability/aws-sigv4-proxy:1.13.1`) | Rebuilt from the v1.13.1 tag with Go 1.26.11 and golang.org/x/sys raised to 0.44.0, on scratch as upstream with the Alpine CA bundle; license files added. |
| `vault-secrets-operator` | `public.ecr.aws/hashicorp/vault-secrets-operator:1.6.2` (BUSL-1.1) | Rebuilds the manager from tag v1.6.2 with Go 1.27.4 and raised go-jose, golang.org/x/crypto, golang.org/x/net and OpenTelemetry modules on a newer distroless static Debian 13 base; CRD scripts and runtime config unchanged; the license is also added under `/usr/share/licenses`. |
| `kube-rbac-proxy` | `quay.io/brancz/kube-rbac-proxy:v0.23.1` | Rebuilds the binary from the v0.23.1 tag with Go 1.27.4 and raised golang.org/x and OpenTelemetry module versions (and what they require), on a newer distroless static Debian 13 nonroot base; entrypoint, user and ports unchanged. |
| `k8s-device-plugin` | `nvcr.io/nvidia/k8s-device-plugin:v0.20.2` | Rebuilds the four binaries from the v0.20.2 tag with Go 1.27.5 and golang.org/x/net raised to 0.64.0 (and what it requires) on Amazon Linux 2023 minimal with util-linux-core; busybox and the NVIDIA distroless base are not used. |
| `mariadb` | `mariadb:12.3.4-ubi10` | Replaces gosu with a shell stand-in on util-linux nsenter; RPMs, MariaDB files and configuration unchanged. |
| `grafana` | Grafana OSS 13.4.0 (`docker.io/grafana/grafana:13.4.0`) | Assembles the release tarball (pinned by SHA-256) on the Alpine 3.24.4 base as upstream does, with Alpine OpenSSL, zlib and busybox upgraded; rebuilds `grafana` from the v13.4.0 tag and the backends of all 15 bundled data source plugins from their tags with Go 1.27.5 and raised golang.org/x/net, x/crypto and OpenTelemetry modules; the rebuilt plugins lose their Grafana signature and are allowed as unsigned through `GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS`; the tempo plugin is kept without its backend (its data source proxy works, Grafana-side Tempo queries do not); frontend and configuration unchanged. |
| `node-vite` | Library image: Vite 8.3.8 build tools on Node.js 24 (no upstream image) | Node.js 24 from Amazon Linux 2023 minimal and the runtime npm packages of a lock embedded in the recipe, installed with `npm ci --omit=dev` in `/web/node_modules`; npm is removed and the SHA-256 sums of the lock files are in `/opt/deps/lock.sha256`. |
| `python-fastapi` | Library image: FastAPI 0.136.3 on Python 3.12 (no upstream image) | Python 3.12 from Amazon Linux 2023 minimal and a virtual environment `/opt/venv` with the 31 PyPI wheels of a pin list embedded in the recipe, installed with `--no-deps --only-binary :all:`; pip is removed and the SHA-256 sum of the list is in `/opt/deps/lock.sha256`; the license texts of the native libraries that the wheels bundle without them are added under `/usr/share/licenses/python-fastapi-bundled/`. |
| `apisix` | Apache APISIX 3.21.0 (`docker.io/apache/apisix:3.21.0-redhat`) | Copies the APISIX and OpenResty trees of the official image, unmodified, onto Amazon Linux 2023 minimal in place of UBI 9, with the stock configuration and plugins; no brotli library; license texts the official image lacks are added under `/usr/share/licenses/apisix-bundled/`. The bundled OpenSSL 3.5.9, nginx 1.31.9, zlib 1.3.2 and Wasmtime 0.38.1 are outside the scan and have known CVEs (see the recipe header). |
| `litellm` | LiteLLM 1.110.4 (`ghcr.io/berriai/litellm-non_root:v1.110.4`) | Leaves out everything under LiteLLM's commercial license (`enterprise/`, `litellm-enterprise`), and ddtrace, which requires a package without a stated license; replaces orjson, which has open advisories and no fixed release, with its fork meteorjson through that project's import shim; upgrades Wolfi glibc, OpenSSL and Node.js and the filelock, semver and pypdf wheels (pypdf above LiteLLM's cap); adds google-re2 and license texts; copied into one layer; LiteLLM's own files, user, entrypoint and paths unchanged. |
| `rust-axum` | Library image: Rust 1.99.1 on Alpine 3.24 with the crates of an axum 0.8.9 lock (no upstream library image) | The official `rust:1.99.1-alpine` image with Alpine busybox, OpenSSL and zlib upgraded, cargo-auditable 0.7.7, and the 200 crates.io crates of a lock embedded in the recipe, vendored in `/opt/deps/vendor` and set as cargo's source, so `cargo auditable build --release --locked --offline` runs without network; the development `Cargo.lock` files of the crates are removed; the lock is in `/opt/deps/Cargo.lock` and the SHA-256 sum of its checksum lines in `/opt/deps/lock.sha256`. The prebuilt cargo is outside the scan and contains gix 0.85.0, which has a known advisory (see the recipe header). |

A rebuilt binary is not the upstream release binary: it comes from the same
tag with the dependency versions and backported upstream changes the recipe
header lists. `vault-secrets-operator`
is source-available under the Business Source License 1.1, not open source;
its use, including the limit on production use, is governed by that license
(see the recipe header and `/usr/share/licenses` in the image). `tempo` and
`grafana` are AGPL-3.0: whoever redistributes the image, or runs it for users
over a network, takes on that license's source obligations (see the recipe
header).

`node-vite`, `python-fastapi` and `rust-axum` are library images, not rebuilds
of an upstream image. Each is named by what it contains and holds only
third-party packages from a lock embedded in its recipe, no application
source. A build on such an image needs no package download: it copies its own
lock files, checks them against `/opt/deps/lock.sha256` (the recipe header
shows how) and adds only its own sources. Their contents include LGPL-3.0
(psycopg) and MPL-2.0 (certifi, lightningcss) components; see the recipe
headers.

In these images the license texts are the files each package ships (in
`/web/node_modules/<package>/`, in the `.dist-info` folders under `/opt/venv`
or in `/opt/deps/vendor/<crate>-<version>/`) and the OS package texts in
`/usr/share/licenses` (`rust-axum` has no OS package texts, as its upstream
image has none). `python-fastapi` also adds, under
`/usr/share/licenses/python-fastapi-bundled/`, the texts of the native
libraries that its wheels bundle without them. Each recipe header lists the
upstream source of its components in a Sources block.

A recipe whose fresh scan fails is not republished and nothing is deleted; its
published version stays as it was until the recipe is updated (see Upkeep).

## Add or update a recipe

1. Use a folder named after the open-source project in lowercase kebab-case
   (`<name>/Dockerfile`). The folder name becomes the package name.
2. Start the Dockerfile with a header like the existing recipes: LICENSE NOTES,
   PUBLIC REPOSITORY RULES, SCAN SCOPE (what the scanner cannot see), CHANGES
   against the upstream image, build and scan commands, baseline findings and
   UPKEEP steps.
3. Set `org.opencontainers.image.version` to `<upstream>-<variant>-rN`, for
   example `16.16-alpine3.24-r4`. Start at `r1` for a new upstream version and
   raise `rN` to publish a rebuild of the same one. Never go back to an earlier
   label: its version was deleted, so it would be published again with other
   contents.
4. Build from an empty context, as CI does:

   ```
   docker build --platform linux/amd64 -t <name>-cve:<version> - < <name>/Dockerfile
   ```

5. Scan with every severity and no ignores:

   ```
   trivy image --scanners vuln --pkg-types os,library --ignorefile '' \
     --ignore-unfixed=false --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
     --exit-code 1 <name>-cve:<version>
   ```

6. Add the recipe's functional checks to `build-images.yml` as one step
   conditioned on `matrix.oss == '<name>'`, defined with an anchor in the
   `verify-pr` job (`- &<name>_runtime`) and referenced in the main job before
   `*scanner` (`- *<name>_runtime`). Use only values generated during the run.
7. Open a pull request. CI builds, checks and scans the changed recipes (all
   recipes when the workflow changes) and publishes nothing. Change the
   workflow through a pull request too: a push to main that changes only the
   workflow runs no recipe job.
8. Merging to main publishes: the push builds, checks and scans the recipes
   whose Dockerfile changed, then pushes `sha-<commit>` and `v<version>`. A
   new package may be public as soon as it is pushed, so merging is
   publication: judge the license conditions of everything the image contains
   before merging. A published `v<version>` is never re-pointed; if it exists,
   nothing is pushed.
9. Once `v<version>` is published (pushed by this run, or already present)
   and pulls anonymously, the job deletes every other version of that package:
   older `v<version>` and `sha-<commit>` tags and untagged manifests. If
   `v<version>` is an image index, the package listing does not show exactly
   one version with its digest, or another version was created after it, it
   deletes nothing and fails. A version GitHub refuses to delete (a public
   version with more than 5,000 downloads) is listed in the step summary and
   the job fails.

A push run that was replaced by a newer one, or that refused to publish because
main had advanced, leaves its recipe unpublished: run the workflow manually on
main with that recipe name (or `all`). A manual run on main also builds, checks
and scans the recipe, publishes `v<version>` if it is absent and deletes every
other version of the package.

## Use an image

Only the newest version of each image is kept. Every main run of
`build-images.yml` for a recipe deletes all older versions of its package;
their tags and digests then no longer pull. Pin the digest, not only the tag,
and move to the new digest when a new version appears; to keep an older one,
copy it into your own registry.

```
docker pull ghcr.io/ppippi-dev/<name>:v<version>
docker buildx imagetools inspect ghcr.io/ppippi-dev/<name>:v<version>
# then reference ghcr.io/ppippi-dev/<name>@sha256:<digest>
```

To recheck the published tag without rebuilding, run the manual workflow
`Verify published image with Podman` (`verify-published.yml`) with the package
name, tag and expected digest. `verify-published.yml` only reads; it deletes
nothing.

A zero result is a statement about one scanner and one database on one day.
Scan the exact digest with your own scanner and policy before use, and read the
recipe header for what the scan does not cover.

## Release files

For tools that download one file by URL, a GitHub release of this repository
holds one image as one tar: tag `<name>-v<version>`, file
`<name>_v<version>.tar`. The tar is the linux/amd64 image of the registry,
unchanged: `docker save` of the image pulled by digest. The release text gives
the source address, the image digest and the SHA-256 sum of the file. A release
may also hold an unmodified official image that needs no recipe; its text says
so, states the licenses and where the source is.

```
sha256sum <name>_v<version>.tar
docker load --input <name>_v<version>.tar
trivy image --input <name>_v<version>.tar
```

A release file stays when a newer image is published. GitHub limits one file to
less than 2 GiB.

## Upkeep

Update a recipe, following its UPKEEP steps, when:

- upstream publishes a new release,
- the base image publishes a new date release, or
- a fresh scan reports a new finding.

To retire a recipe, remove its folder and README row in a pull request. No
workflow touches its package afterwards; delete the package in its settings.

Nothing rescans published images on a schedule. To rescan every recipe with a
fresh database, run the workflow manually on a branch other than main with
`all`: it builds, checks and scans without publishing.
