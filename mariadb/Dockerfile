# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# LICENSE NOTES
# Package-level remediation of the official Docker Library image
# mariadb:12.3.4-ubi10 (linux/amd64, Red Hat Universal Base Image 10 minimal).
# MariaDB itself is not rebuilt: every RPM and every file except the
# user-switch helper keeps its upstream bytes (checked below). MariaDB Server
# and Galera are GPL-2.0 (MariaDB-shared, the client library, is LGPL-2.1;
# COPYING and THIRDPARTY are in /usr/share/doc/MariaDB-server-12.3.4). The
# Docker Library scripts docker-entrypoint.sh and healthcheck.sh come from
# https://github.com/MariaDB/mariadb-docker (GPL-2.0); as in the upstream
# image, that repository's license file is not in the image. The UBI packages
# keep their own licenses and are redistributable under the Red Hat Universal
# Base Image EULA (https://www.redhat.com/en/about/red-hat-end-user-license-agreements#UBI);
# the EPEL packages (pwgen, pv, jemalloc, gperftools-libs, libunwind) keep
# theirs (rpm -qi lists each). The gosu stand-in is a short shell script
# written below.
# A successful CVE scan or functional test does not establish license clearance.
#
# PUBLIC REPOSITORY RULES
# - Track README.md, <open-source-name>/Dockerfile and reviewed build workflows only.
#   Never commit organization data, configuration,
#   hostnames, credentials, certificates, logs, scan reports, SBOMs or image TARs.
# - Use public upstream artifacts only; pin images by digest (the file-list
#   check below enforces that nothing else changes).
#   Record each dependency change here for review.
# - Change open source at Dockerfile level only (base image, OS packages, helper
#   binaries); never patch upstream code files.
# - No local COPY/ADD, host-directory build mounts, private package indexes or
#   secret-valued ARG/ENV. Build from stdin with an empty context (command below).
# - Keep test files, reports and exported images outside this repository;
#   functional checks live in .github/workflows/build-images.yml. Never use
#   CVE ignores, severity filtering or --ignore-unfixed to claim a clean image.
# - Re-scan every candidate with a fresh vulnerability DB and retain all findings.
#   No runtime/compiler exceptions: every component must satisfy CVSS v3 = 0.
#   Any v3 score > 0, unknown/malformed assessment, or scanner error blocks.
# - Preserve upstream license notices; an image contains multiple licenses.
# - image.version is <upstream>-<variant>-rN (12.3.4-ubi10-r1). Main
#   publishes each image.version once as v<image.version>; a published version
#   tag is never re-pointed. Raise rN (-r1 -> -r2) to publish a rebuild of the
#   same upstream image; start again at -r1 for a new upstream tag.
#
# SCAN SCOPE
# Trivy matches the RPMs against Red Hat's security data and skips third-party
# RPMs ("Skipping third-party packages" in its debug log). An image scan
# therefore does not assess:
# - the MariaDB RPMs MariaDB-server, MariaDB-server-compat,
#   MariaDB-server-galera, MariaDB-client, MariaDB-client-compat,
#   MariaDB-backup, MariaDB-common and MariaDB-shared: follow the CVEs fixed
#   in MariaDB (https://mariadb.org/security/);
# - galera-4: follow the Galera releases
#   (https://github.com/mariadb-corporation/galera/tags);
# - the EPEL packages epel-release, gperftools-libs, jemalloc, libunwind, pv
#   and pwgen, which Red Hat's data does not track: follow the EPEL 10 updates
#   (https://bodhi.fedoraproject.org/updates/?releases=EPEL-10).
# When one of them lists a fix, move to a newer upstream build that has it.
#
# USAGE NOTES (as for the upstream UBI image)
# - The socket is /run/mariadb/mariadb.sock (/etc/my.cnf.d/docker.cnf). With a
#   read-only root filesystem, mount writable /var/lib/mysql, /run/mariadb and
#   /tmp.
# - The image sets no locale. Without a UTF-8 locale in the environment the
#   mariadb client uses latin1, so the entrypoint loads non-ASCII text in
#   /docker-entrypoint-initdb.d/*.sql double-encoded. Set LANG=C.UTF-8 on the
#   container (the Ubuntu-based tags set it in the image).
#
# CHANGES AGAINST THE UPSTREAM IMAGE, and nothing else
# - gosu is removed. /usr/local/bin/gosu is a shell script that takes the same
#   "user[:group] command [args]" form and runs the command through util-linux
#   nsenter --setuid --setgid (no namespace is entered), so the unchanged
#   entrypoint can still drop from root to mysql (exec gosu mysql
#   "${BASH_SOURCE[0]}" "$@") and healthcheck.sh --su-mysql works. HOME is set
#   from the account as gosu does; the user must exist in /etc/passwd; "gosu
#   --version" is not provided. Started as root it needs only CAP_SETUID and
#   CAP_SETGID, as gosu, and clears the supplementary groups (mysql has none).
#   Called by a non-root user for that user and its primary group, it keeps
#   the caller's groups and succeeds where gosu fails; it gains no privilege
#   (any other switch fails with EPERM). The image user is mysql (999:999), as
#   upstream, so the entrypoint calls it only when started as root.
# - ENV GOSU_VERSION is dropped. Other config (ENV, USER, ENTRYPOINT, CMD,
#   VOLUME, EXPOSE, WORKDIR) equals upstream. The upstream labels are replaced
#   by the labels below.
# - Layers are flattened, so the removed gosu is physically absent from every
#   layer, not only hidden by a whiteout.
# The build fails unless gosu is the only path whose type, mode, owner, link
# target or content changes, the entrypoint and healthcheck.sh call gosu as
# expected, the stand-in switches to mysql with its IDs and HOME, the socket
# stays upstream's and the server version is 12.3.4.
#
# Build (linux/amd64 only; no local build context is sent):
#   docker build --platform linux/amd64 -t mariadb-cve:12.3.4-ubi10-r1 - < mariadb/Dockerfile
# Supplementary public scan (run outside this repository):
#   trivy image --scanners vuln --ignorefile '' --ignore-unfixed=false \
#     --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL --exit-code 1 \
#     mariadb-cve:12.3.4-ubi10-r1
# CI also starts the server as uid 999 with a read-only root (writable
# /var/lib/mysql, /run/mariadb and /tmp, LANG=C.UTF-8) and as root, loads init
# scripts with non-ASCII rows, checks healthcheck.sh, connects from a second
# container with a password and restarts it on the same volume.
#
# Baseline: upstream 12.3.4-ubi10, platform manifest
#   sha256:5d4de3c98bf36702f5be8bbb0b50efabc70f8b74d437e524c4904375693de303
#   (Trivy 0.76.2, DB 2026-12-06): 61 findings, all with a fixed version, all
#   in /usr/local/bin/gosu 1.20 (60 Go stdlib, 1 golang.org/x/sys v0.1.0;
#   upstream does not rebuild gosu for stdlib CVEs). No finding in the RPMs.
#   The same scan of the other current tags: 12.3.4 (Ubuntu 24.04) 157 and
#   13.1.2 (Ubuntu 26.04) 199, each with dozens of Ubuntu findings without a
#   fixed version; 11.8.10 (Ubuntu 24.04) 157 and 11.8.10-ubi9 468 (407 in
#   RHEL 9 packages without a fixed version); 13.1.2-ubi10 the same 61 in
#   gosu. 12.3 is the newest long-term release line (tag lts); 13.1 is a
#   short-term rolling release.
#
# UPKEEP (a new upstream 12.3.x tag, a new UBI image, or a new finding)
# 1. Upstream: find the newest 12.3.x-ubi10 tag in the Tags lines of
#    https://github.com/docker-library/official-images/blob/master/library/mariadb
#    and its index digest with docker buildx imagetools inspect
#    public.ecr.aws/docker/library/mariadb:<tag> (the official-image mirror).
#    Scan it as is (command above, on the upstream tag). If it scans 0, the
#    recipe is not needed: retire it (see README, Upkeep).
# 2. Otherwise set FROM to that tag and index digest, update the
#    MARIADB_VERSION test, the ENV block (docker image inspect --format
#    '{{json .Config.Env}}' <upstream>, without GOSU_VERSION) and the
#    base.name/base.digest/description labels. If the gosu-call check fails,
#    confirm that the upstream entrypoint and healthcheck.sh still call gosu
#    only in the "gosu user command" form, then update the expected lines.
#    Update every version in this header too, Baseline included.
# 3. If the scan names RPMs, first look for a newer upstream build of the
#    tag (the Docker Library rebuilds it when the UBI base changes). Otherwise
#    upgrade only the named RPMs to their fixed versions with microdnf from
#    the UBI repositories, list them in CHANGES and extend the file-list check.
# 4. Build. The file-list check prints the real change; it must stay
#    /usr/local/bin/gosu alone.
# 5. Set image.version (new upstream: <mariadb>-ubi10-r1; same upstream: raise
#    rN), rebuild from an empty context, scan, and open a pull request: CI runs
#    the same build, checks and scan without publishing.

FROM public.ecr.aws/docker/library/mariadb:12.3.4-ubi10@sha256:b9cfb4beccd5014267f611bc494d910c7bd5b75bab7d1b5ab9db9901b24ef640 AS patched
ARG TARGETARCH
USER root
RUN <<'SH'
set -eu
export LC_ALL=C
test "$TARGETARCH" = amd64
test "$MARIADB_VERSION" = 12.3.4
work=/tmp/recipe
mkdir "$work"
# Type, mode, owner, link target and content hash of every path on the root
# filesystem.
snapshot() {
  find / -xdev -path "$work" -prune -o -printf '%p\t%y %m %u:%g\t%l\n' | sort > "$work/meta"
  find / -xdev -path "$work" -prune -o -type f -print0 | xargs -0 sha256sum | sed 's/^\([0-9a-f]*\)  \(.*\)$/\2\t\1/' | sort > "$work/hash"
  join -t "$(printf '\t')" -a 1 "$work/meta" "$work/hash"
}
snapshot > "$work/before"
grep -n 'gosu' /usr/local/bin/docker-entrypoint.sh /usr/local/bin/healthcheck.sh > "$work/gosu-calls"
cat > "$work/gosu-calls-expected" <<'EOF'
/usr/local/bin/docker-entrypoint.sh:699:			exec gosu mysql "${BASH_SOURCE[0]}" "$@"
/usr/local/bin/healthcheck.sh:317:			exec gosu "${u}" "${BASH_SOURCE[0]}" "$@"
/usr/local/bin/healthcheck.sh:323:			exec gosu "$u" "${BASH_SOURCE[0]}" "$@"
/usr/local/bin/healthcheck.sh:327:			exec gosu mysql "${BASH_SOURCE[0]}" "$@"
EOF
diff "$work/gosu-calls-expected" "$work/gosu-calls"

rm /usr/local/bin/gosu
cat > /usr/local/bin/gosu <<'EOF'
#!/bin/sh
# Stand-in for gosu: gosu USER[:GROUP] COMMAND [ARG]...
# Runs COMMAND with the user's ID, the group ID of GROUP (or else the user's
# primary group) and the user's HOME, through util-linux nsenter without
# entering any namespace. Started as root it clears the supplementary groups.
set -eu
if [ "$#" -lt 2 ]; then
	echo 'Usage: gosu user-spec command [args]' >&2
	exit 1
fi
user=${1%%:*}
group=
case $1 in *:*) group=${1#*:} ;; esac
shift
if ! entry=$(getent passwd "$user"); then
	echo "gosu: unknown user: $user" >&2
	exit 1
fi
uid=$(printf '%s\n' "$entry" | cut -d: -f3)
gid=$(printf '%s\n' "$entry" | cut -d: -f4)
home=$(printf '%s\n' "$entry" | cut -d: -f6)
if [ -n "$group" ]; then
	if ! entry=$(getent group "$group"); then
		echo "gosu: unknown group: $group" >&2
		exit 1
	fi
	gid=$(printf '%s\n' "$entry" | cut -d: -f3)
fi
HOME=${home:-/} exec nsenter --setuid="$uid" --setgid="$gid" -- "$@"
EOF
chmod 0755 /usr/local/bin/gosu
# Only gosu changed, and it is a regular file now.
snapshot > "$work/after"
diff "$work/before" "$work/after" | grep '^[<>] ' | cut -c3- | cut -f1 | sort -u > "$work/changed"
echo /usr/local/bin/gosu | diff - "$work/changed"
test "$(awk -F '\t' '$1 == "/usr/local/bin/gosu" { print $2 "|" $3 }' "$work/after")" = 'f 755 root:root|'
# The upstream account, and gosu switches to it with its IDs and HOME.
grep -qx 'mysql:x:999:999::/:/bin/bash' /etc/passwd
test "$(gosu mysql sh -c 'echo "$(id -u):$(id -g):$(id -G):$HOME"')" = 999:999:999:/
test "$(gosu 999:mysql id -un)" = mysql
test "$(gosu mysql:root id -g)" = 0
if gosu no-such-user true 2>/dev/null; then exit 1; fi
# The socket stays upstream's for the server, the entrypoint and the client
# (the lookup of mysql_get_config in docker-entrypoint.sh).
setting() {
  conf=$1
  shift
  "$@" --verbose --help 2>/dev/null | awk -v conf="$conf" '$1 == conf && /^[^ \t]/ { sub(/^[^ \t]+[ \t]+/, ""); print; exit }'
}
test "$(setting socket mariadbd)" = /run/mariadb/mariadb.sock
test "$(setting socket mariadb)" = /run/mariadb/mariadb.sock
mariadbd --version | grep -q '^mariadbd  Ver 12\.3\.4-MariaDB for Linux on x86_64'
rm -rf "$work"
test -z "$(ls -A /tmp)"
SH

FROM scratch
COPY --from=patched / /
ENV PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    container="oci" \
    OPENSSL_CONF="/etc/pki/tls/openssl-fips.cnf" \
    MARIADB_VERSION="12.3.4"
LABEL org.opencontainers.image.source="https://github.com/ppippi-dev/docker-images-for-cve" \
      org.opencontainers.image.version="12.3.4-ubi10-r1" \
      org.opencontainers.image.licenses="GPL-2.0" \
      org.opencontainers.image.base.name="public.ecr.aws/docker/library/mariadb:12.3.4-ubi10" \
      org.opencontainers.image.base.digest="sha256:b9cfb4beccd5014267f611bc494d910c7bd5b75bab7d1b5ab9db9901b24ef640" \
      com.redhat.license_terms="https://www.redhat.com/en/about/red-hat-end-user-license-agreements#UBI" \
      org.opencontainers.image.description="Official MariaDB 12.3.4 UBI 10 image with gosu replaced by an nsenter stand-in; requires a fresh vulnerability scan before use"
USER mysql
VOLUME /var/lib/mysql
WORKDIR /
ENTRYPOINT ["docker-entrypoint.sh"]
EXPOSE 3306
CMD ["mariadbd"]
