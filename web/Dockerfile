# nginx-unprivileged, not nginx. The stock image starts as root and drops to the
# nginx user for its workers, so the container runs with uid 0 present and the
# docroot writable. This variant runs entirely as uid 101 and writes its pid and
# temp paths under /tmp, which is what lets the chart set readOnlyRootFilesystem
# and runAsNonRoot without nginx failing to start.
#
# The three product images are distroless nonroot and the chart hardens the main
# Deployment; this one was the exception, and being the static asset server
# makes it the most likely thing in the chart to be handed hostile input.
#
# The listen port stays 3000 (see nginx.conf). It is above 1024, so binding it
# needs no capability, which is why the chart can drop them all.
# Digest-pinned so a tag repoint cannot swap the base image under a release.
# Resolved live from the Docker Hub registry API for THIS repository, not for
# stock nginx: Scorecard's remediation text suggests a digest for `nginx`, and
# that image starts as root. Pinning it here would break readOnlyRootFilesystem
# and runAsNonRoot in the chart, which is the whole reason this file uses
# nginx-unprivileged.
#
# The tag is the floating `alpine-slim`, deliberately, and the digest is what
# pins the base image. A version-branch pin was correct for its tag and
# still rotted: `1.27-alpine` is a maintenance branch whose Alpine base stopped
# being rebuilt, so the image sat at a 2025-06-23 build and accumulated 2
# CRITICAL and 31 HIGH CVEs (measured with trivy 0.71.0), among them
# CVE-2026-31789 in OpenSSL, CVE-2026-40200 in musl and CVE-2026-22184 in zlib,
# the last two arbitrary code execution. Pinning a version branch selects the
# branch that will go stale next; `alpine-slim` always names the freshest
# mainline build, and the digest still means no repoint can move this build.
#
# `-slim`, not plain `alpine`: the full variant adds the image-filter, xslt,
# geoip and njs dynamic modules, nothing loads them (nginx.conf has no
# load_module and uses no directive from them), and they pull in libgd,
# fontconfig, libexpat, tiff and libxml2. Those unused libraries were the whole
# of the last three nightly failures on this file: libexpat CVE-2026-93990 on
# 1.31.3, tiff CVE-2026-4775 on 1.31.6, and libexpat CVE-2026-77214 on 1.31.7
# the day it was built. The slim image carries 21 packages instead of 71.
#
# This digest, verified against the registry rather than taken on trust:
#   - `alpine-slim`, `mainline-alpine-slim`, `1.31-alpine-slim` and
#     `1.31.7-alpine-slim` all resolve to it, so the floating tag costs no
#     precision today;
#   - it is an OCI image index carrying linux/amd64 and linux/arm64;
#   - both arch configs set User=101, which is what readOnlyRootFilesystem and
#     runAsNonRoot in charts/vault/templates/frontend.yaml depend on;
#   - labels say org.opencontainers.image.source =
#     https://github.com/nginx/docker-nginx-unprivileged and
#     org.opencontainers.image.version = 1.31.7-alpine-slim, so it is the
#     unprivileged repository and not stock nginx;
#   - trivy 0.70.0 reports 0 HIGH and 0 CRITICAL on both arches (Alpine 3.24.2,
#     2026-10-18).
#
# The digest decides which nginx build this is. It cannot also keep the Alpine
# packages under it current: Alpine publishes a fix first, upstream rebuilds the
# image later, and in between the pinned digest is a build with known findings
# and no newer one to raise the pin to. On 2026-12-12 `alpine-slim` still
# resolved to this digest, and trivy reported 10 HIGH and 0 CRITICAL in it, every
# one already fixed by Alpine: CVE-2026-140044 in busybox, busybox-binsh and
# ssl_client (1.37.0-r31, fixed in 1.37.0-r32); CVE-2026-107494 and
# CVE-2026-124709 in libcrypto3 and libssl3 (3.5.9-r0, fixed in 3.5.10-r0 and
# 3.5.9-r2); CVE-2026-107891 in musl and musl-utils (1.2.6-r2, fixed in
# 1.2.6-r3); CVE-2026-85091 in zlib (1.3.2-r0, fixed in 1.3.2-r1). The
# `apk upgrade` layer below closes that window at build time.
#
# The cost: two builds of the same commit on different days can carry different
# Alpine package revisions. The nginx binary cannot change. The base installs
# nginx from nginx.org's repository as a one-shot source, and that repository is
# not in the image's apk configuration, so `apk upgrade` sees only Alpine's
# repositories, and Alpine's own nginx is an older version than the one
# installed.
#
# `trivy-frontend-image` in .github/workflows/nightly-security.yml requires a
# digest on this FROM line, builds this file, and fails on any HIGH or CRITICAL
# in the built image, so a repeat of the rot above is a red build rather than a
# quiet one. Dependabot's docker ecosystem raises the digest.
FROM nginxinc/nginx-unprivileged:alpine-slim@sha256:a8cb0f33d51fa107c96fd2bd3a71aaf564ec131e9d2bdf8700944f0ed8b170d7

# The base ends on USER 101, and apk needs root to write its database. The
# USER 101 below puts the image back on the unprivileged uid. Root is written
# as its uid, like 101: hadolint 2.15.1, which CI runs, reports a user name
# here as DL3066 and fails on it.
USER 0
# DL3017 leaves package upgrades to the parent image's maintainers. That is the
# gap described above: the fixes exist, the parent has not been rebuilt with
# them. Pinning each fixed revision with `apk add` instead would go stale the
# way the digest does.
# hadolint ignore=DL3017
RUN apk upgrade --no-cache

COPY dist/ /usr/share/nginx/html/
COPY nginx.conf /etc/nginx/conf.d/default.conf

USER 101
EXPOSE 3000
