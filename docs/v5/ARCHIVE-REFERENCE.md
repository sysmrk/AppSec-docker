# Debian archive reference and WSL follow-up, 2026-12-06

Optional `APPSEC_V5_ARCHIVE_REFERENCE=true` enables a post-scan read-only
Debian Sources API comparison for the four residual source packages with
the largest number of finding occurrences. An operator can provide fresh
JSON files from https://sources.debian.org/api/src/PACKAGE/ in
fix-discovery-cache/debian-sources/PACKAGE.json. Otherwise the worker uses
bounded HTTPS via the existing advisory transport; only public source
names are transmitted. Default is disabled. No automatic binary source
authorization, cross-suite installation, scanner suppression or policy change.

This API is not a signed APT index and can lag. It cannot confirm binary
availability, architecture, package-name changes, installation compatibility
or mirror freshness. A missing newer version in the reference is not proof
that none exists. No fix credit is granted.

WSL report follow-up:
- curl 8.23.0-2~bpo13+1 accepted into stable-backports on 2026-12-03:
  https://tracker.debian.org/news/1832104/accepted-curl-8230-2bpo131-source-into-stable-backports/
- libxml2 2.15.4+dfsg-1~bpo13+1 accepted 2026-11-29 (source amd64 all):
  https://tracker.debian.org/news/1830231/accepted-libxml2-2154dfsg-1bpo131-source-amd64-all-into-stable-backports/
  The newer binary libxml2-16 is not an in-place upgrade of libxml2.
  Do not replace libxml2 without a controlled ABI and consumer migration.
- util-linux 2.42.3-1 and 2.42.4-1 in unstable contain the four observed
  fixes: CVE-2026-76642, CVE-2026-78410, CVE-2026-78409, CVE-2026-78408.
  https://tracker.debian.org/news/1793594/accepted-util-linux-2423-1-source-into-unstable/
  https://tracker.debian.org/news/1803201/accepted-util-linux-2424-1-source-into-unstable/
  Not authorized for direct installation into Debian 13.
- Previous curl source-file comparison tool remains offline and separate.
  Exact source/binary provenance validation is not yet implemented.
