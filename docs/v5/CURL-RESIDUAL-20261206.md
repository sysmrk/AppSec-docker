# WSL V5 curl residual research (2026-12-06)

Pipeline 27267fda-f6ab-47b9-8a11-d2e9a8e0abee, Debian 13, curl/libcurl4t64
8.14.1-2+deb13u7 -> 8.21.0-2~bpo13+1. Four HIGH/CRITICAL scanner
occurrences remained (two CVE IDs on two binary packages).

- CVE-2026-12064: upstream advisory https://curl.se/docs/CVE-2026-12064.html
  and JSON https://curl.se/docs/CVE-2026-12064.json identify command-line
  tool only, not libcurl, and fix in 8.21.0. Upstream fix commit
  ab3bb8cd8be8f9d4acb97da0418abc279182041e.
- CVE-2026-8458: https://curl.se/docs/CVE-2026-8458.html identifies
  library and command-line impact, fix in 8.21.0; upstream fix commit
  https://github.com/curl/curl/commit/5e99b73cf441d9c369768b9cd.
- Both upstream advisories rate the issues Low. Retain Trivy's original
  severity scope and raw findings, even when upstream severity differs.
- https://packages.debian.org/source/trixie-backports/curl and
  https://tracker.debian.org/pkg/curl/news/ identify the exact official
  Backports source version accepted July 24, 2026.
- https://security-tracker.debian.org/tracker/source-package/curl still
  distinguishes vulnerable stable from fixed testing/unstable; that
  is not a verdict on the exact Backports binary.
- Ubuntu USN-8487-1 and USN-8525-1, SUSE-SU-2026:22709-1, and Korea
  KrCERT curl advisory corroborate fixes in their respective products.
  OSV Debian imports Debian tracker data, not an independent binary audit.

Next acceptance gate: retrieve exact signed Debian source package and
verify upstream tarball, Debian patch series, patch content, archive-to-source
build provenance and component-specific regression tests before crediting
an installed binary fix. No hard-coded exceptions, scanner suppression,
automatic VEX, severity downgrade or publication authorization.
Current enhancement preserves upstream component, severity and fix commits
in evidence for triage only. A single approved mirror is explicitly disclosed;
do not silently authorize additional endpoints.
