# Source-level remediation plan (Debian 12/13)

The V5 focused direct DB report now groups residual occurrences by exact
source package/version and advisory; binary names remain visible.
It reports the highest observed threshold per newer release, with explicit
coverage counts. It does not treat a threshold as a candidate binary, an
authenticated patch, a complete fix, or a safe installation target.
It reuses existing Trivy DB and captured tracker evidence; no new requests.

## util-linux case, 2026-12-06

Debian tracker lists Trixie 2.41.5-0+deb13u1 as vulnerable and no-dsa
(Minor issue) for all four IDs. Unstable fix thresholds are 2.42.3-1
for CVE-2026-76642, CVE-2026-78409 and CVE-2026-78410; 2.42.4-1 for
CVE-2026-78408. Sources:
- https://security-tracker.debian.org/tracker/CVE-2026-76642
- https://security-tracker.debian.org/tracker/CVE-2026-78408
- https://security-tracker.debian.org/tracker/CVE-2026-78409
- https://security-tracker.debian.org/tracker/CVE-2026-78410

The latter tracker links fix commit 286dd3ff41526b582ef48830de239dffbaa61f90
for CVE-2026-78408. Do not downgrade to Bookworm or install Sid binaries.
Next engineering gate: authenticate Trixie source and upstream patches,
check applicability to the target revision, build the complete affected
binary set inside isolated Trixie infrastructure, verify ABI, runtime
regression tests and provenance. None of these gates has yet been run.
Raw Trivy findings, severity scope, and publication policy stay unchanged.
