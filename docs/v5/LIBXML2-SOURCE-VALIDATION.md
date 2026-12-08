# Historical libxml2 source-remediation acceptance test

The second real Debian source family fixture targets libxml2 and
libxml2-utils on bookworm, with original 2.9.14+dfsg-1.3~deb12u2 and
signed reference 2.9.14+dfsg-1.3~deb12u4. CVE-2025-49794 is the explicit
test advisory; Debian's tracker records the first bookworm fixed version
as deb12u3. The later security release is selected to use signed
historical security archive indices rather than proposed-updates.
The reference package contains a combined CVE-2025-49794/CVE-2025-49796
patch. Discovery must select its original bytes and retain quilt order.

Sources:
- https://security-tracker.debian.org/tracker/CVE-2025-49794
- https://lists.debian.org/debian-security-announce/2025/msg00113.html
- https://lists.debian.org/debian-security-announce/2025/msg00154.html
- https://sources.debian.org/src/libxml2/2.9.14%2Bdfsg-1.3~deb12u6/debian/patches/CVE-2025-49794_CVE-2025-49796.patch

The CI fixture uses dated official snapshot repositories exclusively for
historical lab inputs, authenticates their indices, verifies source
upload signatures, builds exact signed DSC dependencies, automatically
discovers the patch and runs the unified source workflow. Runtime checks
use normal XML parsing with xmllint, not an exploit. All scanner findings
are retained, with no semantic fix credit. Exact snapshot availability,
patch filename in deb12u4, build success, ELF compatibility and scanner
scope are acceptance conditions, not established facts until CI passes.

This is not a fix for the current Debian 13 CVE-2026-6653 finding.
https://security-tracker.debian.org/tracker/CVE-2026-6653 records the
affected Debian 13 source and a newer upstream correction; the newer
source may not have a CVE-named quilt patch. That case needs separately
reviewed upstream/backport evidence. No cross-release binary installation
or automatic production mirror fallback is enabled.
