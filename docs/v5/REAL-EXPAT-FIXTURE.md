# Historical Expat source remediation fixture (CI only)

Debian DSA-5770-1 identifies CVE-2024-45490, CVE-2024-45491 and
CVE-2024-45492 as fixed in 2.5.0-1+deb12u1:
https://lists.debian.org/debian-security-announce/2024/msg00183.html
https://tracker.debian.org/news/1567127/accepted-expat-250-1deb12u1-source-into-proposed-updates/

This fixture selects only CVE-2024-45490's official patch. Dated Debian
snapshots supply original source and installed binaries at 2.5.0-1 and
the fixed source. Signed APT indices and the Debian developer keyring
are used for verification. Expired Release timestamps are permitted
only for this historical test. The successful signer is selected from
the developer keyring, not an independent production signer allowlist.
The fixed source is verified before patch extraction.

The existing generic workflow must build and install expat and libexpat1,
pass normal XML parsing, verify native inventories and scan both images
with one frozen DB. The local +appsec1 suffix is below Debian's fixed
threshold. Other official security patches are not applied. The remaining
CVE may still be reported. No independent semantic fix or publication
credit. Initial HIGH/CRITICAL CVE presence is required; no fabricated PASS.
Public archive acquisition is CI-only; the Iran production mirror policy
is unchanged. Snapshot availability, signer verification and actual build
compatibility are not confirmed until CI runs. No application-specific
production routing has been introduced.

The initial CI fixture incorrectly selected a security snapshot from
September 16, 2024, before DSA-5770-1 was published on September 17.
The proposed-updates acceptance notice is dated September 18. The
fixture now requests the September 20 security snapshot and prints
authenticated index source versions. Root-owned fixture directories are
cleaned on failure as well as success. This corrects fixture preparation;
actual build results are still pending.
