# Offline source binary dependency preflight

Operator-invoked Debian 12/13 linux/amd64 lab gate. Given the immutable
target contract, quarantine and independent inspection receipt, verifies
the exact exported hashes and required installed source sibling identities
against native dpkg-query in the target. Rejects held packages, mixed
versions, unclean dpkg state, mismatched architecture/release and target
images declaring volumes. No application names are used.

The native target APT solver runs in a disposable read-only, no-network
container. It uses explicit local candidate .deb paths, no package sources,
no downloads, no install execution, and no additions/removals. APT check
and exact simulated upgrade/configuration must succeed, including installed
package relationships and reverse dependencies. This is not a general
dependency-closure installer, ELF linker resolution or proof of runtime
behavior. Does not run maintainer scripts. The target's own binaries are
executed only in a disposable lab; use a trusted image and lab host.
Receipts are not signed attestations and the operator must protect inputs
from concurrent writes. Does not prove source patch origin or baseline
installed bytes. Never authorizes installation or publication.

CI uses real synthetic installed sibling packages and a reverse dependency,
then a negative exact-version dependency pin. No real application image
or real CVE fix is proven by this fixture.
