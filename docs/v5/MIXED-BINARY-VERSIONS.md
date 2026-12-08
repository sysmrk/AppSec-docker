# Mixed Debian binary versions

The v2 source build contract pins each installed binary version separately
from the source version (epochs, binNMUs and package-specific versions).
The v1 contract and ordinary build suffix remain unchanged. A v2 build
uses a distinct +zzappsec1 source suffix; every candidate output must
declare the exact local source version, and each required binary version
must compare strictly greater than its installed version using dpkg.
Build output versions are measured from archive metadata rather than
predicted. The exporter, independent inspection, acquisition, APT
simulation, candidate inventory and CVE evidence use the exact versions.
Missing outputs, unexpected source identities, downgrade, hold, dependency
changes and mixed installed source versions remain blocked.

The mixed-version synthetic lab passed end-to-end in CI run 48011164563
(two upgraded packages, unchanged inventory count 206). The worker now
emits v2 contracts for mixed binary versions. No automatic source build
or fix credit is authorized. Actual util-linux and acl builds remain
unverified. Older persisted reports are not retroactively changed.
