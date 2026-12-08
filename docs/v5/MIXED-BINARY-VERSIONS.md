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

The normal worker still blocks mixed-version source contracts until
the lab path is validated. The source CI includes a synthetic mixed
version fixture in addition to the v1 fixture. This does not prove
that actual util-linux or acl source packages build or produce compatible
upgrades. No automatic source build or fix credit. Real package validation
and worker contract activation are separate acceptance gates.
