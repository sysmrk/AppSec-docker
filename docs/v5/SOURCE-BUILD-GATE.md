# Disposable source binary build gate

The existing source-patch-trial.py now accepts --build. This is an explicit
lab opt-in: it executes packaging code, unlike the patch-only mode. Use
only independently authenticated, reviewed sources and patches, on a
dedicated disposable lab host/VM with a trusted preloaded same-release
builder image. Preinstall required build dependencies in that image;
no network or dependency installation is permitted during the trial.

The helper adds a distinguishable +appsec1 version, checks build dependencies,
runs dpkg-buildpackage -b -us -uc, and inventories binary package metadata
and SHA256. The writable executable tmpfs is required for compilation; the
container remains unprivileged with a read-only root, read-only inputs,
no network, no Docker socket, and resource/time limits.

All artifacts are discarded, not exported or installed. Metadata can be
produced by the build itself; it is not independent build provenance.
The fixed suffix is for a single lab attempt, not a production version
allocation scheme. Patch origin, package completeness, ABI, regression
tests, installed binary identity, and CVE verification remain unresolved.
No real util-linux build has been performed. The CI fixture is synthetic.
