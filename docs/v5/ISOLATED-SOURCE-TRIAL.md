# Isolated source patch trial
This is an operator-invoked lab helper, not automated remediation.
Use an independently trusted local Debian 13 image with Python 3,
dpkg-source, gpgv, git and archive extraction utilities. Supply an immutable
local image ID, exact signed DSC bundle, independently trusted uploader
keyring/fingerprint, and a directory containing reviewed upstream patches
and patches.json (ordered JSON array of {"file":"fix.patch","sha256":"..."}).
Hashes pin inputs, not the upstream author's identity; independently
authenticate patch origin. Do not populate the bundle with secrets.

The launcher runs a disposable unprivileged container with network disabled,
read-only root and input mounts, no Docker socket, dropped capabilities,
bounded memory/CPU/PIDs and tmpfs workspace. It verifies and stages the
bundle, extracts it, then checks and applies patches sequentially only
inside the disposable workspace. A reverse-applicable patch is a review
lead, not proof of remediation. The source tree is discarded afterwards.
No compilation, binary installation, ABI check or scanner adjustment.
Docker isolation is not a hardened VM; use a dedicated lab host.
The synthetic CI fixture exercises actual GPG signing, extraction and patch
application. No real util-linux source or official CVE patch is included.
