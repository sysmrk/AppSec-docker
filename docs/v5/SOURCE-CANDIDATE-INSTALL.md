# Offline source-build candidate installation

Explicit operator lab invocation only, via scripts/source-candidate.py
--allow-lab-install --quarantine DIR --inspection FILE --target-contract FILE.
No Worker or production integration. Supports Debian 12/13 amd64 under
the same contract and dependency restrictions as the prior gates.

Stages and rehashes the exact archives privately, reruns the offline
dependency preflight, installs only the selected .deb files with BuildKit
network disabled, and checks complete native package identity inventory
and image lineage/runtime configuration. Non-root default users with
simple valid Docker USER strings are restored. ONBUILD and declared volumes
are rejected. BuildKit bind mounts keep archive copies out of the committed
installation layer. No original image mutation or registry push.
A successful candidate remains under a unique local appsec-lab tag.

Maintainer scripts execute during installation; use a dedicated disposable
lab VM, trusted local base, trusted Docker daemon and independently reviewed
source/patch evidence. Network disabled is not a VM-level isolation guarantee.
The package records do not prove installed payload integrity or semantic
ABI compatibility. Source and patch provenance, functional tests, rescans,
and independent CVE proof are still mandatory. Historic vulnerable layers
are retained. Never grant publication credit from this receipt.
The integration fixture installs two synthetic sibling packages and checks
their patched files, unchanged original image, unchanged consumer package
and failure with a pinned reverse dependency. No real CVE is claimed fixed.
