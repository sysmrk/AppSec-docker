# Independent binary inspection (Debian lab pilot)

The source-binary-inspect.py helper accepts a quarantined candidate package
set, an independently supplied baseline archive set, a target contract,
and a trusted preloaded same-release inspector image ID. The baseline.json
contains target_contract and binaries (package, architecture, version, file,
sha256). Baseline origin and correspondence to installed bytes must be
verified independently. The current pilot rejects binNMU and mixed source
versions. Input directories must be readable by sandbox UID 65534;
stage explicitly in a dedicated lab, not by relaxing production quarantine.

The inspector rechecks package identity and digest, extracts payloads only
in an unprivileged offline container, and compares ELF class, endianness,
machine, type, SONAME, dynamic exported symbol names/versions, removed ELF
paths and added DT_NEEDED libraries. It does not run ldd, candidate executables
or maintainer scripts. It cannot establish symbol type/layout compatibility,
linker search resolution, dependency closure, symlink compatibility,
behavior, provenance or absence of vulnerabilities. Zero findings from this
preflight is not an ABI guarantee. All install/publication flags remain false.
The initial CI fixture exercises non-ELF package identity; ELF comparison
rules have unit tests. Real shared-library integration is still required.
No changes to scanner counts or automatic Worker execution.
