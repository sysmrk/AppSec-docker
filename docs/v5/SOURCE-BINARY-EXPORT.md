# Source binary export quarantine

The lab source-patch-trial.py supports --build --export-dir NEW_DIRECTORY
with a target contract. The directory must not exist, and its parent must
be trusted. Required binary identities only are streamed from the disposable
container using a bounded, length-framed protocol; no archive extraction,
Docker socket mount, writable host mount or automatic installation.
The host verifies expected target metadata, exact required output coverage,
filenames, sizes and SHA256 before committing the quarantine manifest.
Partial output is removed on failure. The quarantine contains untrusted
binary artifacts; never install based only on transport integrity.
Build-reported metadata and hashes are not an independent provenance
statement. Separate trusted sandbox inspection, ABI and dependency checks,
candidate installation and final CVE validation are still required.
Current adapter remains Debian 12/13. CI exercises synthetic sibling
binaries; no actual util-linux/curl rebuild is claimed.
