# Signed reference patch discovery (Debian lab)

scripts/source-patch-discovery.py accepts an exact newer signed reference
DSC, independent keyring and signer fingerprint, immutable trusted
inspector image, original source identity and explicit repeated --cve IDs.
It uses the existing offline unprivileged signed source extraction.
Only regular flat .patch files with an exact CVE token in the filename
and a supported quilt series entry are selected. Series order is preserved.
Missing CVEs do not produce a complete patch directory. No free-text
guessing, upstream commit fetching or cross-release installation.
The host verifies bounded returned bytes and associations again and emits
a private patches directory, patches.json, advisory-map.json and
discovery.json. Stage read-only copies for UID 65534 and run the existing
source-workflow with the same independently trusted reference bundle;
the workflow re-verifies patch equality and forward/reverse applicability.

This is automatic candidate discovery, not semantic verification or
prerequisite closure. Existing reference evidence labels the association
as explicit supplied metadata; the separate discovery receipt records
the filename basis. Source reference version, key trust, runtime probes
and lab execution remain operator choices. No worker auto-build or fix
credit. Historical Expat CI now uses discovery instead of manually copying
a preselected patch. Production Iranian mirror access remains untested.
