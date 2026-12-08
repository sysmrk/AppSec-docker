# Worker source remediation worklist

The normal V5 post-patch Direct DB comparison now persists source_worklist
under _appsec.direct_db_review. It reconciles every final scoped OS occurrence
to the direct DB rows by binary name, advisory ID and installed version.
All accounted occurrences fall into awaiting reviewed lab inputs, blocked,
or unresolved. Non-OS findings are counted separately and never deleted.
No missing row or version mismatch is accepted. Unsupported OS/architecture,
missing native evidence or older reports are unavailable.

The existing consolidated HTML shows the worklist automatically. Use the
runner CLI source-worklist --pipeline-id ID to export the exact persisted
JSON (read-only); it rechecks pipeline linkage, scan identity, DB hash and
worklist reconciliation. Contracts include all installed source siblings.
binNMU/mixed binary-source versions and previously locally built versions
are blocked because current source-build gates cannot safely handle them.

This is planning and evidence integration, not automatic source acquisition
or remote build execution. Build requires trusted signed bundles, explicit
CVE/patch association and an isolated lab with vetted images/probes.
No production worker executes arbitrary packaging scripts; no extra CVE
fix or publication authority. Current source adapter: Debian 12/13 amd64.

Mixed binary versions are now pinned individually using the v2 contract.
Different installed source versions, ambiguous identities and previously
locally rebuilt sources remain blocked. The worklist remains non-executing.

Use source-worklist --pipeline-id ID --replan to preview the current
contract gate against historical HIGH/CRITICAL scan evidence. The stored
worklist must first reconcile with the stored direct DB rows, and the
exact local candidate must still pass native inventory verification.
No new scan, DB refresh, package mutation, or database write. This is a
historical planning preview, not a current advisory assessment. Old and
new blocked/awaiting counts are explicitly reported.
