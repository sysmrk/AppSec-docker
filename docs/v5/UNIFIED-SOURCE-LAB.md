# Unified Debian source remediation lab run

On a dedicated disposable Linux Docker lab, run python3 scripts/source-lab-run.py --help.
Select --worklist FILE --source PACKAGE to use the exact contract and
all advisory IDs from the exported worker worklist (including --replan
output). Alternatively use --target-contract FILE with repeated --cve
for explicitly reviewed tests. Specify reference version, trusted original
and reference upload keyrings and fingerprints, exact preloaded builder,
inspector, scanner and acquisition image IDs, approved repeated --mirror
options, runtime probe manifest, quiesced DB cache, trusted DB reader,
new output directory and --allow-lab-run.

Acquisition uses the current region policy and exact signed source/binary
pins. Alternatively supply all three --prepared-original-dsc,
--prepared-reference-dsc and --prepared-baseline to use separately acquired
inputs without network acquisition; this is the historical Expat CI mode.
Inputs are verified, staged in a private temporary directory and exposed
read-only only to the disposable inspector/build containers. Discovery
selects CVE-named patches; the offline workflow verifies a fresh scoped
scan contains all requested CVEs before executing the source build.
Results are in run-summary.json, discovery/ and workflow/. Failure leaves
the stage receipt and reason, not an automatic fallback to unsafe inputs.
The existing source workflow preserves raw scanner results, performs exact
offline transaction checks and verifies installed ELF and configured probes.

This is a single explicit lab execution command, not a production worker
queue or fully automatic policy. It cannot infer correct reference
versions or trusted signer fingerprints, provision the builder, prove
patch dependency closure or semantic CVE fixes, or publish a candidate.
A missing exact archive or absent CVE filename blocks the full source run.
The real Expat CI exercises prepared inputs; actual acquisition via
Iranian mirrors and real util-linux build remain unverified.
