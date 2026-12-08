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

Automatic builder preparation: replace --builder-image with --builder-base
(an independently trusted immutable Debian amd64 image for the same release)
and ordered repeated --builder-mirror values. The provisioning container
receives only the authenticated original DSC metadata and uses the same
region-restricted APT configuration as acquisition. It installs signed
toolchain packages and resolves build dependencies from the local exact
DSC, rather than a moving repository source version. The builder is committed
under a unique local appsec-lab/source-builder tag and validated offline as
UID 65534 with dpkg-checkbuilddeps and a complete installed package inventory.
The lab run retains the builder tag for audit/reproduction; remove it when
finished using its recorded tag. The final source build remains offline.
Signed dependency maintainer scripts execute during network-enabled APT
provisioning; mirror policy is not an egress firewall. Use an isolated lab
VM with enforced outbound policy and disk quotas. The independent archive
hash binding of every dependency is not provided. The Expat CI exercises
automatic preparation against official Debian repositories in the CI lab,
not domestic mirrors. Pre-existing trusted inspector and scanner required.

The dependency control file passed to APT and dpkg-checkbuilddeps is the
cleartext from a second pinned GPG verification of the exact signed DSC.
Its archive manifest is compared again to the previously verified bundle,
and its SHA256 is recorded separately. This handles dpkg-checkbuilddeps'
rejection of clearsigned input without skipping signature verification.

Reference selection: export source-worklist --replan after live native
inventory verification. Each entry now includes reference_options from
the stored Direct DB rows, with CVE coverage and exact Debian version
thresholds. A threshold is a lead, not proof that the archive exists.
Use --reference-version auto with --worklist and mirror acquisition to
choose a complete same-release reference automatically. Explicit
--allow-newer-reference permits newer-release complete source-only
thresholds (trixie/forky). Explicit --reference-suite can also choose the
reference source suite for manual versions. In that case only deb-src
for the newer suite is used for reference acquisition; original archives,
baseline binary packages and builder dependencies remain target-release
restricted. No automatic historical snapshot, international mirror
fallback, cross-release binary installation or fix credit. Missing exact
version, incomplete thresholds, untrusted signer or missing named patch
stops the lab run. Vendor tracker and other-release leads outside the
supported numbered Direct DB buckets are not automatically selected.
