# End-to-end source remediation lab workflow

scripts/source-workflow.py orchestrates existing offline source build, export,
independent binary inspection, dependency preflight, candidate installation,
runtime probes and two real HIGH/CRITICAL Trivy archive scans with identical
frozen DB bytes and scanner image ID. It uses the existing direct DB reader
and native inventory verification rather than a new scanner implementation.

Required inputs: independently reviewed signed DSC and archives, trusted
uploader keyring/fingerprint, pinned patches.json and patches, matching
baseline archives/manifest, target contract, approved runtime probes,
preloaded trusted builder/inspector/scanner immutable image IDs, prepared
quiesced Trivy cache, trusted compiled appsec-db-query reader, and new
private output directory. See --help and earlier source lab documents.
Source, baseline, keyring and patches must be readable by the sandbox user.
Run only on a dedicated Linux Docker lab VM. No automatic acquisition,
downloads or internet fallback in the workflow. The CI prepares its public
test inputs separately; this does not change Iran mirror policy.

The workflow stops at failed gates, stores stage receipts and raw original/
candidate scans separately, and attempts removal of its exact failed
candidate tag. Successful lab candidates remain local. The report separates
raw HIGH/CRITICAL occurrences from direct DB threshold crossings; it never
credits a local source suffix as a verified CVE fix. No OS findings means
direct DB applicability is not applicable, not a proof of safety.
No publication authority, no full application compatibility or independent
patch provenance verdict. Historical vulnerable layers remain. Worker/UI
execution and real CVE source acquisition/validation still require work.
CI exercises the real scanner with a synthetic source package, not a
real advisory remediation claim.

The candidate installation receipt is candidate-receipt.json; candidate.json
is the independently verified Trivy scan. Both must exist and identify the
same immutable candidate. Before compilation the full native-verified
initial inventory must match every required source sibling in the target
contract. Failed stage summaries are printed in CI for diagnosis.

The installed ELF review independently compares SHA256 and lengths of
regular ELF files in the inspected baseline and candidate archives against
the corresponding bytes in stopped containers created from the exact image
IDs. It never starts or executes these containers and never extracts Docker
copy tar content onto the host. Explicit per-file, count and total budgets
fail closed. Non-ELF packages have no ELF evidence, not a PASS. This does
not cover non-ELF files, symlinks, ownership, full filesystem integrity,
semantic patch behavior or independent provenance. A changed or missing
checked ELF file stops the lab workflow. See installed-elf-review.json.

Optional reference evidence: supply all five --reference-dsc,
--reference-keyring, --reference-fingerprint, --reference-version and
--advisory-map arguments together. A separate offline, unprivileged
inspector verifies a newer signed source bundle and exact patch bytes
in its quilt series. The advisory map is explicit operator metadata
(schema appsec.source-advisory-map/v1, associations of cve and patch).
After installation, runtime and rescan, source-advisory-evidence.json
joins the reference patch hashes, exported archive hashes, installed
ELF checks and scoped original/candidate findings for the target source.
No automatic CVE-to-patch inference, suite provenance, semantic fix
verdict, scanner suppression or publication. The Expat CI now requires
this additional evidence; the synthetic workflow remains optional.
