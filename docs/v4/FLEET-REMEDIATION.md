# V4 fleet remediation scope

Owner target: roughly 1,000 projects/images. AppSec is not a distribution or
custom package factory. No custom source compilation, custom backports,
per-application patch recipes, removal/debloating, or implicit base-image
replacement in automated remediation. Existing research scripts remain
historical read-only tools; they do not authorize mutation.

## Evidence and routing

Separate discovery from executable remediation. Scanner FixedVersion is one
input, not the final authority. Retain all original findings and source/binary
identities; reconcile vendor advisories, upstream ranges, signed repository
metadata, and aliases without automatically suppressing findings.

1. Discover exact image digest, distro/release, architecture, installed source
   and binary package versions, and approved repository provenance.
2. Look for already-built signed packages in the same release's stable,
   security and approved updates repositories. Official same-release backports
   may be considered only if explicitly allowed and risk-reviewed; never
   automatically increase the entire repository priority.
3. Verify security coverage of the exact candidate, not just a higher version.
   Missing or conflicting evidence is unresolved. Simulate the full transaction;
   reject removal, downgrade, unapproved dependency additions, held-package
   changes, source/provenance ambiguity, and cross-release binaries.
4. Use the existing package-preserving engine/Copa where supported and
   validated. Apply to a separate immutable candidate, retain original and
   compare exact inventories, runtime config, ABI where relevant, independent
   fresh scans and workload tests. Do not publish on missing validation.
5. Where no eligible binary exists, report SOURCE_FIX_ONLY,
   NO_APPROVED_BINARY_AVAILABLE, or REVIEW_REQUIRED as applicable. Recommend
   vendor update or owner-controlled application/base-image rebuild as a
   separate workflow; AppSec does not build custom packages or silently rebase.
   EOL and unsupported images require explicit escalation.

## Fleet implementation priorities (design, not implemented)

- Generic normalized candidate/evidence schema shared by distro adapters;
  no package-specific production adapters. curl adapter is a research fixture.
- Shared vendor and repository snapshots with freshness, provenance and bounded
  retention; strict approved mirror priority; single-flight refresh; no
  per-finding live requests. Cache candidate facts by ecosystem, distro,
  release, architecture, package/source version, snapshot and policy. Do not
  reuse dependency or compatibility decisions solely by package name.
- Deduplicate scans by immutable image/platform and scanner/DB/config scope;
  tenant authorization must still be enforced. Share verified blobs by digest,
  never credentials or private results across unauthorized tenants.
- Dependency plans and validation remain image-specific. Bounded worker
  concurrency, disk quotas, timeouts, cancellation, retries and cleanup.
- Pre-start policy selects permissible changes; no mid-run decisions. Preserve
  unsupported and unresolved findings in reports. Automatic promotion is off
  until end-to-end verification is implemented and independently tested.
- Measure cold/warm scan time, cache hit rates, fix coverage, risk regressions,
  failure rates and storage on a representative image cohort before a fleet
  rollout. Do not extrapolate throughput or remediation success from nginx.

## Research result and boundary

Nginx baseline: 452 scanner findings without FixedVersion. Debian tracker
reports newer-release fixes for 292 occurrences; curl upstream review of
8.23.0 has 78 remediation leads (39 CVEs) and no affected versions in the
239-advisory snapshot. No compatible signed Trixie 8.23.0 binary was verified.
Official Trixie curl 8.21.0 backport simulated with 3 upgrades and 2 additions,
no removals, but upstream review found six new exposure leads; not an
automatic candidate. Source build-dependency simulation succeeded with
177 new build dependencies, two upgrades and zero removals. No source was
compiled and no curl remediation was verified. Close custom-build research;
do not equate source availability with installable fixes.

Next deliverable: generic read-only repository candidate catalog and routing
with exact binary provenance and security evidence. Then signed transactions
and representative multi-image verification. No claim of production readiness.


## Opt-in UI pilot (implementation)

Set APPSEC_V4_FLEET_TEST=true before running ./appsec start (same flag
for API and worker). The host buildx plugin is mounted read-only through
the existing overlay; configure approved mirrors in Settings. Use trusted
local Debian 12/13 linux/amd64 root-default images without declared
volumes, select automatic patch and local output. The original scan
persists Debian tracker evidence (private worker-local six-hour cache)
and reports the actual signed stable/security/updates transaction plan.
The engine checks all installed packages, applies only exact existing
package upgrades, and rescans via the existing pipeline. No custom build
of packages, no removal, no cross-suite binaries, no new dependencies,
no registry publication. The application image itself is built with the
verified binary archives. Unsupported targets explicitly produce no
candidate, not a legacy mutation fallback. Vendor unavailability is
reported rather than treated as no fix. No approved official-backports
automation, shared multi-worker cache, Grype integration or full workload
validation yet; not production-ready. The existing legacy path remains
when the pilot flag is off.


### Vendor snapshot availability in restricted networks

The pilot overlay exposes fix-discovery-cache as a read-only public vendor
snapshot directory. A valid Debian Tracker JSON with file mtime under six
hours is preferred; otherwise use a fresh persistent worker cache or
download via verified HTTPS. Host-supplied data is labeled
operator_host_snapshot; SHA256 records the consumed bytes, not independent
authentication or upstream publication time. No stale fallback.
Workers on one Docker host coordinate refresh using the existing
optimization-data volume and a file lock; no multi-host cache yet.

On a host with Debian Tracker connectivity, refresh atomically:

    mkdir -p fix-discovery-cache
    curl --disable --fail --silent --show-error --proto '=https' \
      --connect-timeout 15 --max-time 180 --max-filesize 134217728 \
      https://security-tracker.debian.org/tracker/data/json \
      -o fix-discovery-cache/debian-tracker.json.part &&
    mv fix-discovery-cache/debian-tracker.json.part fix-discovery-cache/debian-tracker.json

This snapshot affects advisory discovery and reporting only. It does not
enable additional repositories, change the APT candidate or promise more
remediation. Official backports and approved vendor binaries require a
separate candidate-selection/risk-validation implementation.


### Official Backports candidate discovery in the UI pilot

After the stable plan, the worker checks installed binaries against the selected
official mirror's signed same-release Backports metadata, even when the stable
transaction is empty. The disposable probe uses only stable, updates, security
and Backports sources; no testing/unstable binaries or global pin increase.
Highest newer Backports version, source version, archive hash and filename are
recorded; exact-version dependency simulations are grouped by installed source.
Bounds: 2,000 packages, 256 binary candidates and 24 simulations. Foreign
architectures are unsupported. Optional fresh host curl feed identifies
upstream regression leads. Newer-release thresholds are not binary fix proof.

Backports decisions are REVIEW_REQUIRED. No Backports archive is downloaded
or installed. Stable mutation remains unchanged. UI and HTML show candidates,
dependency outcomes and security evidence. Generic exact-candidate advisory
verification, external approved vendor/internal repositories and automated
Backports selection remain pending. No higher patch count is promised.


### Independent scanner UI pilot

Set APPSEC_V4_INDEPENDENT_SCAN=true together with APPSEC_V4_FLEET_TEST=true.
Preload trusted Syft and Grype images (APPSEC_SYFT_IMAGE and APPSEC_GRYPE_IMAGE),
and refresh the existing host grype-cache with the approved Grype binary
before starting jobs. Do not update that cache while scans are running.
The overlay binds only the project scanner working directory and DB cache,
and scanner containers receive only the per-job input directory and read-only
Grype database. No socket, egress, implicit pull, or DB update. Raw Syft and
Grype JSON are separate artifacts; results compare only matching scanner image
IDs and database hashes, not mixed scanner counts. The engine verifies the
single archive config and layer identity; differing scanner IDs are only
accepted if exactly bound to that config. This is optional evidence, not yet
an automatic remediation selector. The current local-only publication block
remains. Max image inspect size 1 GiB, archive 2 GiB; existing bounded worker
capture may reject larger JSON. Read-only cache compatibility must be tested
on the actual Grype release. No vendor/internal repository configuration or
automatic Backports installation is added by this change.

Docker containerd-store exports may use a manifest/index identity rather
than a config digest. When an archive manifest has been rewritten, the
pilot requires immutable daemon inspect ID plus explicit descriptor or
RepoDigest association, matching platform, ordered diff IDs and runtime
configuration, then verifies Syft's identity against the exported config.
This is an export binding, not a claim that the two digests are equivalent.

### Opt-in local Backports trial

APPSEC_V4_BACKPORT_TRIAL=true with fleet and independent scanning enables at most one source-group trial per workflow. Positive vendor threshold lead, signed archive hash, exact existing-package dependency closure and no known upstream regression required. Re-simulate combined stable and Backports exact pins; compare with stable-only result (or original if no stable upgrade) using frozen Trivy and matching Grype DB hashes. Reject new findings, coverage/severity regression or no incremental reduction. Local only; no publication authorization or functional compatibility claim. Raw rejected trial reports are not retained. External approved repositories and dependency additions remain pending.

### Approved external binary sources and Alpine preview

The fleet pilot optionally reads `fix-discovery-cache/approved-binaries.json`
from the existing read-only host mount. Copy the example from
`docs/v4/approved-binaries.example.json`, substitute an operator-approved
HTTPS repository, exact Debian codename and component, and explicitly allow
only packages owned by that source. Place its independently verified binary
OpenPGP keyring in `fix-discovery-cache/<id>.gpg` and use its SHA256 in the
policy. Never obtain trust solely from the repository itself. No credentials,
redirects, unsigned sources, custom builds or cross-suite binaries. Up to
four sources, 64 package names each, in configured order. Each source is
probed separately; no change to the stable/Backports install path. The
catalog records exact archive metadata where unambiguous; dependency, vendor
advisory and compatibility validation are not implemented for external
candidates. They are never selected, downloaded, installed or published.
A private repository must be reachable with trusted TLS; no auth support yet.

For Alpine 3.x, the original scan now attempts an APK upgrade simulation
in a disposable trusted local linux/amd64 image, using the matching
release's official main/community repositories and image-provided keys.
No edge, release upgrade, package changes, archive downloads or publication.
This is a preview only, not proof of an eligible fix: lifecycle, pinned
signing keys, exact archive evidence, dependency closure, compatibility and
dual-scanner candidate selection remain pending. RPM and Ubuntu remain
unsupported for V4 mutation. The HTML report retains discovery results.
No new UI controls, external repository defaults, or production claims.

### External exact dependency and advisory review

Each independently configured source now simulates exact candidate pins by
installed source package (up to 16 groups per repository), using only that
repository and the installed package state. Reject held packages, downgrades,
removals, additions and changes outside the exact candidate group. A conflict
can mean the isolated source lacks dependencies; never mix repositories to
hide the conflict. No archive installation or selection is enabled.

Optionally add `advisory_sha256` to a repository policy entry and place
`<id>.advisories.json` in the same host snapshot directory. The JSON schema
is `appsec.external-advisories/v1`, with repository_id, suite, and records
containing package, version, architecture, archive_sha256, cve and
advisory_url. See external-advisories.example.json. Only an exact match to
the signed archive metadata and original Trivy binary/source/CVE identity is
recorded. The digest pins the operator's assertions, not the authenticity or
correctness of an upstream advisory; independently verify the advisory and
archive origin before authorizing any trial. No automatic CVE suppression.
All external candidates remain REVIEW_REQUIRED. The existing stable and
Backports paths are unchanged. An actual dual-scanner external trial and
functional tests remain pending.

### Opt-in external local trial

Set APPSEC_V4_EXTERNAL_TRIAL=true only for trusted test images, together
with APPSEC_V4_FLEET_TEST=true and APPSEC_V4_INDEPENDENT_SCAN=true. An
operator-pinned external advisory snapshot is mandatory. Official stable
updates take precedence; an already selected Backports trial is not chained
with an external trial. At most one external source group is considered,
in configured repository order. Recheck policy, keyring and advisory hashes,
simulate exact existing-package upgrades against the actual stable baseline,
download only from that isolated source, and verify the exact archive size
and SHA256 set before an offline build. Reject new packages, removals, held
packages, downgrades and extra upgrades. Compare the new image against the
stable baseline with frozen Trivy and matching independent Syft/Grype evidence;
require a matched original advisory CVE to disappear from Trivy, no introduced
findings or severity/coverage regressions, and incremental improvement.
A failed trial retains the baseline. No automatic publication, CVE suppression,
or proof of functional compatibility. External assertions are still
operator-provided; verify the upstream source independently. No configured
external sources by default. Real external repository integration testing
and WSL testing remain required.

### Native APK local trial

APPSEC_V4_APK_TRIAL=true, APPSEC_V4_FLEET_TEST=true and
APPSEC_V4_INDEPENDENT_SCAN=true enable an experimental Alpine 3.22 APK v2
linux/amd64 root-default route. Other Alpine releases remain preview only.
The pilot uses official v3.22/main exclusively and expires on 2027-05-01
(https://www.alpinelinux.org/releases/); community and edge are not approved.
Provide independently verified official signing public keys in
fix-discovery-cache/alpine-keys/ and pin their SHA256 in
fix-discovery-cache/alpine-keys.json (see alpine-keys.example.json).
No automatic trust of the input image key store. No external APK mirrors
or package removal. The disposable container stages exact archives and the
signed index; the offline build uses that index and the pinned keys.
Validate complete installed inventory, world and repository configuration,
image lineage and runtime configuration. Require frozen Trivy and matching
Syft/Grype comparisons with improvement and no observed regression.
A rejected candidate is removed and the original image remains unchanged.
No registry publication or workload compatibility claim. Real APK staging
and build regression and WSL validation are still required.

The dedicated v4-native-apk-lab CI job exercises official Alpine 3.22.0
signed archive staging and actual offline upgrade, checks exact inventory and
basic shell execution. It bypasses the scan-evidence gate only in this test;
scanner comparison and application workload compatibility are not covered by
that integration test. The job is expected to need a reachable official CDN.

### Ubuntu 24.04 native local trial

APPSEC_V4_UBUNTU_TRIAL=true with fleet and independent scanning enables
a separate root-default linux/amd64 Ubuntu 24.04 LTS pilot. It uses explicit
official HTTPS noble/main, noble-updates/main and noble-security/main;
the image's Ubuntu archive keyring and CA trust must exist in a trusted image.
No unsigned repositories, foreign architectures, additions, removals,
downgrades, held-package changes, arbitrary PPAs or cross-release binaries.
No fallback on missing TLS trust. Exact pin simulation and download are
repeated before offline build and independent scanner gate. Other Ubuntu
versions and components are not enabled. Native trial publication blocks
apply to all fleet_native_* strategies. Integration testing is still required.

APK v2 fetch accepts package names, not exact version constraints. Plan from
the preserved signed local index, fetch by name, reject any archive filename
or set differing from the frozen plan, and use that original signed index
in the offline installation. No unsigned or network-enabled build fallback.

### EL9 RPM native local pilot

APPSEC_V4_RPM_TRIAL=true with fleet and independent scan flags enables
trusted linux/amd64 root-default full DNF4 images for UBI9, Rocky 9,
AlmaLinux 9 and Oracle Linux 9. Only configured official BaseOS and
AppStream for the matching family and major are queried. Full UBI9 is
explicitly identified by its component label; entitled RHEL, UBI minimal,
microdnf and DNF5 are not supported. Minor-release updates are possible
within major 9; never mix distro families. The DNF solver must resolve
only strictly newer installed name/architecture pairs with no unrelated
removals or additions. Pin verified vendor keys in
fix-discovery-cache/rpm-<kind>-keys.json and rpm-<kind>-keys/ (kind rhel,
rocky, almalinux, ol). RPM archive signatures are required and verified
against an isolated key database, with exact archive header and SHA256
checks. HTTPS repository metadata is not claimed to be GPG-signed.
Offline RPM test/install and exact final inventory precede the independent
scanner gate. No production publication or functional compatibility claim.
Actual integration validation remains pending; missing DNF4 Python/RPM
tools, key policy, or unsupported dependency closures fail closed.

### APK v3 tool support (v2 repository format)

Extend the native pilot to Alpine 3.23 and 3.24 main; they ship APK v3
but retain v2 package/index format. Validate the actual tool major and
release, use a release-specific pinned key policy
(alpine-3.23-keys.json and alpine-3.23-keys/, likewise 3.24).
The upstream signed APKINDEX.tar.gz is preserved and loaded by the local
APK solver; no unsigned fallback. True v3 ADB package/index format,
community, other branches and mixed releases remain unsupported.
CI runs the real archive/build regression separately for all three
releases. Upstream lifecycle: https://www.alpinelinux.org/releases/.

### Native cross-distribution integration gates

CI runs actual package-engine jobs for Ubuntu and four EL9 families in
addition to three Alpine releases. The tests bypass only original scanner
evidence to isolate the package engine; they do not bypass repository or
archive integrity checks. A fixture without an upgrade fails rather than
claiming a successful build. Ubuntu uses the worker's CA bundle in its
disposable APT probe/download container only (no TLS bypass, no change to
the original image). Full dual-scanner workflow and service tests are still
separate acceptance gates. The old public fixture tags may disappear;
replace with independently verified old same-release images if that happens.

See ACCEPTANCE-TEST.md for the native CI and multi-image WSL gates. The
administrator UI now validates and exports external policy drafts; active
policy remains host-managed and is not silently changed by the UI.

Integration corrections: APK v3.23 pads transaction counters; accept only
the equivalent whitespace variation, not additional actions. Ubuntu uses
conservative upgrade (not dist-upgrade), permits untouched packages, and
still refuses additions, removals, downgrades and selected held packages.
EL9 can attempt a bounded cumulative source-cohort subset when the full
solver closure is unsafe. The plan records the subset scope; it is not a
complete upgrade or a promise that all CVEs can be fixed. RPM header
comparison uses SHA256 of sorted identity records instead of requiring cmp
inside minimal images. Oracle CI uses the public major-version image tag;
a no-upgrade fixture still fails the build regression.

Ubuntu APT may emit multiple bracketed transient dependency annotations on
one Inst line. The parser accepts these annotations while still checking
exact installed identity and transaction counts. RPM image runtime config
validation treats unique Env entries in a different order and Docker's
implicit default Linux PATH as semantically equivalent; changed explicit
values or ambiguous duplicate entries still fail. This is recorded as
runtime_env_comparison, not claimed as byte-identical image metadata.

### Managed activation

External APT now defaults to inactive even when a host file is supplied.
Admin users activate a subset of host-provisioned repositories and order
priority in Registries. Activation is audited and revisioned in DB
migration 0025; workers reject stale host digests or revoked generations
at authorization boundaries. Host key and advisory provisioning remains
out-of-band and read-only, with no private signing keys or credentials.
See ACCEPTANCE-TEST.md for revocation and multi-host caveats.

### Adaptive remediation phase 1: archive identity and bounded fallback

Native APT candidates now record per-archive package, architecture, binary and source versions, SHA256 and exact installed dpkg identity. Backports/external trials bind each approved index digest to the corresponding binary; the actual repository origin is not independently recorded yet. No advisory is marked fixed by this record. The HTML report adds separate Debian binary occurrence, unique advisory ID and source/advisory counts, source migrations and unmapped occurrences. These observations cannot authorize publication or suppress raw findings.

Backports tries up to four eligible source groups in descending unique advisory-lead count, stopping at the first accepted local candidate. A rejected build or scan retains the stable baseline and proceeds to the next eligible group; attempt outcomes and gate blockers are recorded. The strict existing scanner and inventory gates remain unchanged. Dependency additions, mixed-release binaries, cross-source closure installation, verified upstream applicability and iterative accumulation of accepted candidates remain separate work. The initial benchmark does not establish workload or production readiness.

### Adaptive remediation phase 2a: dependency closure evidence

The official Backports read-only probe now records exact signed-index archive metadata for every proposed solver change, including new dependencies and extra upgrades. A separate review flags missing archive evidence, changed root pins, protected dependency upgrades, ambiguous binary identities, and bounded review limits (16 changes, four additions, 512 MiB). The HTML report displays the transaction roles, source identity and archive hashes. An exact closure is a review result only; existing installation and publication policy remains unchanged. This step does not authorize or install new dependencies, nor does it claim CVE remediation. Live Backports and WSL validation remain pending.

### Adaptive remediation phase 3a: advisory reconciliation

Linked Debian before/after scans now persist a separate `_appsec.evidence_reconciliation` assessment using the captured original Debian tracker findings, exact final Trivy inventory and image-bound native archive identity where available. Distinguish unchanged packages, source migration, source-sibling findings, newly observed binary occurrences, base-release threshold conflicts, and newer-release threshold leads. A later source version does not prove that the correct patch is installed. No claim of repository origin, no automatic verified-fixed verdict, no Grype version reconciliation, and no policy or publication change. New advisory IDs require separate research. The HTML report displays all assessment rows including LOW; raw scanner JSON remains unchanged. Missing evidence is explicitly unavailable rather than a fix.

### Latest compatible version pilot: raw-finding driven Backports trials

An official Backports candidate no longer needs a Debian Tracker newer-release fixed-version threshold or an available tracker snapshot to enter the existing bounded local trial. The input is the full verified original Trivy OS finding inventory, matched to exact installed binary versions. Include all fix statuses and severities, prioritize matching binaries and source groups by severity and unique advisory IDs, and retain vendor thresholds as optional ranking evidence. The probe still examines all installed binaries to include source siblings. Signed archive identity, exact existing-package-only transaction, known upstream regression and existing curl upstream-review requirements, dual-scanner security gate, local-only trial policy, and four-trial budget remain unchanged. The report shows the raw remaining, newly reported and no-longer-reported IDs for each successfully scanned trial, even if rejected. No CVE is automatically considered fixed. New dependencies, external-source eligibility, cross-release installation, all-version enumeration, iterative accepted-candidate accumulation, and non-Debian providers are not implemented by this change.

### Latest compatible version pilot: cumulative official Backports trials

The four-trial budget no longer stops at the first successful source group. Each accepted group is retained in the cumulative exact plan, and subsequent disjoint groups are evaluated against the last accepted image. Rebuild from the immutable original with all accepted package archive SHA256 pins and the new group's pins; the existing APT solver, offline install, exact inventory, and dual-scanner gate remain mandatory. A rejected group preserves the last accepted candidate. Reject further accumulation if the scanner image or database snapshots differ from the preceding accepted Backports step. Release owned superseded candidates and clean up on cancellation; the caller retains ownership of its stable baseline. Report accepted, attempted and unattempted groups separately. No dependency additions, new repository permissions, CVE suppression, or publication approval are introduced. A live repository benchmark is still necessary to measure additional actual remediation.

### Latest compatible version pilot: alternative signed versions

The official Backports probe evaluates the highest and second-highest distinct versions above the installed version, using Debian version ordering, the same authenticated APT indexes and independent dependency simulations. A second version is eligible only when its source group has the same binary membership as the primary group, verified archive metadata, lower versions than the primary and one coherent source version. Rank 1 is tried before rank 2 for the same source; rank 2 can be tried when rank 1 fails simulation or local validation. Once a group is accepted, skip its other options. The four-trial budget counts actual attempts, not skipped alternatives. Reports distinguish eligible groups and eligible version options and record the attempted rank. No new repository permissions, dependency additions, or publication authorization. Most repositories expose only one newer version, so an alternative is not guaranteed. Live signed-repository coverage remains to be benchmarked.

### Latest compatible version pilot: official-suite availability and monotonic supersession

The existing authenticated APT probe now records version availability by stable, updates, security and Backports suite for every scanner-matched vulnerable binary, including packages without a newer available version. Index membership does not establish a verified fix or independently prove installed origin. A Backports candidate may advance a previously upgraded Stable package only if its version is strictly newer than the accepted baseline and its original identity matches the exact plan. Rebuild the cumulative plan from the original, replacing only the explicitly superseded archive pins; all other accepted archive identities remain pinned. Preserve the existing exact solver, no additions/removals/downgrades, immutable lineage and dual-scanner gate. Report incremental versions relative to the accepted baseline. No new repository permissions or installation of cross-release packages are introduced. Live signed-repository benchmarking remains required.

### Opt-in exact official Backports dependency trials

Set `APPSEC_V4_BACKPORT_DEPENDENCIES=true` before starting a trusted local fleet lab with Backports and independent scanning enabled. Default remains existing-package-only. A read-only Backports-targeted solver retry can discover required dependencies. Only a completed exact closure review, matched root pins and authenticated archive metadata qualify for a trial. Limit each closure to 16 changes and 512 MiB of indexed archives and the cumulative plan to four new dependencies. No removals, downgrades, held packages, unplanned additions or extra protected-package upgrades. Rebuild from the original with all exact archive hashes, compare a fresh solver transaction, perform offline install, and verify exact final inventory. The scanner inventory gate permits only the explicitly planned new binary names and corresponding independent deb count; new findings, severity regressions, missing evidence and no observed improvement still reject. No publication authorization or cross-release install. A real offline CI fixture exercises a new Pre-Depends package; live repository and WSL testing still required.

### Local version-only trial (explicit opt-in)

`APPSEC_V4_BACKPORT_VERSION_ONLY=true` enables retention of an isolated official Backports candidate with zero incremental finding reduction in both Trivy and Grype. The default strict reduction gate is unchanged; external trials and other callers remain strict. Retention requires all prior inventory, signed archive, dependency, independent scan, snapshot and regression checks plus exact equality of each scanner's finding identities and severity occurrences. Older Grype summaries without per-identity severity evidence cannot qualify. Such an image is labelled `selected_local_version_only`, is not a verified fix and is not approved for production or publication. Preserve this distinction across subsequent cumulative steps and in the consolidated report. Functional workload validation remains separate. Live WSL benchmarks remain necessary; newer versions alone are not evidence of security improvement.

### Local benchmark configuration

`APPSEC_V4_BACKPORT_MAX_TRIALS` accepts 1–24, default 4. Set 12 for a broader trusted local benchmark; each trial rebuilds and scans images, so the cost can be substantial. Set `APPSEC_V4_BACKPORT_DEPENDENCIES=true` and `APPSEC_V4_BACKPORT_VERSION_ONLY=true` before starting the fleet/independent-scan lab. The latter also permits a curl trial when the optional upstream feed is unavailable, without ignoring known upstream regression leads. A retained curl trial without completed upstream review is explicitly unverified even when scanner findings decrease. All other archive, dependency, scanner and local-only publication controls remain. The full cross-release and upstream provider roadmap is not implemented. Run the same original image and compare scanner snapshots, package versions, attempted groups, remaining/new advisory IDs and recorded blockers before claiming improvement.

### Iranian package repository profile

`APPSEC_PACKAGE_REGION=iran` is the V4 Compose overlay default. Debian legacy foreign-only priorities resolve to ArvanCloud, MobinHost, IUT, IranServer; explicitly empty stays disabled. The Registries page can save another domestic priority. Ubuntu uses domestic archive/security suites, Alpine uses MobinHost/IUT/Arvan, Rocky 9 uses IUT, AlmaLinux 9 uses MobinHost/IUT/IranServer. UBI and Oracle Linux are blocked in Iran mode pending exact verified domestic mirrors; no distribution substitution. External arbitrary Debian sources are disabled in this profile. Explicit `global` allows the previous official international lab configuration. Native package signature, TLS and inventory validation stay mandatory. Fallback on recognized transport errors only, not a bad signature or changed plan. Mirror endpoint directories and provider documentation were researched, not validated from the operator's network; actual signed-index coverage and freshness must pass native probes. The profile is not a network firewall. Container registry pulls, scanner DBs, vendor tracker data and the runtime build dependency/tool download channels are separately configured. For the runtime build, set APPSEC_DEBIAN_MIRROR to a domestic provider base and APPSEC_PIP_INDEX_URL to an approved Python mirror before start. Forky/Sid package installation remains unimplemented.
