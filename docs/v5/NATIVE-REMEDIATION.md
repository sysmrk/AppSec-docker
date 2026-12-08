# V5 Native Remediation experiment

Based on develop/v4. Existing V4 native APT/APK/RPM adapters, signed package policy, frozen DB and evidence reconciliation remain the foundation. No changes to the production workflow, Copa, migrations or UI in this first experiment.

## Phase 1: raw Trivy DB lookup (Debian)

The standalone Go module in tools/trivy-db-query opens a frozen schema-2 Trivy DB with bbolt ReadOnly and extracts exact source-package advisory records across Debian release buckets. It preserves release identity, missing-package coverage, raw records and snapshot SHA256. Use a private immutable copy of trivy.db and its corresponding metadata.json; do not query or copy a live DB while a writer is active. The module does not refresh or modify the DB. Do not mistake a missing record, empty FixedVersion, or another release's fixed version for proof of a fix.

From the module directory, with Go 1.22+ and approved access to the Go module mirror (dependency download is a setup step only):

    go test -mod=readonly ./...
    go build -mod=readonly -o appsec-db-query .
    ./appsec-db-query --db /absolute/frozen/db/trivy.db --packages curl,openssl > lookup.json

This is a proof of concept, not production-ready. No real Trivy DB or WSL integration test has been performed. The synthetic fixture exercises cross-release retention and missing-package coverage. Module checksums are pinned from upstream bbolt v1.3.11 and Trivy v0.58.2 go.sum; successful reproducible build still requires verification. The reader does not authenticate metadata, verify database freshness, compare versions, or emit security verdicts. Raw schema coverage may change with Trivy DB versions.

## Next acceptance gates

1. Run baseline Trivy scan using the frozen DB; obtain original image ID and actual source-package versions.
2. Reuse V4 signed same-release/approved backports discovery, dependency simulation and package-preserving native APT upgrade; no mandatory Copa, no mixed-suite binary installation, no package removal.
3. Build immutable candidate and record exact post-install inventory, including dependency changes. Verify runtime configuration and workload smoke tests.
4. Batch direct lookups for initial and final source packages using the same snapshot. Compare versions using dpkg semantics only in applicable advisory context; other releases are leads, not verdicts. Corroborate conflicting/blank fixes with trusted provenance and vendor evidence.
5. Perform full final Trivy scan with the same DB; reconcile occurrence-level findings, new exposures, coverage changes and independently verified fixes. Keep raw scanner evidence; unresolved findings count as remaining. No automatic VEX suppression or promotion.
6. Only after independent known-fix, unfixed, backport and regression controls pass, integrate the native path in the worker and UI. Keep Copa available for unsupported cases until separately validated.

No production stack or host changes are made by this experiment. Debian is the first adapter; other ecosystems require their own layout and version semantics.

## Phase 2: integrated frozen-DB native APT lab

The V4 benchmark now accepts an optional V5 reader. On this branch, after building
the reader as above, use:

    python3 scripts/v4-benchmark.py \
      --original docker.arvancloud.ir/nginx:latest \
      --scanner docker.arvancloud.ir/aquasec/trivy:latest \
      --db-cache ./trivy-cache \
      --native-apt --mirror APPROVED_MIRROR_ID \
      --direct-db-query ./tools/trivy-db-query/appsec-db-query \
      --output ./benchmark-results/v5-nginx-01 \
      --confirm-isolated-lab

Replace APPROVED_MIRROR_ID with a configured identifier from --help. Use the
existing native APT repository policy; V5 does not add or approve mirrors.
The command uses the conservative V4 same-release upgrade, not the separate
backports/external-source trials. It has no Copa invocation. No production
database or registry write occurs. Both images must already be locally available,
and the cache must be quiesced and fresh. An output directory must not exist.

V5 compares the entire native dpkg source/binary/architecture inventory to
Trivy for both image IDs; mismatches stop the lab. It queries both inventories
against the exact SHA256 of the frozen database used for both full scans.
Additional private evidence files:

- original-native-inventory-check.json
- candidate-N-direct-db-raw.json (all matching Debian bucket records)
- candidate-N-direct-db-review.json (occurrence counts, before/after source
  versions, thresholds, missing evidence, and candidate DB review rows)

No cross-release threshold, missing CVE, blank FixedVersion, or version increase
is counted as a verified fix. Review rows are not confirmed vulnerabilities or
a replacement for raw scanner counts. The existing V4 gate remains unchanged;
direct evidence currently cannot approve or suppress findings. Test fixtures
are synthetic and real-image integration is still pending. Native source
coverage and the exact database layout need validation against the actual scanner.

Unit tests:

    PYTHONPATH=runner python3 -m unittest discover -s tests -p test_direct_db_review.py

The isolated lab still requires root-default trusted Debian 12/13 nginx on
linux/amd64, no declared volumes, package preservation and HTTP smoke parity.
Production UI/worker integration, authoritative vendor corroboration, approved
backports in this lab, and other OS adapters are not implemented by this phase.

## Phase 3: opt-in local UI/worker pilot

The branch now wires the direct comparison into the existing authorized V4
native workflow and consolidated HTML report. It is not a production release.
The old default runtime and route are preserved when V5 is disabled.

Before a future WSL acceptance run, use a dedicated trusted lab Docker host,
finish/stop current jobs, stop the old stack (preserve volumes), and back up
configuration/database. Enable both settings in the existing .env:

    APPSEC_V4_FLEET_TEST=true
    APPSEC_V5_NATIVE_TEST=true

Optional Go build inputs, using an approved registry/proxy reachable from the
host (no TLS or module checksum verification bypass):

    APPSEC_V5_GO_BUILDER_IMAGE=golang:1.24
    APPSEC_V5_GOPROXY=https://proxy.golang.org,direct

The existing appsec start command selects docker-compose.v5-native.yaml and
builds the native-v5 target without Copa. No separate Go installation is
required on the host. A missing builder image, dependency download failure,
or nonmatching cache mount is a blocker; use approved local mirrors and do
not disable verification. V5 requires the existing V4 fleet flag; it must
not silently fall back to Copa. Approved package mirrors, Backports trial
flags, and optional Grype checks follow the existing V4 policy. This phase
does not add new Iranian mirror endpoints or change trust policy.

Use the existing Control Center workflow (local candidate only, registry
output disabled). On a completed Debian 12/13 candidate, the consolidated
report includes "V5 direct vulnerability database review". It records
before/after occurrence counts, actual version changes, persistent findings,
per-release thresholds and additional DB-only review leads. Compare initial
and final raw Trivy results separately from DB-only leads. No finding is
suppressed. No candidate is automatically published.

Each scan pins the scanner image ID and records SHA256 of the actual
vulnerability DB and metadata immediately before/after scanning. Direct
review requires identical observations across both scans and a matching
private DB copy. If cache refresh occurs during the workflow, review becomes
unavailable (raw scan evidence stays available); no claim of a fixed snapshot
across a long-running workflow is made. The isolated benchmark remains the
strict frozen-copy control. Java DB content is not checked by the V5 Debian
review. Native inventory mismatches and unsupported OS targets also leave
review unavailable. Raw full scanner results continue to cover other targets.

Still pending: successful CI and WSL build/run, end-to-end UI test,
independently corroborated advisory fix verdicts (especially blank
FixedVersion and Backports), and any additional distro-specific DB adapter.
The reader cannot recover information absent from Trivy DB. Neither a
higher version nor another release's threshold establishes a verified fix.

## Phase 4: independent advisory corroboration

V5 retains raw Trivy counts. Direct DB thresholds are not themselves a fix
verdict. The worker now adds a separate vendor evidence section for each
comparable Debian finding, bound to the exact final image ID, binary name,
source name, versions, architecture and installed archive hash.

A finding receives `vendor_supported_fix` only if all of these are true:

- The source and binary versions both increased; identity is unambiguous.
- The captured original official Debian tracker record is resolved for the
  actual OS release, with a nonzero fixed source version crossed by the upgrade.
- The tracker snapshot was fetched by the worker over verified HTTPS (or is
  its existing local HTTPS cache). An operator-supplied snapshot remains
  review evidence, not automatically authenticated vendor evidence.
- The installed archive was obtained through the native authenticated Debian
  stable/updates/security APT path and its installed identity is verified.
- A contradictory higher same-release threshold in Trivy is absent.

These are package-level advisory-supported findings, not source-code or
runtime exploitability proof. The raw scanner findings, policy counts and
publication gate are not changed. The report displays a separate advisory
review count excluding supported residual occurrences, capped at original
multiplicity. Already disappeared findings are never subtracted again.

For official signed Backports, V5 correlates captured curl upstream ranges
with the exact installed archive and source version, when the existing curl
feed and binary discovery catalog are available. An upstream-only match is
`upstream_fix_lead`; it does not establish Debian package applicability and
is never subtracted from remaining findings. A newer release threshold alone,
unknown FixedVersion, incomplete inventory, changed architecture, wrong image
ID, missing archive evidence or contradictory records cannot authorize a fix.

For the optional Backports experiment, existing V4 flags still govern the
local trial, dependency additions, independent Syft/Grype scans and retention
of non-regressing version-only candidates. In particular
`APPSEC_V4_BACKPORT_VERSION_ONLY=true` permits retaining unchanged scanner
findings only when the existing independent regression checks pass.
This phase does not make Backports automatic, bypass approved source policy,
or certify arbitrary distro builds.

Regression coverage: tests/test_direct_db_vendor.py includes same-release
thresholds, unauthenticated host snapshots, wrong archive/image identity,
conflicting thresholds, duplicate occurrences and curl Backports leads.
The tests have not been verified on WSL or a live scanner DB by the author.

## Phase 5: first UI acceptance run

V5 fixes the former guided approval gate: a verified Debian 12/13 scan may
enter native repository discovery even if no advisory has FixedVersion.
The existing package counts are not altered. Control Center now exposes
native mode and direct-review metrics in the workflow itself.

For a **local-only** first UI test, edit existing values in .env (do not
append duplicate keys), retain credentials and authorized source settings:

    APPSEC_V4_FLEET_TEST=true
    APPSEC_V5_NATIVE_TEST=true
    APPSEC_PACKAGE_REGION=iran
    APPSEC_V4_BACKPORT_TRIAL=true
    APPSEC_V4_BACKPORT_VERSION_ONLY=true
    APPSEC_V4_INDEPENDENT_SCAN=false

Keep the existing independent scanner enabled instead if configured and
working. In explicit V5 mode with the independent scanner disabled, a
Backports trial can use the existing frozen Trivy scans only. This is a
local experiment, not equivalent to independent scanner coverage. If an
independent scanner is enabled but fails, there is no fallback. Exact
finding identities and severity must not regress, package inventory coverage
must remain valid, and version-only retention requires explicit opt-in.
External binary trials retain their independent scanner requirement.
Package removal and registry publication remain blocked.

Use the existing approved mirror configuration (domestic priority in Iran).
The first run still needs reachable approved Go builder/module sources and
a compatible native package build environment. See the Phase 3 settings.
Run ./appsec start from the checkout after stopping prior jobs and backing up
persistent data. In the Control Center select a trusted Debian-based nginx
image and auto patch/local output. Compare the raw initial/final counts,
installed package versions, direct DB evidence, and separate vendor-review
counts; a missing candidate is not a successful remediation.

CI now includes the real database contract test
tests/integration_v5_real_db.py, a live nginx:stable inventory comparison,
native Compose checks, Go build/unit tests, Python regressions and UI syntax.
Its execution result must be checked before interpreting the branch as
validated. This is not a certification of the user's WSL host, package
mirrors, or the end-to-end UI patch route. CI uses public test images and
feeds on the isolated hosted runner, not the user's domestic network.

## Comprehensive package-version pilot

For V5 only, every discovered eligible signed Backports source/version option
is considered, irrespective of finding severity, FixedVersion availability,
or absence of an immediate reduction in scanner counts. Once a compatible
version of a source group is retained, its older alternatives are skipped.
The old trial-count cap and version-only flag do not restrict V5. Exact
signed dependency closures are enabled in V5 local mode, including necessary
new dependencies within existing closure limits. A newer version is not
retained if compatibility, integrity, exact inventory, or the configured
scanner regression gates fail. No removals, downgrades or registry publication
are permitted.

The existing repository catalog is limited to the approved selected mirror,
Debian 12/13 stable, updates, security and Backports, two Backports version
ranks and bounded inventory/closure discovery. An unavailable or incompatible
version must remain visible as an unresolved package; these bounds mean
this is not an exhaustive search of all versions on all repositories.

The direct DB section now reports every initially vulnerable Debian binary,
its actual before/after versions, newer versions discovered by suite,
trial outcome and per-package counts. It distinguishes:

- `no_match`: exact covered same-release advisory has a fixed threshold
  met by the installed source version.
- `vulnerable_match`: a covered same-release threshold is not met.
- `match_no_known_fix`: the matching same-release advisory has no usable
  fixed threshold. This remains a match, not a fix.
- `unknown`: missing/inconsistent identity, package bucket coverage or
  advisory record. Never count this as fixed.

`fixed_by_db` credits an original finding only when its original applicable
threshold was not met and the actual upgraded source/binary version now
meets the applicable threshold. The raw scanner findings and independent
vendor metrics are retained unchanged. A string search for an installed
version is not the Trivy DB applicability algorithm. Scanner disagreements
remain visible; the direct DB metric is not a runtime exploitability verdict.

The launcher now prefers explicitly saved V4/V5 pilot flags over inherited
shell variables when V5 is enabled in .env, and verifies that the worker
actually uses the selected scanner mode. The independent Compose overlay is
opt-in; stale inherited Grype settings must not affect a Trivy-only test.

### Extended version discovery and diagnostics

The V5 probe now enumerates available higher version ranks from all four
authenticated suites in the selected mirror, not only the two highest
Backports ranks. Candidate groups are attempted in order until a compatible
version is retained, subject to exact archive and dependency closure checks.
If the authenticated bulk simulation proposes removals/additions/held
packages, V5 continues with individually verified source-group transactions;
it never executes the blocked bulk plan.

The existing 2,000 installed-package limit, 12,000 catalog-line reporting
limit, 30-minute discovery timeout, per-transaction closure limits, exact
source grouping and regression checks remain. No version available from
the selected authenticated indices is not a claim about all mirrors or
all possible versions. Missing package index coverage is unknown.
The package report includes candidate rank and pre-trial exclusion reasons,
including incompatible dependencies and unverified archive identities.

An approved index endpoint returning a redirect or 404 can now be skipped
only when the associated APT repository errors are explained by that
specific failure. The next approved mirror is independently authenticated;
redirect following, bad signature acceptance and TLS bypass remain forbidden.

CI fixes: the offline benchmark scanner runs as the owner of the temporary
host snapshot with an explicit cache directory; both Trivy DBs are
prefetched. Synthetic offline native APT tests no longer receive a false
repository-origin assertion. These changes address observed CI failures;
the final commit's workflow result must still be checked.

### Multi-mirror version selection and archive identity

V5 discovery independently examines each configured approved mirror in the
active region, preserving a per-mirror catalog and every available higher
version rank. Endpoints proven unavailable during the initial probe are
reported and not retried during the same discovery. An invalid or incomplete
mirror is never evidence that no newer version exists. Within each source
group choose the highest compatible Debian source version across the
authenticated catalogs, with operator mirror priority breaking ties.
Do not enable international sources implicitly in Iran mode.

The cumulative transaction preserves exact archive hashes. Previously
accepted unchanged archives retain their recorded source; newly selected
archives are downloaded from the selected approved mirror. Independently
authenticate each origin and compare all hashes, then validate the entire
transaction using the existing networkless native APT build, installed
inventory and scanner regression gates. Rejection, missing exact archives,
revoked authorization and dependency conflicts remain visible; a newer
version is not guaranteed to be installable. No arbitrary archive substitution.

Offline archive scans now export one inspected platform and verify the
saved image configuration hash, platform and root filesystem DiffIDs.
The local Docker ID and Trivy config ID can differ with the containerd
image store. Preserve the scanner's original Metadata.ImageID and require
the checked archive identity instead of rewriting it or dropping validation.
Live scan identity checks remain unchanged. Single-platform export requires
Docker's platform-selective image save support.

On the earlier CI revision e57f572ac24fd5b058c1f8afca6c57e9b1263b66,
the real Trivy DB/NGINX native inventory contract passed. The full general
validate workflow passed on de208e9720dea7227a7b5f9929ef9e0f1cab9fd5.
These results do not certify later multi-mirror changes or an actual
comprehensive patch on the operator's WSL host.


### Operator-managed APT egress bridge

The temporary Debian APT repository probe, signed binary discovery and native
archive download containers accept an existing Docker bridge selected by
`APPSEC_PACKAGE_NETWORK` in the fleet Compose overlay. The default is
`bridge`. Custom networks must be non-internal bridges; host/none networking
is refused. No automatic changes are made to daemon configuration, existing
networks or MTU. Offline inventory and image builds retain network isolation.

On the observed WSL host, eth0 MTU was 1396; Docker bridge MTU 1500 and a
test bridge at 1400 failed HTTPS, while a bridge at 1300 succeeded with
certificate verification enabled. This is host-specific, not a universal MTU.

```sh
docker network create --driver bridge --opt com.docker.network.driver.mtu=1300 appsec-package-net
```

Set `APPSEC_PACKAGE_NETWORK=appsec-package-net` in .env and recreate the
worker using the launcher. An existing tested bridge can be reused instead.
The exact APT socket-wait error observed in this incident is now classified
as transport failure; signature/certificate/hash errors remain fail-closed.
Other package-manager adapters are not covered by this new bridge setting.


### Residual vulnerability review (after final scan)

The raw Trivy result and the direct DB result are always retained. The final
HTML report now accounts for **each** residual occurrence by its package version
change, source package and primary evidence reason, including same-release
vendor open/undetermined status, another release's threshold, upstream leads,
DB disagreement and missing evidence. These categories are not new fix counts.

The Debian Security Tracker and curl's official JSON feed are independent.
A tracker timeout no longer prevents curl upstream review: validated Trivy
package identities provide the original version/advisory input. A fresh
operator-host curl snapshot or a bounded HTTPS download/cache is accepted
for research. When an operator-selected package egress bridge is configured,
the two HTTPS feeds use a read-only non-root helper created from the current
worker's immutable image; no Docker socket or host volume is mounted in it.
The two URLs are explicitly allowlisted, HTTPS certificate verification stays
enabled, and the target image is never used for vendor HTTPS downloads.

For restricted/offline sites, place fresh operator-provided JSON snapshots in
`fix-discovery-cache/debian-tracker.json` and
`fix-discovery-cache/curl-vuln.json`. Both are read-only to the worker. Host
snapshots are provenance-labelled research inputs, not authenticated worker
downloads; their file timestamp is not an upstream publication timestamp.
The cache TTL is six hours. No network failure is interpreted as absence of
a vulnerability or a fix.

Official sources: https://security-tracker.debian.org/tracker/data/json and
https://curl.se/docs/vuln.json. Other upstream source packages require
explicit reviewed adapters; no generic comparison of Debian and upstream
version strings is permitted. Cross-release packages are never installed
solely because an advisory threshold in a different Debian release is met.


### HIGH/CRITICAL scope and independent vendor adapters

V5 scans both original and final images with `--severity CRITICAL,HIGH`.
Complete package inventories are retained for exact identity and dependency
resolution. Remediation roots are restricted to affected binary packages;
source companions and required dependencies can change. A scoped report is
not comparable to a historical all-severity report. Findings without a known
fixed version remain eligible for targeted signed repository trials.
A finding disappearing from the severity scope is not by itself a proven fix.
Focused native mutation supports Debian 12/13 and opt-in Ubuntu 24.04,
Alpine 3.22/3.23/3.24, and public supported EL9 native RPM backends.
Distribution-specific release, architecture, root-default, repository and
trust restrictions still apply. Legacy evidence is not rewritten.

Residual review can evaluate actual installed curl, OpenSSL and NGINX versions
even when a trial catalog is missing. The curl feed is independent of Debian
Tracker. OpenSSL checks the published CNA identity and explicit release ranges,
including disjoint legacy 1.x ranges; NGINX uses the official advisory list and
only explicit fixed release-line thresholds. All three are upstream leads, not
proof that Debian's patched binary contains a particular fix. Unsupported
formats and unreachable feeds remain unverified. Cache and bounded download
limits are retained. For restricted sites optional fresh snapshots are
`fix-discovery-cache/nginx-security.html` and
`fix-discovery-cache/openssl-cna/CVE-YYYY-NNNN.json`.

A new optional Iranian repository pair `famaserver-iut` is exposed in Package
Mirrors: `https://mirror.famaserver.com/debian` for the main archive and
`https://repo.iut.ac.ir/repo/debian-security` for security. FamaServer is
listed at https://www.debian.org/mirror/list-full and its HTTPS endpoint is
documented in https://bugs.debian.org/1146382. A FamaServer security endpoint
has not been verified. This pair does not silently change existing selected
mirrors. Reachability, exact suite coverage, release freshness, TLS and Debian
signature checks must succeed on the deployment host before use. The domestic
profile does not fall back to international package mirrors.


### Additional focused native backends

- Ubuntu 24.04: APT simulates `--only-upgrade --no-install-recommends install`
  for exact installed HIGH/CRITICAL roots, then re-simulates the approved
  version-pinned transaction before downloading. The offline installer
  verifies the exact archive set and installed inventory.
- Alpine: APK simulates the selected installed roots against a signed frozen
  same-release main index, stages exact signed archives, and replays the same
  roots in a network-disabled build. The world and repository configuration
  and all package identities outside the planned transaction must be preserved.
- EL9: DNF marks only matching installed name/epoch/version/release/architecture
  roots, and may accumulate compatible selected source cohorts if the complete
  scoped transaction cannot be solved. RPM signatures and exact identities
  are checked before the offline transaction. No arbitrary upgrade-all fallback.

Set the corresponding existing opt-in flag (`APPSEC_V4_UBUNTU_TRIAL`,
`APPSEC_V4_APK_TRIAL`, or `APPSEC_V4_RPM_TRIAL`) to enable the matching
backend in the V5 fleet profile. Alpine and RPM still require the existing
operator-pinned signing-key policy. Regional mirror restrictions are unchanged;
in particular, public UBI9 and Oracle Linux lack an approved domestic mirror
pair in the Iranian profile. FamaServer remains Debian-only.

All three adapters use the configured package egress bridge. The local
candidate gate supports the explicit V5 Trivy-only experiment when independent
scanning is not configured; configured independent scan failure remains a
blocker. Version-only improvements are labelled separately. New dependencies,
removals and downgrades remain blocked for these adapters; Debian's separate
exact dependency trial is not automatically extended to them.

The direct read-only Trivy DB adapter supports Debian 12/13, standard
Ubuntu 24.04, and the experimental focused Alpine 3.22–3.24 adapter.
AlmaLinux 9 and Rocky Linux 9 now have experimental native binary-EVR
direct DB adapters. Oracle Linux 9 has a separate experimental flavor-aware adapter. Red Hat UBI 9 has an experimental CPE-aware adapter alongside real before/after HIGH/CRITICAL
scanner evidence and native installed inventory validation, not an APT-style
DB verdict. CI tests native signed archive transactions with synthetic
selection findings on real old images; these are not a full live CVE
remediation acceptance test in the deployment's network environment.


### V5 trial scan reuse

A Backports trial sequence now lazily creates one private frozen Trivy DB
snapshot. The scanner image, severity scope, immutable candidate image ID,
platform, rootfs identities and exact DB-file SHA-256 manifest bind cached
evidence. Up to four recent verified reports are held in memory; copies are
returned so comparison code cannot mutate cached evidence. The next trial can
reuse its already-scanned baseline. New candidates are actually scanned with
a fresh working copy of the frozen DB. Changed scanner/scope or DB bytes
fail closed. Private snapshots and cached results are released on success,
failure or cancellation. No scan evidence is reused across workflows or for
the separate final scan. Independent Grype/Syft scans, if configured, still
run normally and must pass the existing gate.

HTML evidence records actual trial scans, validated reuses, frozen DB
snapshot count, archive-cache savings and elapsed trial time. For N distinct
successful sequential trials, Trivy's expected trial scan count changes from
2N to N+1, assuming the preceding candidate remains the next baseline.
Actual timings and savings depend on the image, database size, storage and
number of trials; no fixed speedup is claimed.


### Ubuntu direct DB evidence

The isolated reader selects either Debian or standard Ubuntu advisory buckets.
Ubuntu 24.04 uses the exact source package name and dpkg source-version order,
as in Trivy's Ubuntu OS detector. ESM namespaces are not selected. Different
distributions or releases cannot be paired. Same-release coverage and a
crossed applicable threshold are required; missing or unsupported advisory
formats remain unresolved. The full native dpkg inventory must match both
scans. Debian Security Tracker evidence is never applied to Ubuntu; an
independent Ubuntu vendor adapter remains outstanding. The existing CI
includes a separate real Ubuntu advisory/installed identity contract.


### Alpine direct DB evidence

For focused Alpine 3.22, 3.23 and 3.24 scans the isolated reader selects
versioned Alpine advisory buckets only. The native installed APK database
must match the complete Trivy binary name, version, origin (source package)
and architecture inventory. Origin is never inferred from a binary name.
The adapter verifies the configured repository stream matches the installed
minor release; mixed releases, edge, local indexes and tagged repositories
are rejected rather than silently borrowing another release's thresholds.
Native `apk version -t` orders exact versions in bounded batches, with no
network and no writable root filesystem. No dpkg or string ordering is used
for APK versions. Only in-scope HIGH/CRITICAL occurrences are reviewed;
unsupported advisory formats, missing coverage and unproven fixes remain
unresolved. Upstream/vendor verification is separately marked unavailable.
Real integration tests exercise all three stable Alpine releases.

### RPM direct DB design boundary

The existing native RPM patch adapters remain unchanged. Direct DB evidence
requires distribution-specific handling: AlmaLinux binary/module namespace
and EVR, Rocky Linux binary/module namespace plus architecture-filtered
advisory entries, Oracle Linux architecture and normal/FIPS/Ksplice flavor,
and Red Hat content-set/NVR-to-CPE mapping plus modular namespace and
architecture. These rules are visible in Trivy's respective OS detectors and
Trivy DB vulnerability-source implementations. A major-release-only lookup
or generic dpkg/APK comparison is not valid for RPM. No RPM threshold
verdict is emitted until the corresponding exact native inventory,
namespace and advisory-entry contracts are implemented and tested.


### AlmaLinux and Rocky Linux direct DB evidence

For focused AlmaLinux 9 and Rocky Linux 9 scans, the reader selects only the
matching distribution's advisory buckets and validates the package's binary
name, epoch, version, release, architecture and module stream. The advisory
key is the binary name or the module-qualified binary name, not the source
RPM. Public-key pseudo-packages are excluded from both inventories. Ambiguous
installed identities and incomplete module labels are rejected rather than
silently guessed.

Rocky entries with architecture constraints are selected for the package's
exact architecture; entries for another architecture cannot prove a fix.
Legacy simple thresholds are supported when the record format is recognized.
Native RPM labelCompare compares EVR in bounded network-disabled batches.
Unknown shapes and missing thresholds remain unresolved. The report explicitly
labels RPM version evidence as binary EVR, while preserving the existing
serialized review fields for compatibility. The native patch engine remains
unchanged. The independent vendor-verification adapter for RPM is not yet
implemented. Oracle Linux flavor-specific evaluation is implemented separately; Red Hat CPE/NVR
mapping is now implemented in a separate experimental adapter. CI fixtures exercise real old Alma
and Rocky images; their latest integration results must pass before treating
these adapters as validated.


### Oracle Linux 9 direct DB evidence

The reader selects the Oracle Linux major-release bucket and exact binary
name, independently of AlmaLinux and Rocky namespaces. Modern Oracle OVAL
entries are filtered by exact installed RPM architecture and by package
flavor (normal, FIPS suffix, or Ksplice release component), following
Trivy's Oracle detector and Oracle OVAL advisory reader. The legacy primary
FixedVersion without architecture evidence is treated as unresolved, not a
fix. A flavor change between scans cannot establish remediation. Native RPM
EVR ordering and full installed inventory checks remain mandatory. Oracle
Linux 9.3 is included in the real DB contract; FIPS and Ksplice edge cases
are covered by synthetic unit fixtures, not live FIPS/Ksplice transactions.
Independent Oracle vendor verification is not implemented. Red Hat uses its distinct CPE/Content Set mapping as described below.


### Red Hat UBI 9 direct DB context review

The reader opens the same read-only, hashed bbolt DB snapshot and retrieves
raw Red Hat package advisories and the requested indices from Red Hat CPE
repository and NVR maps. CPE indices must exist in the DB's CPE index.
The Python adapter uses the exact module-qualified binary package key and
scanner-bound BuildInfo ContentSets/Nvr/Arch or explicit RHEL 9 scanner
defaults. Generic build-artifact suffixes are removed; EUS suffixes are
preserved. Both scan contexts must resolve completely to the same nonempty
CPE index set. Missing mapping, changed contexts and unsupported record
formats cannot establish a fixed threshold. RHSA/RHBA entries are expanded
into their listed CVEs, then filtered for architecture and CPE applicability.
Native RPM EVR order and exact installed inventory are mandatory.
The HTML report exposes the before/after context and unresolved mappings.

This is scanner/DB evidence, not independent signed vendor provenance, and
does not remove findings or authorize publication. Vendor verification remains
separate. UBI 9.4 is the live CI fixture. Synthetic tests cover missing
mappings, cross-CPE/architecture exclusions, RHSA expansion and EUS suffixes.
The latest real UBI contract must pass before declaring the adapter validated.
Oracle historical fixture provenance: https://github.com/anchore/grype/issues/3750
(the digest identifies an old official image; availability and in-scope
findings must be checked in CI, not assumed).

### Prefer actual observed reduction to version-only upgrades

In V5, a successful signed version-only trial with zero Trivy reduction is
provisional. Further eligible versions of the same source are tested
against the unchanged accepted baseline. The first reducing non-regressing
candidate wins; if none reduces findings, the highest ranked eligible
version-only candidate is retained. A discarded temporary candidate is
not an installed downgrade. Already accepted previous groups remain pinned.
The attempts record includes retention_decision and discarded alternatives.
This can increase scan/build time and does not guarantee additional CVE
reduction if no alternate archive exists. Legacy trial behavior is unchanged.
