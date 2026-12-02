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
