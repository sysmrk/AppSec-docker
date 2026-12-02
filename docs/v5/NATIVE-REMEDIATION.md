# V5 Native Remediation experiment

Based on develop/v4. Existing V4 native APT/APK/RPM adapters, signed package policy, frozen DB and evidence reconciliation remain the foundation. No changes to the production workflow, Copa, migrations or UI in this first experiment.

## Phase 1: raw Trivy DB lookup (Debian)

The standalone Go module in tools/trivy-db-query opens a frozen schema-2 Trivy DB with bbolt ReadOnly and extracts exact source-package advisory records across Debian release buckets. It preserves release identity, missing-package coverage, raw records and snapshot SHA256. Use a private immutable copy of trivy.db and its corresponding metadata.json; do not query or copy a live DB while a writer is active. The module does not refresh or modify the DB. Do not mistake a missing record, empty FixedVersion, or another release's fixed version for proof of a fix.

From the module directory, with Go 1.22+ and approved access to the Go module mirror (dependency download is a setup step only):

    go mod tidy
    go test ./...
    go build -o appsec-db-query .
    ./appsec-db-query --db /absolute/frozen/db/trivy.db --packages curl,openssl > lookup.json

This is a proof of concept, not production-ready. No real Trivy DB or WSL integration test has been performed. The synthetic fixture exercises cross-release retention and missing-package coverage. Module checksums must be generated and reviewed before shipping. The reader does not authenticate metadata, verify database freshness, compare versions, or emit security verdicts. Raw schema coverage may change with Trivy DB versions.

## Next acceptance gates

1. Run baseline Trivy scan using the frozen DB; obtain original image ID and actual source-package versions.
2. Reuse V4 signed same-release/approved backports discovery, dependency simulation and package-preserving native APT upgrade; no mandatory Copa, no mixed-suite binary installation, no package removal.
3. Build immutable candidate and record exact post-install inventory, including dependency changes. Verify runtime configuration and workload smoke tests.
4. Batch direct lookups for initial and final source packages using the same snapshot. Compare versions using dpkg semantics only in applicable advisory context; other releases are leads, not verdicts. Corroborate conflicting/blank fixes with trusted provenance and vendor evidence.
5. Perform full final Trivy scan with the same DB; reconcile occurrence-level findings, new exposures, coverage changes and independently verified fixes. Keep raw scanner evidence; unresolved findings count as remaining. No automatic VEX suppression or promotion.
6. Only after independent known-fix, unfixed, backport and regression controls pass, integrate the native path in the worker and UI. Keep Copa available for unsupported cases until separately validated.

No production stack or host changes are made by this experiment. Debian is the first adapter; other ecosystems require their own layout and version semantics.
