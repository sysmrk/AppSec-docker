#!/usr/bin/env python3
"""Real Trivy DB/NGINX inventory contract; no package mutation or publication.

Run on a disposable Linux Docker host with a preloaded scanner, image and
quiesced cache. Uses the same scanner archive path as the V4 benchmark.
"""
import argparse
from pathlib import Path
import tempfile
import shutil

from appsecctl import benchmark, direct_db_review as review, scan_evidence


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--scanner", required=True)
    p.add_argument("--image", required=True)
    p.add_argument("--cache", type=Path, required=True)
    p.add_argument("--reader", type=Path, required=True)
    p.add_argument("--trial-reuse", action="store_true", help="Exercise worker comparison session with prepared /optimization volume")
    args = p.parse_args()
    scanner = scan_evidence.local_image_id(args.scanner)
    image = scan_evidence.local_image_id(args.image)
    with tempfile.TemporaryDirectory(prefix="v5-real-db-") as directory:
        root = Path(directory)
        frozen, output = root / "frozen", root / "output"
        frozen.mkdir()
        output.mkdir()
        hashes = benchmark.snapshot_manifest(args.cache)
        for folder in ("db", "java-db"):
            if (args.cache / folder).is_dir():
                shutil.copytree(args.cache / folder, frozen / folder)
        if benchmark.snapshot_manifest(frozen) != hashes or benchmark.snapshot_manifest(args.cache) != hashes:
            raise RuntimeError("Cache changed during snapshot")
        report = benchmark.scan_one(args.image, image, scanner, frozen, hashes, output, "original", 900)["raw_report"]
        inventory = review.verify_inventory(report)
        release, target = review.target(report)
        packages = review.lookup_packages(report, report)
        data = review.read_db(args.reader, frozen / "db/trivy.db", packages, hashes["db/trivy.db"])
        same_release = [r for r in data["coverage"] if r["bucket"].lower() == "debian " + release]
        if {r["source_package"] for r in same_release} != set(packages):
            raise RuntimeError("Real DB did not expose coverage for the installed Debian release")
        if not any(r["package_present"] for r in same_release) or not data["records"]:
            raise RuntimeError("Real DB lookup returned no advisory evidence")
        if benchmark.snapshot_manifest(frozen) != hashes:
            raise RuntimeError("Reader changed the frozen database")
        print("PASS real DB contract:", image, scanner, "Debian", release,
              inventory["package_identities"], "package identities;", len(data["records"]), "raw advisory records")
        # Run the real scanner with the new V5 severity selector against the
        # exact same image and frozen database; full native inventory must remain.
        from unittest.mock import patch
        from appsecctl import severity_scope
        with patch.dict("os.environ",{"APPSEC_V5_NATIVE_TEST":"true","APPSEC_V4_FLEET_TEST":"true"}):
            focused=benchmark.scan_one(args.image,image,scanner,frozen,hashes,output,"focused",900)["raw_report"]
        severity_scope.validate(focused)
        if not severity_scope.focused(focused):
            raise RuntimeError("Focused scan scope not recorded")
        if review.verify_inventory(focused)!=inventory:
            raise RuntimeError("Focused scanner lost package inventory")
        from collections import Counter
        def findings(raw):
            return Counter((t["Class"],t["Type"],v["PkgName"],v["VulnerabilityID"],v["InstalledVersion"],v["Severity"])
                for t in raw["Results"] for v in t.get("Vulnerabilities") or []
                if severity_scope.includes(v))
        if findings(report)!=findings(focused):
            raise RuntimeError("Focused real Trivy report does not match HIGH/CRITICAL subset")
        print("PASS focused real Trivy scan: ",sum(findings(focused).values()),"HIGH/CRITICAL findings; full inventory retained")
        if args.trial_reuse:
            from appsecctl import optimization
            with patch.dict("os.environ",{"APPSEC_V5_NATIVE_TEST":"true","APPSEC_V4_FLEET_TEST":"true",
                                          "TRIVY_CACHE_VOLUME":str(args.cache.resolve())}):
                with optimization.comparison_session() as session:
                    first,db1,scanner1=optimization.offline_compare([image],scanner)
                    second,db2,scanner2=optimization.offline_compare([image],scanner)
                    assert db1==db2==hashes and scanner1==scanner2==scanner
                    assert findings(first[0]["raw_report"])==findings(second[0]["raw_report"])==findings(focused)
                    assert review.verify_inventory(second[0]["raw_report"])==inventory
                    assert session.metrics()=={"actual_trial_scans":1,"reused_trial_scans":1,"frozen_db_snapshots":1}
                    path=session.root
                assert not path.exists()
            print("PASS real worker scan reuse: one actual Trivy scan, one validated reuse, one frozen snapshot")



if __name__ == "__main__":
    main()
