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
    p.add_argument("--ubuntu", help="Preloaded old standard Ubuntu 24.04 fixture")
    p.add_argument("--alpine", action="append", default=[], help="Preloaded old Alpine fixture (repeatable)")
    p.add_argument("--rpm", action="append", default=[], help="Preloaded EL9 fixtures (repeatable)")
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
        if args.ubuntu:
            ubuntu_id=scan_evidence.local_image_id(args.ubuntu)
            with patch.dict("os.environ",{"APPSEC_V5_NATIVE_TEST":"true","APPSEC_V4_FLEET_TEST":"true"}):
                u=benchmark.scan_one(args.ubuntu,ubuntu_id,scanner,frozen,hashes,output,"ubuntu",900)["raw_report"]
            native=review.verify_inventory(u)
            release,target=review.target(u)
            assert release=="24.04"
            packages=review.lookup_packages(u,u)
            db=review.read_db(args.reader,frozen/"db/trivy.db",packages,hashes["db/trivy.db"],family="ubuntu")
            assert {r["source_package"] for r in db["coverage"] if r["bucket"].lower()=="ubuntu 24.04"}==set(packages)
            assert db["records"] and all(r["bucket"].lower().startswith("ubuntu ") for r in db["records"])
            from appsecctl import fix_discovery
            index=fix_discovery.package_index(target)
            by_key={(r["source_package"],r["advisory_id"]):r["raw_advisory"] for r in db["records"] if r["bucket"].lower()=="ubuntu 24.04"}
            checked=0
            for v in target.get("Vulnerabilities") or []:
                ident=review.identity(index,v["PkgName"],v["InstalledVersion"])
                assert ident
                adv=by_key[(ident[1],v["VulnerabilityID"])]
                fixed=adv.get("FixedVersion","")
                assert fixed==(v.get("FixedVersion") or "")
                if fixed:
                    assert not fix_discovery.ge(ident[2],fixed)
                checked+=1
            assert checked>0
            assert benchmark.snapshot_manifest(frozen)==hashes
            print("PASS real Ubuntu 24.04 direct DB contract:",native["package_identities"],"package identities;",checked,"in-scope advisory matches")
        for i,ref in enumerate(args.alpine):
            from appsecctl import alpine_db_identity as apk
            iid=scan_evidence.local_image_id(ref)
            with patch.dict("os.environ",{"APPSEC_V5_NATIVE_TEST":"true","APPSEC_V4_FLEET_TEST":"true"}):
                raw=benchmark.scan_one(ref,iid,scanner,frozen,hashes,output,"alpine-"+str(i),900)["raw_report"]
            native=review.verify_inventory(raw)
            release,target=review.target(raw)
            packages=review.lookup_packages(raw,raw)
            db=review.read_db(args.reader,frozen/"db/trivy.db",packages,hashes["db/trivy.db"],family="alpine")
            assert {r["source_package"] for r in db["coverage"] if r["bucket"].lower()=="alpine "+release}==set(packages)
            assert db["records"] and all(r["bucket"].lower().startswith("alpine ") for r in db["records"])
            index=apk.package_index(target)
            by_key={(r["source_package"],r["advisory_id"]):r["raw_advisory"] for r in db["records"] if r["bucket"].lower()=="alpine "+release}
            pairs=[]
            for v in target.get("Vulnerabilities") or []:
                ident=review.identity(index,v["PkgName"],v["InstalledVersion"],family="alpine")
                assert ident
                adv=by_key[(ident[1],v["VulnerabilityID"])]
                fixed=adv.get("FixedVersion","")
                assert fixed==(v.get("FixedVersion") or "")
                if fixed:
                    pairs.append((ident[2],fixed))
            assert pairs
            ge=apk.comparison(iid,pairs+[("1.0-r10","1.0-r2"),("1.0-r2","1.0-r10")])
            assert ge("1.0-r10","1.0-r2") and not ge("1.0-r2","1.0-r10")
            assert all(not ge(a,b) for a,b in pairs)
            assert benchmark.snapshot_manifest(frozen)==hashes
            print("PASS real Alpine direct DB contract:",release,native["package_identities"],"package identities;",len(pairs),"in-scope threshold matches")
        for i,ref in enumerate(args.rpm):
            from appsecctl import rpm_db_identity as rpm
            iid=scan_evidence.local_image_id(ref)
            with patch.dict("os.environ",{"APPSEC_V5_NATIVE_TEST":"true","APPSEC_V4_FLEET_TEST":"true"}):
                raw=benchmark.scan_one(ref,iid,scanner,frozen,hashes,output,"rpm-"+str(i),900)["raw_report"]
            native=review.verify_inventory(raw)
            release,target=review.target(raw)
            family=raw["Metadata"]["OS"]["Family"]
            assert family in rpm.FAMILIES and release=="9"
            packages=review.lookup_packages(raw,raw)
            if family=="redhat":
                from appsecctl import redhat_db_context as rh
                contexts=rh.contexts(target)
                repos,nvrs=rh.requested(contexts,contexts,packages)
                evidence=review.read_db(args.reader,frozen/"db/trivy.db",packages,hashes["db/trivy.db"],
                                        family=family,repositories=repos,nvrs=nvrs)
                db=rh.normalize(evidence,contexts,contexts,packages)
                by_key={(r["source_package"],r["advisory_id"]):r["raw_advisory"] for r in db["records"]}
                unresolved={r["package_key"] for r in db["redhat_context_review"] if r["status"]=="unresolved_context"}
                index=rpm.package_index(target)
                checks=[]
                pairs=[]
                skipped=0
                for v in target.get("Vulnerabilities") or []:
                    ident=review.identity(index,v["PkgName"],v["InstalledVersion"],family=family)
                    assert ident
                    if ident[1] in unresolved:
                        skipped+=1
                        continue
                    adv=by_key[(ident[1],v["VulnerabilityID"])]
                    fixed=v.get("FixedVersion") or ""
                    entries=rpm.advisory_entries(adv,family,ident[3],ident[0])
                    if fixed:
                        possible=[a["FixedVersion"] for a in entries if isinstance(a.get("FixedVersion"),str) and rpm.VERSION.fullmatch(a["FixedVersion"])]
                        assert possible
                        checks.append((fixed,possible))
                        pairs.append((ident[0],fixed))
                    else:
                        assert any(a.get("FixedVersion","")=="" for a in entries)
                from collections import Counter
                mapping_counts=Counter((m["kind"],m["present"],bool(m["indices"])) for m in evidence["redhat_mappings"])
                context_counts=Counter((d["status"],d["mapping_complete"]) for d in db["redhat_context_review"])
                print("Red Hat mapping diagnostics:",dict(mapping_counts),"contexts:",dict(context_counts),
                      "findings:",len(target.get("Vulnerabilities") or []),"unmapped occurrences:",skipped,
                      "mapped thresholds:",len(pairs),flush=True)
                assert pairs, "No mapped Red Hat threshold could be validated"
                extra=[p for fixed,possible in checks for x in possible for p in ((fixed,x),(x,fixed))]
                ge=rpm.comparison(iid,pairs+extra)
                assert all(any(ge(x,fixed) and ge(fixed,x) for x in possible) for fixed,possible in checks)
                assert all(not ge(a,b) for a,b in pairs)
                assert benchmark.snapshot_manifest(frozen)==hashes
                print("PASS real Red Hat direct DB context contract:",native["package_identities"],"package identities;",len(pairs),"threshold matches;",skipped,"unmapped occurrences")
                continue
            db=review.read_db(args.reader,frozen/"db/trivy.db",packages,hashes["db/trivy.db"],family=family)
            assert {r["source_package"] for r in db["coverage"] if review.RPM_BUCKETS[family].fullmatch(r["bucket"]) and review.RPM_BUCKETS[family].fullmatch(r["bucket"])[1]==release}==set(packages)
            index=rpm.package_index(target)
            by_key={(r["source_package"],r["advisory_id"]):r["raw_advisory"] for r in db["records"] if review.RPM_BUCKETS[family].fullmatch(r["bucket"])[1]==release}
            pairs=[]
            checks=[]
            for v in target.get("Vulnerabilities") or []:
                ident=review.identity(index,v["PkgName"],v["InstalledVersion"],family=family)
                assert ident
                adv=by_key[(ident[1],v["VulnerabilityID"])]
                fixed=v.get("FixedVersion") or ""
                candidates=[a.get("FixedVersion") for a in rpm.advisory_entries(adv,family,ident[3],ident[0])]
                if fixed:
                    # Trivy normalizes RPM epoch zero; compare using native EVR.
                    possible=[x for x in candidates if isinstance(x,str) and rpm.VERSION.fullmatch(x)]
                    assert possible,(family,v["VulnerabilityID"],adv)
                    checks.append((fixed,possible))
                    pairs.append((ident[0],fixed))
            assert pairs
            extra=[p for fixed,possible in checks for x in possible for p in ((fixed,x),(x,fixed))]
            ge=rpm.comparison(iid,pairs+extra+[("1:3.0.1-1.el9","3.0.99-1.el9")])
            assert all(any(ge(x,fixed) and ge(fixed,x) for x in possible) for fixed,possible in checks)
            assert all(not ge(a,b) for a,b in pairs) and ge("1:3.0.1-1.el9","3.0.99-1.el9")
            assert benchmark.snapshot_manifest(frozen)==hashes
            print("PASS real RPM direct DB contract:",family,release,native["package_identities"],"package identities;",len(pairs),"in-scope threshold matches")






if __name__ == "__main__":
    main()
