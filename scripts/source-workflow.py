#!/usr/bin/env python3
"""End-to-end operator-invoked offline Debian source remediation lab.

No automatic source/patch discovery, publication, worker integration or fix credit.
Requires a dedicated lab VM, authenticated/reviewed inputs and trusted local tools.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile

SCRIPTS=Path(__file__).resolve().parent
sys.path.insert(0,str(SCRIPTS.parent/"runner"))
ID=re.compile(r"sha256:[a-f0-9]{64}")
TAG=re.compile(r"appsec-lab/source-candidate:[a-f0-9]{32}")
CANDIDATE_RECEIPT="candidate-receipt.json"
FINAL_SCAN_LABEL="candidate"


def verify_contract_inventory(contract,index):
    """Bind all source sibling identities to the verified initial inventory."""
    gate=runpy.run_path(str(SCRIPTS/"source-build-target.py"))
    required=gate["baseline_versions"](contract)
    observed=set()
    for name,entries in index.items():
        for binary,source,version,architecture in entries:
            if source!=contract["source"]:
                continue
            key=(name,architecture)
            if version!=contract["source_version"] or binary!=required.get(key):
                raise ValueError("Mismatched source or binary version")
            if key in observed:
                raise ValueError("Ambiguous installed binary identity")
            observed.add(key)
    if observed!=set(required):
        raise ValueError("Target contract differs from full installed source inventory")
    return len(observed)



def step(script,args,output,status,timeout):
    with output.open("x",encoding="utf-8") as f:
        proc=subprocess.run([sys.executable,str(SCRIPTS/script),*map(str,args)],
                            stdout=f,stderr=sys.stderr,timeout=timeout,check=False)
    if proc.returncode:
        raise RuntimeError(script+" exited "+str(proc.returncode))
    if not 0<output.stat().st_size<=4*1024*1024:
        raise ValueError("Invalid stage receipt size")
    result=json.loads(output.read_text(encoding="utf-8"))
    if (result.get("status")!=status or result.get("publication_authorized") is not False
            or result.get("verified_fix_count") is not None):
        raise ValueError("Unexpected stage receipt: "+script)
    return result


def frozen_copy(cache,frozen,benchmark):
    hashes=benchmark.snapshot_manifest(cache)
    for folder in ("db","java-db"):
        if (cache/folder).is_dir():
            shutil.copytree(cache/folder,frozen/folder)
    if benchmark.snapshot_manifest(frozen)!=hashes or benchmark.snapshot_manifest(cache)!=hashes:
        raise RuntimeError("Database changed during snapshot")
    return hashes


def readable_inspector_copy(quarantine,stage,contract):
    """Expose only the pinned binary bytes to UID 65534 in a private host tree."""
    exporter=runpy.run_path(str(SCRIPTS/"source-binary-export.py"))
    helper=runpy.run_path(str(SCRIPTS/"source-binary-inspect.py"))
    receipt=helper["read_json"](quarantine/"manifest.json")
    if receipt.get("target_contract")!=contract:
        raise ValueError("Quarantine target mismatch")
    rows=exporter["manifest"](receipt.get("build_report"),contract)
    if rows!=receipt.get("exported_binaries"):
        raise ValueError("Quarantine binary selection mismatch")
    stage.mkdir(mode=0o700)
    for row in rows:
        src=quarantine/row["file"]
        if helper["digest"](src,row["bytes"])!=row["sha256"]:
            raise ValueError("Quarantine digest mismatch")
        dst=stage/row["file"]
        shutil.copyfile(src,dst)
        if helper["digest"](dst,row["bytes"])!=row["sha256"]:
            raise ValueError("Staged inspector digest mismatch")
        dst.chmod(0o444)
    (stage/"manifest.json").write_text(json.dumps(receipt),encoding="utf-8")
    (stage/"manifest.json").chmod(0o444)
    stage.chmod(0o555)


def counts(scan):
    raw=scan["raw_report"]
    result={k:0 for k in ("CRITICAL","HIGH")}
    for target in raw.get("Results",[]):
        for v in target.get("Vulnerabilities") or []:
            severity=v.get("Severity")
            if severity not in result:
                raise ValueError("Unexpected finding severity")
            result[severity]+=1
    return {**result,"total":sum(result.values())}


def remove_candidate(receipt):
    # Only the unique tag created by the local candidate tool, never a base.
    from appsecctl import scan_evidence
    tag=receipt.get("candidate")
    image=receipt.get("candidate_image_id")
    if not isinstance(tag,str) or not TAG.fullmatch(tag) or not isinstance(image,str) or not ID.fullmatch(image):
        return False
    try:
        if scan_evidence.local_image_id(tag)!=image:
            return False
        return subprocess.run(["docker","image","rm",tag],timeout=30,check=False,
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
        return False


def workflow(a,output):
    from appsecctl import benchmark, direct_db_review as db_review, remediation_audit as audit
    from appsecctl import scan_evidence, severity_scope, fix_discovery
    from unittest.mock import patch
    helper=runpy.run_path(str(SCRIPTS/"source-binary-inspect.py"))
    gate=runpy.run_path(str(SCRIPTS/"source-build-target.py"))
    raw=helper["read_json"](a.target_contract,65536)
    contract=gate["validate"](raw,raw["source"],raw["source_version"])
    base=contract["target_image_id"]
    for iid in (base,a.builder_image,a.inspector_image,a.scanner):
        if not ID.fullmatch(iid) or scan_evidence.local_image_id(iid)!=iid:
            raise ValueError("Exact preloaded immutable images required")
    cache=a.db_cache.resolve(strict=True)
    reader=a.reader.resolve(strict=True)
    if not reader.is_file():
        raise ValueError("Trusted direct DB reader required")
    manifest={"schema":"appsec.source-lab-workflow/v1","status":"started","base_image_id":base,
              "scanner_image_id":a.scanner,"source":contract["source"],
              "source_version":contract["source_version"],"stages":{},
              "verified_fix_count":None,"publication_authorized":False}
    current="freeze_database"
    candidate=None
    with tempfile.TemporaryDirectory(prefix="appsec-source-workflow-") as tmp:
        work=Path(tmp)
        frozen=work/"frozen";frozen.mkdir()
        # Copy the contract and manifest into the private workspace. Read-only
        # bind mounts need mode bits accessible to the sandbox user.
        contract_path=work/"target.json"
        contract_path.write_text(json.dumps(contract),encoding="utf-8")
        contract_path.chmod(0o444)
        try:
            hashes=frozen_copy(cache,frozen,benchmark)
            manifest["database_files_sha256"]=hashes
            manifest["stages"][current]="completed"
            with patch.dict(os.environ,{"APPSEC_V5_NATIVE_TEST":"true","APPSEC_V4_FLEET_TEST":"true"}):
                current="initial_scan"
                before=benchmark.scan_one(base,base,a.scanner,frozen,hashes,output,"original",a.scan_timeout)
                native_before=db_review.verify_inventory(before["raw_report"])
                if not severity_scope.focused(before["raw_report"]):
                    raise ValueError("Initial scan is not HIGH/CRITICAL scoped")
                release,target=db_review.target(before["raw_report"])
                if release!=contract["release"] or before["raw_report"]["Metadata"]["OS"]["Family"]!=contract["distribution"]:
                    raise ValueError("Target contract OS differs from verified scan")
                manifest["required_installed_binary_count"]=verify_contract_inventory(contract,fix_discovery.package_index(target))
                manifest["initial_counts"]=counts(before)
                manifest["stages"][current]="completed"
                reference=None
                if a.reference_dsc:
                    current="signed_reference_patch_verification"
                    from appsecctl import source_advisory_evidence
                    mapping=helper["read_json"](a.advisory_map,65536)
                    cves={r["cve"] for r in mapping["associations"]}
                    names={r["package"] for r in contract["required_binaries"]}
                    versions={r["package"]:r.get("binary_version",contract["source_version"])
                              for r in contract["required_binaries"]}
                    observed=source_advisory_evidence.findings(before["raw_report"],names,versions,cves)
                    if not cves or {c for _,c in observed}!=cves:
                        raise ValueError("Requested CVEs are not all present in fresh scoped target findings")
                    reference=step("source-reference-patches.py",["--image",a.inspector_image,
                         "--source",contract["source"],"--version",contract["source_version"],
                         "--reference-dsc",a.reference_dsc,"--reference-keyring",a.reference_keyring,
                         "--reference-fingerprint",a.reference_fingerprint,"--reference-version",a.reference_version,
                         "--patches",a.patches,"--advisory-map",a.advisory_map],
                         output/"reference-patches.json","signed_reference_patch_bytes_match",360)
                    manifest["stages"][current]="completed"
                current="build_export"
                quarantine=output/"quarantine"
                exported=step("source-patch-trial.py",["--build","--export-dir",quarantine,
                     "--target-contract",contract_path,"--image",a.builder_image,
                     "--dsc",a.dsc,"--keyring",a.keyring,"--fingerprint",a.fingerprint,
                     "--source",contract["source"],"--version",contract["source_version"],
                     "--patches",a.patches],output/"build-export.json","transport_integrity_verified",1900)
                manifest["stages"][current]="completed"
                current="binary_inspection"
                staged=work/"inspect-input"
                readable_inspector_copy(quarantine,staged,contract)
                inspection=output/"inspection.json"
                step("source-binary-inspect.py",["--image",a.inspector_image,"--quarantine",staged,
                     "--baseline",a.baseline,"--target-contract",contract_path],inspection,
                     "preflight_no_checked_regression",700)
                manifest["stages"][current]="completed"
                current="dependency_preflight"
                deps=step("source-dependency-preflight.py",["--quarantine",staged,
                     "--inspection",inspection,"--target-contract",contract_path],
                     output/"dependencies.json","exact_upgrade_simulated",700)
                manifest["stages"][current]="completed"
                current="candidate_installation"
                candidate=step("source-candidate.py",["--allow-lab-install","--quarantine",staged,
                     "--inspection",inspection,"--target-contract",contract_path],
                     output/CANDIDATE_RECEIPT,"candidate_prepared",2400)
                if (candidate.get("base_image_id")!=base or
                        candidate.get("candidate_sha256")!=deps.get("candidate_sha256") or
                        not ID.fullmatch(candidate.get("candidate_image_id",""))):
                    raise ValueError("Candidate evidence binding mismatch")
                iid=candidate["candidate_image_id"]
                manifest["candidate_image_id"]=iid
                manifest["stages"][current]="completed"
                current="installed_elf_verification"
                from appsecctl import source_installed_elf
                payload=source_installed_elf.review(helper["read_json"](inspection),candidate,contract)
                benchmark.write_json(output/"installed-elf-review.json",payload)
                manifest["installed_elf_review"]={"status":payload["status"],
                    "baseline_files_verified":payload["baseline"]["files_verified"],
                    "candidate_files_verified":payload["candidate"]["files_verified"]}
                manifest["stages"][current]="completed"
                current="runtime"
                step("source-runtime-review.py",["--allow-lab-runtime","--candidate-receipt",output/CANDIDATE_RECEIPT,
                     "--probes",a.probes],output/"runtime.json","configured_probes_passed",4200)
                manifest["stages"][current]="completed"
                current="final_scan"
                after=benchmark.scan_one(iid,iid,a.scanner,frozen,hashes,output,FINAL_SCAN_LABEL,a.scan_timeout)
                native_after=db_review.verify_inventory(after["raw_report"])
                scan_evidence.validate_pair(before,after)
                if not severity_scope.focused(after["raw_report"]):
                    raise ValueError("Final scan is not HIGH/CRITICAL scoped")
                manifest["final_counts"]=counts(after)
                comparison=audit.analyze({"scans":[before,after]},benchmark=True)
                if comparison.get("comparison")!="benchmark_observed":
                    raise RuntimeError("Comparable scan evidence unavailable")
                comparison["frozen_db_content_verified"]=True
                comparison["scanner_image_id"]=a.scanner
                benchmark.write_json(output/"scan-comparison.json",comparison)
                manifest["introduced_occurrences"]=comparison["introduced"]
                manifest["stages"][current]="completed"
                current="direct_db_review"
                has_os_findings=any(t.get("Class")=="os-pkgs" and t.get("Vulnerabilities")
                                    for s in (before,after) for t in s["raw_report"]["Results"])
                if has_os_findings:
                    _,direct=db_review.review(before["raw_report"],after["raw_report"],
                                             reader,frozen/"db/trivy.db",hashes["db/trivy.db"])
                    direct["original_native_inventory_check"]=native_before
                    direct["candidate_native_inventory_check"]=native_after
                    benchmark.write_json(output/"direct-db-review.json",direct)
                    manifest["direct_db_threshold_crossing_occurrences"]=direct.get("db_fixed_original_occurrences")
                    manifest["stages"][current]="completed"
                else:
                    manifest["stages"][current]="not_applicable_no_scoped_os_findings"
                if reference is not None:
                    current="source_advisory_evidence"
                    from appsecctl import source_advisory_evidence
                    evidence=source_advisory_evidence.review(reference,exported,candidate,
                        helper["read_json"](inspection),payload,before["raw_report"],after["raw_report"],contract)
                    benchmark.write_json(output/"source-advisory-evidence.json",evidence)
                    manifest["source_advisory_evidence"]={"status":evidence["status"],
                        "mapped_remaining_occurrences":evidence["mapped_remaining_occurrences"]}
                    manifest["stages"][current]="completed"
                if benchmark.snapshot_manifest(frozen)!=hashes:
                    raise RuntimeError("Frozen database bytes changed")
            manifest["status"]="lab_evidence_complete"
            manifest["candidate_local_tag"]=candidate["candidate"]
            manifest["source_patch_origin_independently_verified"]=False
            manifest["full_application_compatibility_proven"]=False
        except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as exc:
            manifest["status"]="review_required"
            manifest["failed_stage"]=current
            manifest["reason"]=str(exc)[:512]
            print("Source workflow failed at "+current+": "+str(exc)[:512],file=sys.stderr)
            manifest["stages"][current]="failed"
            if candidate is not None:
                manifest["failed_candidate_tag_removed"]=remove_candidate(candidate)
        finally:
            # The inspector input directory is intentionally read-only.
            if (work/"inspect-input").is_dir():
                (work/"inspect-input").chmod(0o700)
    return manifest


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ("dsc","keyring","patches","baseline","target-contract","probes","db-cache","reader","output"):
        p.add_argument("--"+key,required=True,type=Path)
    for key in ("fingerprint","builder-image","inspector-image","scanner"):
        p.add_argument("--"+key,required=True)
    for key in ("reference-dsc","reference-keyring","advisory-map"):
        p.add_argument("--"+key,type=Path)
    for key in ("reference-fingerprint","reference-version"):
        p.add_argument("--"+key)
    p.add_argument("--scan-timeout",type=int,default=900)
    p.add_argument("--allow-lab-workflow",action="store_true",required=True)
    a=p.parse_args()
    reference_args=(a.reference_dsc,a.reference_keyring,a.advisory_map,a.reference_fingerprint,a.reference_version)
    if any(reference_args) and not all(reference_args):
        p.error("All five reference evidence arguments are required together")
    if not 1<=a.scan_timeout<=1800:
        p.error("Scan timeout must be 1–1800 seconds")
    os.umask(0o077)
    output=a.output.resolve()
    output.mkdir(mode=0o700,exist_ok=False)
    result=workflow(a,output)
    with (output/"workflow-summary.json").open("x",encoding="utf-8") as f:
        json.dump(result,f,indent=2)
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="lab_evidence_complete" else 2


if __name__=="__main__":
    sys.exit(main())
