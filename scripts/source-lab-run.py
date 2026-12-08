#!/usr/bin/env python3
"""One-command, explicitly approved Debian source remediation on a dedicated lab host.

Orchestrates acquisition, candidate discovery and the existing offline workflow.
Never publishes, modifies a stored pipeline, or credits a semantic CVE fix.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace

SCRIPTS=Path(__file__).resolve().parent
sys.path.insert(0,str(SCRIPTS.parent/"runner"))
ID=re.compile(r"sha256:[a-f0-9]{64}")
CVE=re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")


def json_hash(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def choose(a,helper,gate):
    if a.worklist:
        data=helper["read_json"](a.worklist,16*1024*1024)
        if (data.get("schema")!="appsec.source-worklist/v1" or data.get("status")!="observed"
                or data.get("execution_authorized") is not False
                or data.get("publication_authorized") is not False):
            raise ValueError("Expected read-only observed worker worklist")
        rows=[r for r in data["entries"] if r["source"]==a.source]
        if len(rows)!=1 or rows[0]["status"]!="awaiting_reviewed_lab_inputs":
            raise ValueError("Source has no unique available contract")
        row=rows[0]
        c=row["contract"]
        if c["target_image_id"]!=data["target_image_id"] or json_hash(c)!=row["contract_sha256"]:
            raise ValueError("Worklist contract digest or image identity mismatch")
        cves=row["advisories"]
        if set(cves)!={r["cve"] for r in row["findings"]}:
            raise ValueError("Worklist advisory coverage mismatch")
    else:
        c=helper["read_json"](a.target_contract,65536)
        cves=a.cve
    if not isinstance(cves,list) or not 1<=len(cves)<=64 or len(set(cves))!=len(cves) or any(not isinstance(v,str) or not CVE.fullmatch(v) for v in cves):
        raise ValueError("Explicit unique bounded CVE list required")
    return gate["validate"](c,c["source"],c["source_version"]),sorted(cves)


def copy_regular(src,dst,limit):
    if not stat.S_ISREG(src.lstat().st_mode) or not 0<src.stat().st_size<=limit:
        raise ValueError("Invalid staged input file")
    with src.open("rb") as i,dst.open("xb") as o:
        total=0
        for b in iter(lambda:i.read(1024*1024),b""):
            total+=len(b)
            if total>limit:
                raise ValueError("Staged input exceeds byte limit")
            o.write(b)
    dst.chmod(0o444)


def stage_bundle(dsc,key,fingerprint,source,version,folder):
    verify=runpy.run_path(str(SCRIPTS/"verify-source-bundle.py"))["verify"]
    trial=runpy.run_path(str(SCRIPTS/"source-patch-trial.py"))
    if not trial["DSC_NAME"].fullmatch(dsc.name):
        raise ValueError("Invalid source DSC filename")
    evidence=verify(dsc,key,fingerprint,source,version)
    folder.mkdir(mode=0o755)
    copy_regular(dsc,folder/dsc.name,1024*1024)
    for name in evidence["archives"]:
        copy_regular(dsc.parent/name,folder/name,512*1024*1024)
    # Keep the trusted key separate from the bundle directory.
    staged_key=folder.parent/(folder.name+"-keyring.gpg")
    copy_regular(key,staged_key,16*1024*1024)
    staged_dsc=folder/dsc.name
    if verify(staged_dsc,staged_key,fingerprint,source,version)!=evidence:
        raise ValueError("Source bundle changed during staging")
    folder.chmod(0o555)
    return staged_dsc,staged_key


def stage_baseline(baseline,dest,contract,helper,gate):
    data=helper["read_json"](baseline/"baseline.json")
    if data["target_contract"]!=contract:
        raise ValueError("Baseline target mismatch")
    pins=gate["baseline_versions"](contract)
    rows=data["binaries"]
    if not isinstance(rows,list) or len(rows)!=len(pins):
        raise ValueError("Incomplete baseline manifest")
    dest.mkdir(mode=0o755)
    seen=set()
    total=0
    for row in rows:
        key=(row["package"],row["architecture"])
        name=row["file"]
        if key in seen or pins.get(key)!=row["version"] or not helper["FILE"].fullmatch(name):
            raise ValueError("Baseline identity mismatch")
        seen.add(key)
        src=baseline/name
        if helper["digest"](src)!=row["sha256"]:
            raise ValueError("Baseline digest mismatch")
        total+=src.stat().st_size
        if total>1024*1024*1024:
            raise ValueError("Baseline size limit exceeded")
        copy_regular(src,dest/name,512*1024*1024)
        if helper["digest"](dest/name)!=row["sha256"]:
            raise ValueError("Baseline changed during staging")
    if seen!=set(pins):
        raise ValueError("Baseline package coverage mismatch")
    (dest/"baseline.json").write_text(json.dumps(data),encoding="utf-8")
    (dest/"baseline.json").chmod(0o444)
    dest.chmod(0o555)


def stage_patches(discovery,dest,cves,helper):
    receipt=helper["read_json"](discovery/"discovery.json")
    if (receipt.get("schema")!="appsec.source-patch-discovery/v1" or
            receipt.get("status")!="candidate_patches_discovered" or
            set(receipt["requested_cves"])!=set(cves) or receipt["unmatched_cves"] or
            receipt.get("build_authorized") is not False):
        raise ValueError("Patch discovery receipt mismatch")
    trial=runpy.run_path(str(SCRIPTS/"source-patch-trial.py"))
    patches=trial["load_patches"](discovery/"patches")
    if [{"file":n,"sha256":h} for n,h,_ in patches]!=receipt["patches"]:
        raise ValueError("Discovery patch digest mismatch")
    mapping=helper["read_json"](discovery/"advisory-map.json",65536)
    if mapping.get("associations")!=receipt["associations"]:
        raise ValueError("Discovery advisory mapping changed")
    dest.mkdir(mode=0o755)
    for name,_,raw in patches:
        (dest/name).write_bytes(raw)
        (dest/name).chmod(0o444)
    (dest/"patches.json").write_text(json.dumps(receipt["patches"]))
    (dest/"patches.json").chmod(0o444)
    dest.chmod(0o555)
    map_path=dest.parent/"advisory-map.json"
    map_path.write_text(json.dumps(mapping))
    map_path.chmod(0o444)
    return map_path


def run(a,output):
    from appsecctl import scan_evidence
    helper=runpy.run_path(str(SCRIPTS/"source-binary-inspect.py"))
    gate=runpy.run_path(str(SCRIPTS/"source-build-target.py"))
    workflow=runpy.run_path(str(SCRIPTS/"source-workflow.py"))
    report={"schema":"appsec.source-lab-run/v1","status":"review_required","stages":{},
            "verified_fix_count":None,"publication_authorized":False}
    current="validate_inputs"
    try:
        contract,cves=choose(a,helper,gate)
        for image in (contract["target_image_id"],a.builder_image or a.builder_base,a.inspector_image,a.scanner):
            if not ID.fullmatch(image) or scan_evidence.local_image_id(image)!=image:
                raise ValueError("Exact local immutable tool and target images required")
        from appsecctl import source_reference_selection as selection
        ref_suite=a.reference_suite or selection.SUITES[contract["release"]]
        if a.reference_version=="auto":
            worklist=helper["read_json"](a.worklist,16*1024*1024)
            if worklist.get("planning_origin")!="historical_report_live_native_inventory_recheck":
                raise ValueError("Auto reference requires source-worklist --replan output")
            entry=next(r for r in worklist["entries"] if r["source"]==contract["source"])
            chosen=selection.select(entry,a.allow_newer_reference)
            a.reference_version=chosen["reference_version"]
            ref_suite=chosen["reference_suite"]
            report["reference_selection"]=chosen
        if ref_suite!=selection.SUITES[contract["release"]] and not a.allow_newer_reference:
            raise ValueError("Newer source reference requires explicit --allow-newer-reference")
        report.update(target_contract=contract,requested_cves=cves,reference_version=a.reference_version,
                      reference_suite=ref_suite,cross_release_binary_installation_authorized=False)
        report["stages"][current]="completed"
        current="acquisition"
        contract_path=output/"target-contract.json"
        contract_path.write_text(json.dumps(contract),encoding="utf-8")
        if a.prepared_original_dsc:
            old,ref,baseline=a.prepared_original_dsc,a.prepared_reference_dsc,a.prepared_baseline
            report["stages"][current]="operator_prepared_inputs"
            report["apt_authenticated_acquisition"]=False
        else:
            acquire=runpy.run_path(str(SCRIPTS/"source-acquire.py"))
            acquisition=acquire["prepare"](SimpleNamespace(
                target_contract=contract_path,acquisition_image=a.acquisition_image,
                reference_version=a.reference_version,reference_suite=ref_suite,original_keyring=a.original_keyring,
                reference_keyring=a.reference_keyring,original_fingerprint=a.original_fingerprint,
                reference_fingerprint=a.reference_fingerprint,mirror=a.mirror,output=output/"acquired"))
            report["stages"][current]="completed"
            report["apt_authenticated_acquisition"]=acquisition["apt_authenticated_acquisition"]
            old=output/"acquired"/"original"/acquisition["original"]["dsc"]
            ref=output/"acquired"/"reference"/acquisition["reference"]["dsc"]
            baseline=output/"acquired"/"baseline"
        with tempfile.TemporaryDirectory(prefix="appsec-source-run-") as tmp:
            root=Path(tmp)
            readonly=[]
            try:
                current="stage_signed_inputs"
                old,key=stage_bundle(old,a.original_keyring,a.original_fingerprint,contract["source"],contract["source_version"],root/"original")
                readonly.append(root/"original")
                ref,refkey=stage_bundle(ref,a.reference_keyring,a.reference_fingerprint,contract["source"],a.reference_version,root/"reference")
                readonly.append(root/"reference")
                stage_baseline(baseline,root/"baseline",contract,helper,gate)
                readonly.append(root/"baseline")
                report["stages"][current]="completed"
                current="patch_discovery"
                discovered=workflow["step"]("source-patch-discovery.py",["--image",a.inspector_image,
                    "--source",contract["source"],"--version",contract["source_version"],
                    "--reference-dsc",ref,"--reference-keyring",refkey,
                    "--reference-fingerprint",a.reference_fingerprint,"--reference-version",a.reference_version,
                    *[v for c in cves for v in ("--cve",c)],"--output",output/"discovery"],
                    output/"discovery-receipt.json","candidate_patches_discovered",360)
                mapping=stage_patches(output/"discovery",root/"patches",cves,helper)
                readonly.append(root/"patches")
                report["stages"][current]="completed"
                builder=a.builder_image
                if a.builder_base:
                    current="builder_preparation"
                    builder_receipt=workflow["step"]("source-builder-prepare.py",["--allow-lab-builder",
                        "--base-image",a.builder_base,"--target-contract",contract_path,
                        "--dsc",old,"--keyring",key,"--fingerprint",a.original_fingerprint,
                        *[v for m in a.builder_mirror for v in ("--mirror",m)]],
                        output/"builder-preparation.json","builder_prepared",2400)
                    builder=builder_receipt["builder_image_id"]
                    if (builder_receipt["target_contract"]!=contract
                            or builder_receipt["base_image_id"]!=a.builder_base
                            or not ID.fullmatch(builder)
                            or scan_evidence.local_image_id(builder)!=builder
                            or builder_receipt["offline_build_dependency_check"] is not True):
                        raise ValueError("Prepared builder identity mismatch")
                    report["builder_image_id"]=builder
                    report["builder_tag"]=builder_receipt["builder_tag"]
                    report["stages"][current]="completed"
                current="source_workflow"
                dest=output/"workflow"
                dest.mkdir(mode=0o700)
                result=workflow["workflow"](SimpleNamespace(
                    target_contract=contract_path,builder_image=builder,inspector_image=a.inspector_image,
                    scanner=a.scanner,db_cache=a.db_cache,reader=a.reader,scan_timeout=a.scan_timeout,
                    dsc=old,keyring=key,fingerprint=a.original_fingerprint,patches=root/"patches",
                    reference_dsc=ref,reference_keyring=refkey,reference_fingerprint=a.reference_fingerprint,
                    reference_version=a.reference_version,advisory_map=mapping,baseline=root/"baseline",probes=a.probes),dest)
                (dest/"workflow-summary.json").write_text(json.dumps(result,indent=2))
                report["workflow_status"]=result["status"]
                if result["status"]!="lab_evidence_complete":
                    raise RuntimeError("Source workflow: "+str(result.get("failed_stage","unknown"))+": "+str(result.get("reason","")))
                if result.get("verified_fix_count") is not None or result.get("publication_authorized") is not False:
                    raise ValueError("Unexpected workflow authority")
                report["stages"][current]="completed"
                report.update(status="lab_evidence_complete",candidate_image_id=result["candidate_image_id"],
                              initial_counts=result["initial_counts"],final_counts=result["final_counts"])
            finally:
                for p in (root/"original",root/"reference",root/"baseline",root/"patches"):
                    if p.is_dir():
                        p.chmod(0o700)
    except (OSError,ValueError,KeyError,TypeError,RuntimeError,subprocess.SubprocessError) as exc:
        report.update(status="review_required",failed_stage=current,reason=str(exc)[:512])
        report["stages"][current]="failed"
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    target=p.add_mutually_exclusive_group(required=True)
    target.add_argument("--worklist",type=Path)
    target.add_argument("--target-contract",type=Path)
    p.add_argument("--source")
    p.add_argument("--cve",action="append")
    for key in ("original-keyring","reference-keyring","probes","db-cache","reader","output"):
        p.add_argument("--"+key,type=Path,required=True)
    for key in ("reference-version","original-fingerprint","reference-fingerprint","inspector-image","scanner"):
        p.add_argument("--"+key,required=True)
    builder=p.add_mutually_exclusive_group(required=True)
    builder.add_argument("--builder-image")
    builder.add_argument("--builder-base")
    p.add_argument("--builder-mirror",action="append")
    p.add_argument("--reference-suite",choices=("bookworm","trixie","forky"))
    p.add_argument("--allow-newer-reference",action="store_true",help="Permit newer source-only patch reference, never binary installation")
    p.add_argument("--acquisition-image")
    p.add_argument("--mirror",action="append")
    for key in ("prepared-original-dsc","prepared-reference-dsc","prepared-baseline"):
        p.add_argument("--"+key,type=Path)
    p.add_argument("--scan-timeout",type=int,default=900)
    p.add_argument("--allow-lab-run",action="store_true",required=True)
    a=p.parse_args()
    if a.worklist and (not a.source or a.cve) or a.target_contract and (a.source or not a.cve):
        p.error("Use --worklist with --source, or --target-contract with repeated --cve")
    prepared=(a.prepared_original_dsc,a.prepared_reference_dsc,a.prepared_baseline)
    if any(prepared):
        if not all(prepared) or a.acquisition_image or a.mirror:
            p.error("Use all three prepared inputs without acquisition options")
    elif not a.acquisition_image or not a.mirror or not ID.fullmatch(a.acquisition_image):
        p.error("Trusted immutable acquisition image and ordered mirrors required")
    if a.reference_version=="auto" and (not a.worklist or any(prepared) or a.reference_suite):
        p.error("Auto reference requires replanned worklist and mirror acquisition; no explicit reference suite")
    if bool(a.builder_base)!=bool(a.builder_mirror):
        p.error("Automatic builder preparation requires --builder-base and ordered --builder-mirror options")
    if not 1<=a.scan_timeout<=1800:
        p.error("Scan timeout must be 1–1800 seconds")
    os.umask(0o077)
    output=a.output.resolve()
    output.mkdir(mode=0o700,exist_ok=False)
    report=run(a,output)
    (output/"run-summary.json").write_text(json.dumps(report,indent=2))
    print(json.dumps(report,indent=2))
    return 0 if report["status"]=="lab_evidence_complete" else 2


if __name__=="__main__":
    sys.exit(main())
