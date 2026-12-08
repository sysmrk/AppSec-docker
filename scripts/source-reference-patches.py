"""Verify exact patch bytes against a separately signed Debian source reference.

The advisory association is explicitly operator supplied. Signature and patch
equality are evidence, not semantic CVE proof or archive-suite membership.
"""
import argparse
import hashlib
import json
from pathlib import Path
import os
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import uuid

SCRIPTS=Path(__file__).resolve().parent
CVE=re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")
NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}\.patch")
SHA=re.compile(r"[a-f0-9]{64}")


def mapping(raw,patches):
    if not isinstance(raw,dict) or set(raw)!={"schema","associations"} or raw["schema"]!="appsec.source-advisory-map/v1":
        raise ValueError("Invalid advisory mapping")
    rows=raw["associations"]
    if not isinstance(rows,list) or not 1<=len(rows)<=64:
        raise ValueError("Invalid association count")
    names={p[0] for p in patches}
    seen=set()
    for row in rows:
        if (not isinstance(row,dict) or set(row)!={"cve","patch"} or
                not isinstance(row["cve"],str) or not CVE.fullmatch(row["cve"]) or
                not isinstance(row["patch"],str) or not NAME.fullmatch(row["patch"]) or
                row["patch"] not in names):
            raise ValueError("Invalid explicit advisory association")
        key=(row["cve"],row["patch"])
        if key in seen:
            raise ValueError("Duplicate advisory association")
        seen.add(key)
    if {p for _,p in seen}!=names:
        raise ValueError("Every applied patch needs an explicit association")
    return rows


def series_names(root):
    series=root/"debian/patches/series"
    if series.is_symlink() or not series.is_file() or series.stat().st_size>1024*1024:
        raise ValueError("Missing or unsupported reference quilt series")
    return {line.split()[0] for line in series.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")}


def extract_reference(a,work):
    trial=runpy.run_path(str(SCRIPTS/"source-patch-trial.py"))
    verify_bundle=runpy.run_path(str(SCRIPTS/"verify-source-bundle.py"))["verify"]
    if not trial["DSC_NAME"].fullmatch(Path(a.reference_dsc).name):
        raise ValueError("Invalid reference DSC filename")
    if subprocess.run(["dpkg","--compare-versions",a.version,"lt",a.reference_version],timeout=10).returncode:
        raise ValueError("Reference source must be newer")
    dsc=Path(a.reference_dsc)
    key=Path(a.reference_keyring)
    first=verify_bundle(dsc,key,a.reference_fingerprint,a.source,a.reference_version)
    stage=work/"bundle";stage.mkdir()
    shutil.copyfile(dsc,stage/dsc.name)
    for name in first["archives"]:
        shutil.copyfile(dsc.parent/name,stage/name)
    if verify_bundle(stage/dsc.name,key,a.reference_fingerprint,a.source,a.reference_version)!=first:
        raise ValueError("Reference bundle changed during staging")
    root=work/"reference"
    if trial["command"](["dpkg-source","--no-check","--no-copy","-x",str(stage/dsc.name),str(root)],work,120):
        raise ValueError("Reference source extraction failed")
    return root,first


def verify(a,work):
    trial=runpy.run_path(str(SCRIPTS/"source-patch-trial.py"))
    helper=runpy.run_path(str(SCRIPTS/"source-binary-inspect.py"))
    patches=trial["load_patches"](Path(a.patches))
    associations=mapping(helper["read_json"](Path(a.advisory_map),65536),patches)
    root,first=extract_reference(a,work)
    series=series_names(root)
    directory=root/"debian/patches"
    if directory.resolve()!=directory or not directory.is_dir():
        raise ValueError("Unsupported reference patch directory")
    matches=[]
    for name,digest,raw in patches:
        path=directory/name
        if name not in series or path.is_symlink() or not path.is_file() or path.stat().st_size!=len(raw):
            raise ValueError("Patch not in signed reference quilt series: "+name)
        if path.read_bytes()!=raw or hashlib.sha256(raw).hexdigest()!=digest:
            raise ValueError("Reference patch bytes differ: "+name)
        matches.append({"file":name,"sha256":digest})
    return {"schema":"appsec.source-reference-patches/v1","status":"signed_reference_patch_bytes_match",
            "source":a.source,"original_source_version":a.version,"reference_source_version":a.reference_version,
            "reference_bundle":first,"patches":matches,"associations":associations,
            "association_origin":"operator_supplied_not_independently_verified",
            "archive_suite_membership_verified":False,"semantic_fix_verified":False,
            "verified_fix_count":None,"publication_authorized":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ("image","source","version","reference-dsc","reference-keyring","reference-fingerprint","reference-version","patches","advisory-map"):
        p.add_argument("--"+key,required=True)
    p.add_argument("--inside",action="store_true",help=argparse.SUPPRESS)
    a=p.parse_args()
    if a.inside:
        if os.getuid()!=65534:
            raise ValueError("Unprivileged reference inspector required")
        with tempfile.TemporaryDirectory(dir="/work") as tmp:
            print(json.dumps(verify(a,Path(tmp)),indent=2))
        return 0
    if not re.fullmatch(r"sha256:[a-f0-9]{64}",a.image):
        raise ValueError("Exact trusted inspector image required")
    trial=runpy.run_path(str(SCRIPTS/"source-patch-trial.py"))
    mount=trial["mount"]
    dsc=Path(a.reference_dsc)
    if not trial["DSC_NAME"].fullmatch(dsc.name):
        raise ValueError("Invalid DSC name")
    name="appsec-reference-patches-"+uuid.uuid4().hex
    cmd=["docker","run","--rm","--pull=never","--name",name,"--network","none",
         "--read-only","--user","65534:65534","--cap-drop","ALL",
         "--security-opt","no-new-privileges:true","--pids-limit","96","--memory","2g","--cpus","2",
         "--tmpfs","/work:rw,nosuid,nodev,noexec,size=3g,mode=1777",
         "--tmpfs","/tmp:rw,nosuid,nodev,noexec,size=128m,mode=1777",
         *mount(dsc.parent,"/bundle"),*mount(a.reference_keyring,"/keys.gpg"),
         *mount(a.patches,"/patches"),*mount(a.advisory_map,"/advisory-map.json"),*mount(SCRIPTS,"/scripts"),
         "--entrypoint","python3",a.image,"/scripts/source-reference-patches.py","--inside",
         "--image",a.image,"--source",a.source,"--version",a.version,
         "--reference-dsc","/bundle/"+dsc.name,"--reference-keyring","/keys.gpg",
         "--reference-fingerprint",a.reference_fingerprint,"--reference-version",a.reference_version,
         "--patches","/patches","--advisory-map","/advisory-map.json"]
    try:
        return subprocess.run(cmd,timeout=300).returncode
    finally:
        subprocess.run(["docker","rm","-f",name],timeout=15,check=False,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


if __name__=="__main__":
    sys.exit(main())
