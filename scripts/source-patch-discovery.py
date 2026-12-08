"""Discover exact CVE-named patches in a signed Debian reference source.

Filename association is a discovery lead, not semantic verification. Do not
infer patch prerequisites, run packaging code or suppress scanner findings.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import selectors
import subprocess
import sys
import tempfile
import time
import uuid

SCRIPTS=Path(__file__).resolve().parent
CVE=re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")
TOKEN=re.compile(r"(?<![A-Za-z0-9])CVE-[0-9]{4}-[0-9]{4,12}(?![A-Za-z0-9])")
NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}\.patch")
SHA=re.compile(r"[a-f0-9]{64}")
MAX_PATCHES=16
MAX_BYTES=4*1024*1024
MAX_WIRE=6*1024*1024


def requested(cves):
    if not 1<=len(cves)<=64 or len(set(cves))!=len(cves) or any(not CVE.fullmatch(c) for c in cves):
        raise ValueError("Explicit unique CVE IDs required")
    return set(cves)


def select(root,cves):
    wanted=requested(cves)
    directory=root/"debian/patches"
    if directory.resolve()!=directory or not directory.is_dir():
        raise ValueError("Unsupported reference patch directory")
    series=directory/"series"
    if series.is_symlink() or not series.is_file() or series.stat().st_size>1024*1024:
        raise ValueError("Missing or unsupported quilt series")
    rows=[]
    associations=[]
    seen=set()
    total=0
    for line in series.read_text(encoding="utf-8").splitlines():
        fields=line.split("#",1)[0].split()
        if not fields:
            continue
        name=fields[0]
        if name in seen:
            raise ValueError("Duplicate quilt series entry")
        seen.add(name)
        matches=sorted(set(TOKEN.findall(name))&wanted)
        if not matches:
            continue
        if not NAME.fullmatch(name) or fields[1:] not in ([],["-p1"]):
            raise ValueError("Selected patch path or strip options unsupported")
        path=directory/name
        if path.is_symlink() or not path.is_file() or not 0<path.stat().st_size<=MAX_BYTES:
            raise ValueError("Invalid selected patch")
        raw=path.read_bytes()
        total+=len(raw)
        if total>MAX_BYTES or len(rows)>=MAX_PATCHES:
            raise ValueError("Selected patch budget exceeded")
        rows.append({"file":name,"sha256":hashlib.sha256(raw).hexdigest(),
                     "bytes_base64":base64.b64encode(raw).decode("ascii")})
        associations.extend({"cve":cve,"patch":name} for cve in matches)
    missing=sorted(wanted-{r["cve"] for r in associations})
    return {"status":"candidate_patches_discovered" if not missing else "review_required",
            "requested_cves":sorted(wanted),"unmatched_cves":missing,
            "patches":rows,"associations":associations,
            "association_origin":"signed_reference_quilt_filename",
            "patch_dependency_closure_verified":False,"semantic_fix_verified":False,
            "verified_fix_count":None,"publication_authorized":False}


def collect(cmd,timeout=300):
    p=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=sys.stderr,bufsize=0)
    data=bytearray()
    deadline=time.monotonic()+timeout
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout,selectors.EVENT_READ)
            while True:
                remain=deadline-time.monotonic()
                if remain<=0 or not sel.select(remain):
                    raise TimeoutError("Patch discovery timed out")
                block=p.stdout.read(min(65536,MAX_WIRE+1-len(data)))
                if not block:
                    break
                data.extend(block)
                if len(data)>MAX_WIRE:
                    raise ValueError("Discovery output exceeded byte limit")
        if p.wait(timeout=max(0.01,deadline-time.monotonic())):
            raise ValueError("Reference inspector failed")
        return json.loads(data)
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
        p.stdout.close()


def materialize(result,output,cves):
    wanted=requested(cves)
    if (result.get("schema")!="appsec.source-patch-discovery/v1"
            or set(result.get("requested_cves",[]))!=wanted
            or result.get("semantic_fix_verified") is not False
            or result.get("publication_authorized") is not False
            or result.get("verified_fix_count") is not None):
        raise ValueError("Invalid discovery evidence")
    if result.get("status")!="candidate_patches_discovered" or result.get("unmatched_cves"):
        raise ValueError("No complete filename association: "+str(result.get("unmatched_cves"))[:512])
    records=result["patches"]
    if not isinstance(records,list) or not 1<=len(records)<=MAX_PATCHES:
        raise ValueError("Invalid selected patch count")
    decoded=[]
    total=0
    seen=set()
    for row in records:
        name=row["file"]
        if not NAME.fullmatch(name) or name in seen or not SHA.fullmatch(row["sha256"]):
            raise ValueError("Invalid returned patch identity")
        data=base64.b64decode(row["bytes_base64"],validate=True)
        total+=len(data)
        if not data or total>MAX_BYTES or hashlib.sha256(data).hexdigest()!=row["sha256"]:
            raise ValueError("Returned patch bytes fail digest or size check")
        seen.add(name)
        decoded.append((name,row["sha256"],data))
    # Derive associations again on the host from exact filenames. Never
    # trust arbitrary associations returned from the sandbox.
    expected=[{"cve":c,"patch":name} for name,_,_ in decoded
              for c in sorted(set(TOKEN.findall(name))&wanted)]
    if expected!=result["associations"] or {r["cve"] for r in expected}!=wanted or {r["patch"] for r in expected}!=seen:
        raise ValueError("Returned associations do not cover requested IDs")
    output=output.resolve()
    output.mkdir(mode=0o700,exist_ok=False)
    try:
        patches=output/"patches"
        patches.mkdir(mode=0o700)
        for name,digest,data in decoded:
            (patches/name).write_bytes(data)
        (patches/"patches.json").write_text(json.dumps([{"file":n,"sha256":h} for n,h,_ in decoded],indent=2))
        (output/"advisory-map.json").write_text(json.dumps({"schema":"appsec.source-advisory-map/v1",
                                                             "associations":expected},indent=2))
        receipt={**result,"patches":[{"file":n,"sha256":h} for n,h,_ in decoded],
                 "reverification_required":True,"build_authorized":False}
        (output/"discovery.json").write_text(json.dumps(receipt,indent=2))
        return receipt
    except BaseException:
        import shutil
        shutil.rmtree(output)
        raise


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ("image","source","version","reference-dsc","reference-keyring","reference-fingerprint","reference-version"):
        p.add_argument("--"+key,required=True)
    p.add_argument("--cve",action="append",required=True)
    p.add_argument("--output",type=Path)
    p.add_argument("--inside",action="store_true",help=argparse.SUPPRESS)
    a=p.parse_args()
    requested(a.cve)
    reference=runpy.run_path(str(SCRIPTS/"source-reference-patches.py"))
    if a.inside:
        if os.getuid()!=65534:
            raise ValueError("Unprivileged reference inspector required")
        with tempfile.TemporaryDirectory(dir="/work") as tmp:
            root,bundle=reference["extract_reference"](a,Path(tmp))
            result=select(root,a.cve)
            print(json.dumps({**result,"schema":"appsec.source-patch-discovery/v1",
                              "source":a.source,"original_source_version":a.version,
                              "reference_source_version":a.reference_version,
                              "reference_bundle":bundle},separators=(",",":")))
        return 0
    if a.output is None or a.output.exists() or not re.fullmatch(r"sha256:[a-f0-9]{64}",a.image):
        p.error("New output path and trusted local immutable inspector image required")
    trial=runpy.run_path(str(SCRIPTS/"source-patch-trial.py"))
    dsc=Path(a.reference_dsc)
    if not trial["DSC_NAME"].fullmatch(dsc.name):
        raise ValueError("Invalid reference DSC filename")
    mount=trial["mount"]
    name="appsec-patch-discovery-"+uuid.uuid4().hex
    cmd=["docker","run","--rm","--pull=never","--name",name,"--network","none",
         "--read-only","--user","65534:65534","--cap-drop","ALL",
         "--security-opt","no-new-privileges:true","--pids-limit","96","--memory","2g","--cpus","2",
         "--tmpfs","/work:rw,nosuid,nodev,noexec,size=3g,mode=1777",
         "--tmpfs","/tmp:rw,nosuid,nodev,noexec,size=128m,mode=1777",
         *mount(dsc.parent,"/bundle"),*mount(a.reference_keyring,"/keys.gpg"),*mount(SCRIPTS,"/scripts"),
         "--entrypoint","python3",a.image,"/scripts/source-patch-discovery.py","--inside",
         "--image",a.image,"--source",a.source,"--version",a.version,
         "--reference-dsc","/bundle/"+dsc.name,"--reference-keyring","/keys.gpg",
         "--reference-fingerprint",a.reference_fingerprint,"--reference-version",a.reference_version,
         *[v for c in a.cve for v in ("--cve",c)]]
    os.umask(0o077)
    try:
        result=collect(cmd)
        if any(result.get(k)!=v for k,v in (("source",a.source),("original_source_version",a.version),
                                            ("reference_source_version",a.reference_version))):
            raise ValueError("Reference discovery identity mismatch")
        if result.get("status")=="review_required":
            print(json.dumps({k:v for k,v in result.items() if k!="patches"},indent=2))
            return 2
        print(json.dumps(materialize(result,a.output,a.cve),indent=2))
        return 0
    finally:
        subprocess.run(["docker","rm","-f",name],timeout=15,check=False,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


if __name__=="__main__":
    sys.exit(main())
