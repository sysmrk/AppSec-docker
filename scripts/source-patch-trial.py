"""Offline isolated Debian source patch trial and optional disposable build. No fix credit."""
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
import uuid

SCRIPTS = Path(__file__).resolve().parent
MAX_PATCH = 4 * 1024 * 1024
MAX_PATCHES = 16
HASH = re.compile(r"[a-f0-9]{64}")
PATCH_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}\.patch")
DSC_NAME = re.compile(r"[a-z0-9][A-Za-z0-9_.+~-]{0,254}\.dsc")


def load_patches(folder):
    manifest = folder / "patches.json"
    if manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size > 65536:
        raise ValueError("Invalid patch manifest")
    records = json.loads(manifest.read_text(encoding="utf-8"))
    if not isinstance(records,list) or not 1 <= len(records) <= MAX_PATCHES:
        raise ValueError("Invalid patch count")
    seen = set()
    result = []
    for row in records:
        if not isinstance(row,dict) or set(row) != {"file","sha256"}:
            raise ValueError("Invalid patch record")
        name, digest = row["file"], row["sha256"]
        if (not isinstance(name,str) or not PATCH_NAME.fullmatch(name) or name in seen
                or not isinstance(digest,str) or not HASH.fullmatch(digest)):
            raise ValueError("Invalid patch identity")
        seen.add(name)
        path = folder / name
        if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_PATCH:
            raise ValueError("Invalid patch file")
        with path.open("rb") as stream:
            raw = stream.read(MAX_PATCH+1)
        if len(raw)>MAX_PATCH or hashlib.sha256(raw).hexdigest()!=digest:
            raise ValueError("Patch SHA256 mismatch")
        result.append((name,digest,raw))
    return result


def command(args, cwd, timeout):
    # Ignore all inherited Git configuration and never invoke source scripts.
    env = {"PATH":"/usr/bin:/bin","HOME":"/tmp","LANG":"C.UTF-8",
           "GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null",
           "GIT_TERMINAL_PROMPT":"0","GIT_CONFIG_COUNT":"0"}
    return subprocess.run(args,cwd=cwd,env=env,stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL,timeout=timeout).returncode


def trial(dsc,keyring,fingerprint,source,version,patchdir,work,build=False,target_contract=None):
    """Run inside disposable sandbox only. Inputs are copied and reverified."""
    verify = runpy.run_path(str(SCRIPTS/"verify-source-bundle.py"))["verify"]
    if not DSC_NAME.fullmatch(dsc.name):
        raise ValueError("Invalid DSC filename")
    initial = verify(dsc,keyring,fingerprint,source,version)
    staged = work/"bundle"
    staged.mkdir()
    shutil.copyfile(dsc,staged/dsc.name)
    for name in initial["archives"]:
        shutil.copyfile(dsc.parent/name,staged/name)
    # Use private copies, not mutable host archive paths, for extraction.
    evidence = verify(staged/dsc.name,keyring,fingerprint,source,version)
    if evidence != initial:
        raise ValueError("Source bundle changed while staging")
    patches = load_patches(patchdir)
    target = work/"source"
    # Signature and checksums have already been verified on the private copies.
    if command(["dpkg-source","--no-check","--no-copy","-x",str(staged/dsc.name),str(target)],work,120):
        raise RuntimeError("Source extraction failed")
    results=[]
    for name,digest,raw in patches:
        p=work/name
        p.write_bytes(raw)
        base=["git","-c","core.hooksPath=/dev/null","apply","--whitespace=nowarn"]
        forward=command(base+["--check",str(p)],target,30)==0
        reverse=command(base+["--reverse","--check",str(p)],target,30)==0
        if forward and not reverse:
            status="applied_to_disposable_source" if command(base+[str(p)],target,30)==0 else "apply_failed"
        elif reverse and not forward:
            status="reverse_applies_review_required"
        else:
            status="ambiguous_or_not_applicable"
        results.append({"patch":name,"sha256":digest,"status":status})
        if status!="applied_to_disposable_source":
            break
    complete=len(results)==len(patches) and all(r["status"]=="applied_to_disposable_source" for r in results)
    result={"schema":"appsec.source-patch-trial/v1","status":"all_patches_applied" if complete else "review_required",
            "bundle":evidence,"patches":results,"unattempted_patches":len(patches)-len(results),
            "patch_origin_verified":False,"build_performed":False,"binary_provenance_verified":False,
            "verified_fix_count":None,"publication_authorized":False}
    if complete and build:
        build_code = runpy.run_path(str(SCRIPTS/"source-build-gate.py"))
        contract_code = runpy.run_path(str(SCRIPTS/"source-build-target.py"))
        contract = contract_code["load"](target_contract,source,version)
        result["build"] = build_code["build"](target,work,source,version,results,contract)
        result["build_performed"] = result["build"]["build_attempted"]
        result["status"] = "disposable_build_completed" if result["build"]["status"]=="built" else "build_review_required"
    return result


def mount(path,target):
    p=Path(path).resolve(strict=True)
    if "," in str(p) or "\n" in str(p):
        raise ValueError("Unsupported mount path")
    return ["--mount","type=bind,src="+str(p)+",dst="+target+",readonly"]


def launch(a):
    if not re.fullmatch(r"sha256:[a-f0-9]{64}",a.image or ""):
        raise ValueError("An independently trusted, preloaded image ID is required")
    dsc=Path(a.dsc)
    if not DSC_NAME.fullmatch(dsc.name):
        raise ValueError("Invalid DSC filename")
    if a.export_dir and not a.build:
        raise ValueError("--export-dir requires --build")
    if a.build and not a.target_contract:
        raise ValueError("--build requires --target-contract")
    contract_mount = mount(a.target_contract,"/target-contract.json") if a.build else []
    name="appsec-source-trial-"+uuid.uuid4().hex
    cmd=["docker","run","--rm","--pull=never","--name",name,
         "--network","none","--read-only","--cap-drop","ALL",
         "--security-opt","no-new-privileges:true","--user","65534:65534",
         "--pids-limit","192" if a.build else "96","--memory","4g" if a.build else "2g","--cpus","2",
         "--tmpfs","/work:rw,nosuid,nodev,"+("exec,size=6g" if a.build else "noexec,size=3g")+",mode=1777",
         "--tmpfs","/tmp:rw,nosuid,nodev,noexec,size=128m,mode=1777",
         *mount(dsc.parent,"/bundle"),*mount(a.keyring,"/keys.gpg"),
         *mount(a.patches,"/patches"),*mount(SCRIPTS,"/scripts"),*contract_mount,
         "--entrypoint","python3",a.image,"/scripts/source-patch-trial.py",
         "--inside","--dsc","/bundle/"+dsc.name,"--keyring","/keys.gpg",
         "--fingerprint",a.fingerprint,"--source",a.source,"--version",a.version,
         "--patches","/patches",*(["--build","--target-contract","/target-contract.json"] if a.build else []),
         *(["--emit-binaries"] if a.export_dir else [])]
    try:
        if a.export_dir:
            contract=runpy.run_path(str(SCRIPTS/"source-build-target.py"))["load"](a.target_contract,a.source,a.version)
            exporter=runpy.run_path(str(SCRIPTS/"source-binary-export.py"))
            result=exporter["launch"](cmd,contract,a.export_dir)
            print(json.dumps(result,indent=2))
            return 0
        return subprocess.run(cmd,timeout=1800 if a.build else 900,check=False).returncode
    finally:
        subprocess.run(["docker","rm","-f",name],timeout=15,check=False,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("dsc","keyring","fingerprint","source","version","patches"):
        p.add_argument("--"+arg,required=True)
    p.add_argument("--image",help="Trusted local Debian lab image immutable ID")
    p.add_argument("--build",action="store_true",help="Opt in to executing reviewed packaging code in disposable sandbox")
    p.add_argument("--target-contract",help="Required target image identity and installed binary set for --build")
    p.add_argument("--export-dir",help="New private host quarantine directory; requires --build")
    p.add_argument("--emit-binaries",action="store_true",help=argparse.SUPPRESS)
    p.add_argument("--inside",action="store_true",help=argparse.SUPPRESS)
    a=p.parse_args()
    if not a.inside:
        return launch(a)
    if os.getuid()!=65534:
        raise ValueError("Sandbox must run as unprivileged UID 65534")
    with tempfile.TemporaryDirectory(dir="/work") as tmp:
        result=trial(Path(a.dsc),Path(a.keyring),a.fingerprint,a.source,a.version,Path(a.patches),Path(tmp),build=a.build,target_contract=a.target_contract)
        if a.emit_binaries:
            if not a.build or result["status"]!="disposable_build_completed":
                return 2
            contract=runpy.run_path(str(SCRIPTS/"source-build-target.py"))["load"](a.target_contract,a.source,a.version)
            runpy.run_path(str(SCRIPTS/"source-binary-export.py"))["emit"](sys.stdout.buffer,result,contract,Path(tmp))
            return 0
        print(json.dumps(result,indent=2))
        return 0 if result["status"] in ("all_patches_applied","disposable_build_completed") else 2


if __name__=="__main__":
    sys.exit(main())
