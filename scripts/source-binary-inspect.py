"""Independent read-only Debian binary metadata inspection and ELF ABI preflight.

Run only inside a dedicated unprivileged offline inspector container.
Does not execute candidate binaries or maintainer scripts.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import tempfile
import uuid

SCRIPTS=Path(__file__).resolve().parent
MAX_FILE=512*1024*1024
MAX_HEADER=2*1024*1024
MAX_ELF=2048
MAX_WALK=50000
FILE=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~%-]{0,239}\.deb")
SHA=re.compile(r"[a-f0-9]{64}")


def read_json(path,limit=MAX_HEADER):
    if not stat.S_ISREG(path.lstat().st_mode) or not 0<path.stat().st_size<=limit:
        raise ValueError("Invalid JSON input")
    with path.open("rb") as f:
        raw=f.read(limit+1)
    if len(raw)>limit:
        raise ValueError("JSON exceeds limit")
    return json.loads(raw)


def digest(path,size=None):
    if not stat.S_ISREG(path.lstat().st_mode) or not 0<path.stat().st_size<=MAX_FILE:
        raise ValueError("Invalid package archive")
    if size is not None and path.stat().st_size!=size:
        raise ValueError("Archive size mismatch")
    h=hashlib.sha256()
    count=0
    with path.open("rb") as stream:
        for block in iter(lambda:stream.read(1024*1024),b""):
            count+=len(block)
            if count>MAX_FILE or (size is not None and count>size):
                raise ValueError("Archive size changed")
            h.update(block)
    if size is not None and count!=size:
        raise ValueError("Archive size changed")
    return h.hexdigest()


def run(args,timeout=30):
    env={"PATH":"/usr/bin:/bin","HOME":"/tmp","LANG":"C","LC_ALL":"C"}
    # The inspector runs in a constrained container. No candidate execution.
    p=subprocess.run(args,env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                     timeout=timeout,check=True)
    if len(p.stdout)>16*1024*1024:
        raise ValueError("Inspector output limit exceeded")
    return p.stdout.decode("utf-8",errors="strict")


def elf_info(path):
    header=run(["readelf","-hW",str(path)])
    dynamic=run(["readelf","-dW",str(path)])
    symbols=run(["readelf","--dyn-syms","--wide",str(path)])
    def field(key):
        m=re.search(r"^\s*"+re.escape(key)+r":\s*(.+)$",header,re.M)
        if not m:
            raise ValueError("Missing ELF header field")
        return m.group(1).strip()
    sonames=re.findall(r"\(SONAME\).*?\[([^\]]+)\]",dynamic)
    needed=re.findall(r"\(NEEDED\).*?\[([^\]]+)\]",dynamic)
    exported=set()
    for line in symbols.splitlines():
        parts=line.split()
        if len(parts)>=8 and re.fullmatch(r"\d+:",parts[0]):
            _,_,_,typ,bind,vis,ndx,name=parts[:8]
            if bind in ("GLOBAL","WEAK","UNIQUE") and vis in ("DEFAULT","PROTECTED") and ndx!="UND" and name:
                exported.add(name)
    if len(sonames)>1:
        raise ValueError("Multiple SONAMEs")
    return {"class":field("Class"),"data":field("Data"),"machine":field("Machine"),
            "type":field("Type").split()[0],"soname":sonames[0] if sonames else None,
            "needed":sorted(set(needed)),"exports":sorted(exported)}


def inventory(root):
    result={}
    count=0
    for directory,dirs,files in os.walk(root,followlinks=False):
        count+=len(dirs)+len(files)
        if count>MAX_WALK:
            raise ValueError("Package path limit exceeded")
        for name in files:
            path=Path(directory)/name
            if not stat.S_ISREG(path.lstat().st_mode):
                continue
            with path.open("rb") as f:
                if f.read(4)!=b"\x7fELF":
                    continue
            if len(result)>=MAX_ELF:
                raise ValueError("ELF file count limit exceeded")
            result[path.relative_to(root).as_posix()]=elf_info(path)
    return result


def compare(before,after):
    issues=[]
    for name,old in sorted(before.items()):
        new=after.get(name)
        if new is None:
            issues.append({"path":name,"reason":"elf_path_removed"})
            continue
        for key in ("class","data","machine","type","soname"):
            if old[key]!=new[key]:
                issues.append({"path":name,"reason":key+"_changed"})
        missing=sorted(set(old["exports"])-set(new["exports"]))
        if missing:
            issues.append({"path":name,"reason":"exported_symbols_removed","count":len(missing),"examples":missing[:20]})
        added=sorted(set(new["needed"])-set(old["needed"]))
        if added:
            issues.append({"path":name,"reason":"new_needed_libraries","libraries":added[:32]})
    return {"status":"review_required" if issues else "no_checked_elf_regression",
            "before_elf_count":len(before),"after_elf_count":len(after),"issues":issues,
            "added_elf_paths":sorted(set(after)-set(before))[:128],
            "abi_compatibility_proven":False,"runtime_compatibility_proven":False}


def inspect(quarantine,baseline,contract,work):
    tools=runpy.run_path(str(SCRIPTS/"source-build-gate.py"))
    export=runpy.run_path(str(SCRIPTS/"source-binary-export.py"))
    gate=runpy.run_path(str(SCRIPTS/"source-build-target.py"))
    architecture=run(["dpkg","--print-architecture"]).strip()
    gate["match_builder"](contract,gate["os_identity"](),architecture)
    receipt=read_json(quarantine/"manifest.json")
    if receipt.get("schema")!="appsec.source-binary-quarantine/v1" or receipt.get("target_contract")!=contract:
        raise ValueError("Quarantine target mismatch")
    selected=export["manifest"](receipt.get("build_report"),contract)
    if receipt.get("exported_binaries")!=selected:
        raise ValueError("Quarantine manifest mismatch")
    base=read_json(baseline/"baseline.json")
    if (not isinstance(base,dict) or base.get("target_contract")!=contract
            or not isinstance(base.get("binaries"),list)):
        raise ValueError("Baseline contract mismatch")
    original={}
    for row in base["binaries"]:
        key=(row["package"],row["architecture"])
        if key in original or not FILE.fullmatch(row["file"]) or not SHA.fullmatch(row["sha256"]):
            raise ValueError("Invalid baseline identity")
        original[key]=row
    if set(original)!={(r["package"],r["architecture"]) for r in contract["required_binaries"]}:
        raise ValueError("Baseline must contain exact required binary set")
    results=[]
    for i,row in enumerate(selected):
        key=(row["package"],row["architecture"])
        old=original[key]
        oldpath=baseline/old["file"]
        newpath=quarantine/row["file"]
        if digest(oldpath)!=old["sha256"] or digest(newpath,row["bytes"])!=row["sha256"]:
            raise ValueError("Binary digest mismatch")
        if old["version"]!=gate["baseline_versions"](contract)[key]:
            raise ValueError("Baseline version mismatch")
        if gate["mixed_versions"](contract):
            oldmeta=tools["inspect_deb"](oldpath,contract["source"],old["version"],architecture,source_version=contract["source_version"])
            newmeta=tools["inspect_deb"](newpath,contract["source"],row["version"],architecture,source_version=gate["local_source_version"](contract))
        else:
            oldmeta=tools["inspect_deb"](oldpath,contract["source"],old["version"],architecture)
            newmeta=tools["inspect_deb"](newpath,contract["source"],gate["local_source_version"](contract),architecture)
        gate["check_output_version"](contract,newmeta)
        if (oldmeta["package"],oldmeta["architecture"])!=key or newmeta!=row:
            raise ValueError("Independent binary identity mismatch")
        left=work/("old-"+str(i));right=work/("new-"+str(i))
        # Extract payload only, never run dpkg installation or scripts.
        for archive,destination in ((oldpath,left),(newpath,right)):
            run(["dpkg-deb","--extract",str(archive),str(destination)],120)
        old_elf,new_elf=inventory(left),inventory(right)
        result=compare(old_elf,new_elf)
        # Record actual ELF payload hashes from the independently parsed archives.
        def payload(root,entries):
            return [{"path":name,"sha256":digest(root/name),
                     "bytes":(root/name).stat().st_size} for name in sorted(entries)]
        results.append({"package":key[0],"architecture":key[1],
                        "baseline_sha256":old["sha256"],"candidate_sha256":row["sha256"],
                        "baseline_elf_payload":payload(left,old_elf),
                        "candidate_elf_payload":payload(right,new_elf),**result})
    return {"schema":"appsec.source-binary-inspection/v1",
            "status":"review_required" if any(r["issues"] for r in results) else "preflight_no_checked_regression",
            "target_image_id":contract["target_image_id"],"packages":results,
            "binary_metadata_independently_verified":True,
            "baseline_archive_origin_verified":False,"baseline_installed_bytes_verified":False,
            "abi_compatibility_proven":False,"dependency_closure_verified":False,
            "installation_authorized":False,"verified_fix_count":None,"publication_authorized":False}


def mount(path,target):
    p=Path(path).resolve(strict=True)
    if "," in str(p) or "\n" in str(p):
        raise ValueError("Invalid mount path")
    return ["--mount","type=bind,src="+str(p)+",dst="+target+",readonly"]


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for field in ("image","quarantine","baseline","target-contract"):
        p.add_argument("--"+field,required=True)
    p.add_argument("--inside",action="store_true",help=argparse.SUPPRESS)
    a=p.parse_args()
    if not a.inside:
        if not re.fullmatch(r"sha256:[a-f0-9]{64}",a.image):
            raise ValueError("Immutable trusted inspector image required")
        name="appsec-binary-inspection-"+uuid.uuid4().hex
        cmd=["docker","run","--rm","--pull=never","--name",name,"--network","none",
             "--read-only","--user","65534:65534","--cap-drop","ALL",
             "--security-opt","no-new-privileges:true","--pids-limit","64","--memory","2g","--cpus","2",
             "--tmpfs","/work:rw,nosuid,nodev,noexec,size=2g,mode=1777",
             "--tmpfs","/tmp:rw,nosuid,nodev,noexec,size=128m,mode=1777",
             *mount(a.quarantine,"/quarantine"),*mount(a.baseline,"/baseline"),
             *mount(a.target_contract,"/contract.json"),*mount(SCRIPTS,"/scripts"),
             "--entrypoint","python3",a.image,"/scripts/source-binary-inspect.py",
             "--inside","--image",a.image,"--quarantine","/quarantine","--baseline","/baseline",
             "--target-contract","/contract.json"]
        try:
            return subprocess.run(cmd,timeout=600).returncode
        finally:
            subprocess.run(["docker","rm","-f",name],timeout=15,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    if os.getuid()!=65534:
        raise ValueError("Inspector must be unprivileged")
    gate=runpy.run_path(str(SCRIPTS/"source-build-target.py"))
    raw=read_json(Path(a.target_contract),65536)
    contract=gate["validate"](raw,raw["source"],raw["source_version"])
    with tempfile.TemporaryDirectory(dir="/work") as tmp:
        result=inspect(Path(a.quarantine),Path(a.baseline),contract,Path(tmp))
        print(json.dumps(result,indent=2))
        return 0 if result["status"]=="preflight_no_checked_regression" else 2


if __name__=="__main__":
    sys.exit(main())
