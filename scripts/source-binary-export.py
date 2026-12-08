"""Bounded, explicit source-build binary export to a private quarantine.

No archive extraction, package installation, or independent provenance claim.
The builder is not a trusted source of semantic metadata; validate separately
before any candidate installation.
"""
import hashlib
import json
import runpy
import os
from pathlib import Path
import re
import selectors
import shutil
import struct
import subprocess
import time

MAGIC=b"APPSEC-DEB-EXPORT-v1\n"
MAX_HEADER=1024*1024
MAX_FILE=512*1024*1024
MAX_TOTAL=1024*1024*1024
FILENAME=re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.+~%-]{0,239}\.deb")
SHA=re.compile(r"[a-f0-9]{64}")
CHUNK=1024*1024


def manifest(result,contract):
    if not isinstance(result,dict) or result.get("status")!="disposable_build_completed":
        raise ValueError("Build did not complete")
    gate=runpy.run_path(str(Path(__file__).resolve().parent/"source-build-target.py"))
    build=result.get("build") or {}
    if (build.get("status")!="built" or build.get("target_image_id")!=contract["target_image_id"]
            or build.get("architecture")!=contract["architecture"]
            or build.get("local_version")!=gate["local_source_version"](contract)
            or (build.get("required_output_coverage") or {}).get("status")!="complete"
            or result.get("publication_authorized") is not False or result.get("verified_fix_count") is not None):
        raise ValueError("Build evidence differs from expected target")
    required={(r["package"],r["architecture"]) for r in contract["required_binaries"]}
    binaries=build.get("binaries")
    if not isinstance(binaries,list) or not 1<=len(binaries)<=128:
        raise ValueError("Invalid binary manifest")
    selected=[]
    seen=set()
    names=set()
    total=0
    for row in binaries:
        if not isinstance(row,dict):
            raise ValueError("Invalid binary record")
        identity=(row.get("package"),row.get("architecture"))
        name=row.get("file")
        digest=row.get("sha256")
        size=row.get("bytes")
        if (not isinstance(name,str) or not FILENAME.fullmatch(name) or name in names
                or not isinstance(digest,str) or not SHA.fullmatch(digest)
                or type(size) is not int or not 0<size<=MAX_FILE
                or row.get("source")!=contract["source"]
                or not isinstance(identity[0],str) or identity[1] not in (contract["architecture"],"all")
                or identity in seen):
            raise ValueError("Invalid or duplicate output metadata")
        gate["check_output_version"](contract,row)
        names.add(name)
        seen.add(identity)
        if identity in required:
            total+=size
            selected.append(row)
    if not required<=seen or total>MAX_TOTAL:
        raise ValueError("Missing required binaries or total size limit exceeded")
    return sorted(selected,key=lambda x:x["file"])


def emit(stream,result,contract,work):
    selected=manifest(result,contract)
    raw=json.dumps(result,separators=(",",":")).encode()
    if not 0<len(raw)<=MAX_HEADER:
        raise ValueError("Export metadata size limit exceeded")
    stream.write(MAGIC+struct.pack(">I",len(raw))+raw)
    for row in selected:
        path=work/row["file"]
        if path.is_symlink() or not path.is_file() or path.stat().st_size!=row["bytes"]:
            raise ValueError("Invalid export file")
        with path.open("rb") as f:
            remaining=row["bytes"]
            while remaining:
                data=f.read(min(remaining,CHUNK))
                if not data:
                    raise ValueError("Truncated export file")
                stream.write(data)
                remaining-=len(data)
            if f.read(1):
                raise ValueError("Unexpected extra binary data")
    stream.flush()


def receive(read,contract,output):
    """Read one bounded frame into a previously created private directory."""
    def exact(n):
        raw=bytearray()
        while len(raw)<n:
            data=read(n-len(raw))
            if not data:
                raise ValueError("Truncated export stream")
            raw.extend(data)
        return bytes(raw)
    if exact(len(MAGIC))!=MAGIC:
        raise ValueError("Invalid export protocol")
    length=struct.unpack(">I",exact(4))[0]
    if not 0<length<=MAX_HEADER:
        raise ValueError("Invalid export header size")
    result=json.loads(exact(length))
    selected=manifest(result,contract)
    for row in selected:
        h=hashlib.sha256()
        path=output/row["file"]
        with path.open("xb") as f:
            remaining=row["bytes"]
            while remaining:
                block=exact(min(remaining,CHUNK))
                f.write(block)
                h.update(block)
                remaining-=len(block)
        if h.hexdigest()!=row["sha256"]:
            raise ValueError("Export digest mismatch")
        path.chmod(0o600)
    if read(1):
        raise ValueError("Unexpected trailing export data")
    return {"schema":"appsec.source-binary-quarantine/v1","status":"transport_integrity_verified",
            "target_contract":contract,"build_report":result,"exported_binaries":selected,
            "binary_metadata_independently_verified":False,"patch_origin_verified":False,
            "binary_provenance_verified":False,"installation_authorized":False,
            "verified_fix_count":None,"publication_authorized":False}


def launch(cmd,contract,output,timeout=1800):
    output=Path(output)
    # Must be a new directory under an operator-selected trusted parent.
    output.mkdir(mode=0o700,exist_ok=False)
    completed=False
    proc=None
    try:
        deadline=time.monotonic()+timeout
        proc=subprocess.Popen(cmd,stdout=subprocess.PIPE,bufsize=0)
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout,selectors.EVENT_READ)
            def read(n):
                left=deadline-time.monotonic()
                if left<=0 or not sel.select(left):
                    raise TimeoutError("Binary export timed out")
                return os.read(proc.stdout.fileno(),n)
            result=receive(read,contract,output)
        if proc.wait(timeout=max(0,deadline-time.monotonic())):
            raise RuntimeError("Build container failed")
        with (output/"manifest.json").open("x",encoding="utf-8") as f:
            json.dump(result,f,indent=2)
        (output/"manifest.json").chmod(0o600)
        completed=True
        return result
    finally:
        if proc is not None:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            proc.stdout.close()
        if not completed:
            shutil.rmtree(output)
