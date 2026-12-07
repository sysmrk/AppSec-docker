"""Compare inspected ELF archive bytes with files in stopped image containers.

No target executable, entrypoint or maintainer script is run. This is a
bounded file-content check, not full payload, ABI, provenance or CVE proof.
"""
import hashlib
import io
from pathlib import PurePosixPath
import re
import selectors
import subprocess
import tarfile
import time
import uuid

SHA=re.compile(r"[a-f0-9]{64}")
IID=re.compile(r"sha256:[a-f0-9]{64}")
MAX_FILE=64*1024*1024
MAX_TOTAL=512*1024*1024
MAX_PATHS=256


def expected_files(inspection,side):
    if side not in ("baseline","candidate"):
        raise ValueError("Invalid image side")
    field=side+"_elf_payload"
    count_field="before_elf_count" if side=="baseline" else "after_elf_count"
    expected={}
    for row in inspection["packages"]:
        entries=row[field]
        if not isinstance(entries,list) or len(entries)!=row[count_field]:
            raise ValueError("ELF payload manifest is incomplete")
        for item in entries:
            name=item["path"]
            if not isinstance(name,str) or not name or len(name)>512:
                raise ValueError("Invalid ELF path")
            path=PurePosixPath(name)
            if (path.is_absolute() or path.as_posix()!=name or ".." in path.parts
                    or any(ord(ch)<32 or ord(ch)==127 for ch in name)
                    or not isinstance(item["sha256"],str) or not SHA.fullmatch(item["sha256"])
                    or type(item["bytes"]) is not int or not 4<=item["bytes"]<=MAX_FILE):
                raise ValueError("Unsupported ELF payload identity")
            value=(item["sha256"],item["bytes"])
            if name in expected and expected[name]!=value:
                raise ValueError("Conflicting archive payload ownership")
            expected[name]=value
            if len(expected)>MAX_PATHS or sum(v[1] for v in expected.values())>MAX_TOTAL:
                raise ValueError("ELF payload verification budget exceeded")
    return expected


def verify_tar(raw,name,expected):
    digest,size=expected
    if len(raw)>size+1024*1024:
        raise ValueError("Docker copy exceeds expected size budget")
    # Do not extract tar files to the host; require exactly one regular member.
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as archive:
        member=archive.next()
        if (member is None or not member.isfile() or member.size!=size
                or member.name not in (PurePosixPath(name).name,"./"+PurePosixPath(name).name)):
            raise ValueError("Copied ELF is not the expected regular file")
        f=archive.extractfile(member)
        if f is None:
            raise ValueError("Missing copied ELF bytes")
        actual=f.read(size+1)
        if len(actual)!=size or actual[:4]!=b"\x7fELF" or hashlib.sha256(actual).hexdigest()!=digest:
            raise ValueError("Installed ELF bytes differ from archive: "+name)
        if archive.next() is not None:
            raise ValueError("Unexpected additional Docker copy member")


def copy_bytes(container,name,limit,timeout=30):
    cmd=["docker","cp",container+":/"+name,"-"]
    p=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0)
    data=bytearray()
    deadline=time.monotonic()+timeout
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout,selectors.EVENT_READ)
            while True:
                remaining=deadline-time.monotonic()
                if remaining<=0:
                    raise TimeoutError("Docker copy timed out")
                if not sel.select(remaining):
                    raise TimeoutError("Docker copy timed out")
                block=p.stdout.read(min(65536,limit+1-len(data)))
                if not block:
                    break
                data.extend(block)
                if len(data)>limit:
                    raise ValueError("Docker copy exceeded byte limit")
        if p.wait(timeout=max(0.01,deadline-time.monotonic())):
            raise ValueError("Docker copy failed: "+name)
        return bytes(data)
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
        p.stdout.close()


def verify_image(image,expected):
    if not isinstance(image,str) or not IID.fullmatch(image):
        raise ValueError("Immutable image ID required")
    if not expected:
        return {"image_id":image,"status":"not_applicable_no_elf_payload","files_verified":0}
    name="appsec-payload-check-"+uuid.uuid4().hex
    try:
        subprocess.run(["docker","create","--pull=never","--name",name,"--network","none",
                        "--read-only","--entrypoint","/bin/false",image],
                       check=True,timeout=30,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        # No start/exec operation. Verify image identity from container metadata.
        observed=subprocess.check_output(["docker","inspect","--format","{{.Image}}",name],
                                         text=True,timeout=30).strip()
        if observed!=image:
            # Docker's containerd store may expose the config ID instead of
            # the manifest ID. Do not silently accept a different identifier.
            from appsecctl import scan_evidence
            _,info=scan_evidence.archive_platform(image)
            if observed!=info.get("Id"):
                raise ValueError("Stopped container image identity differs")
        for path,value in sorted(expected.items()):
            verify_tar(copy_bytes(name,path,value[1]+1024*1024),path,value)
        return {"image_id":image,"status":"checked_elf_bytes_match",
                "files_verified":len(expected),"bytes_verified":sum(v[1] for v in expected.values())}
    finally:
        subprocess.run(["docker","rm","-f",name],timeout=15,check=False,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


def review(inspection,candidate,contract):
    if (inspection.get("schema")!="appsec.source-binary-inspection/v1"
            or inspection.get("status")!="preflight_no_checked_regression"
            or inspection.get("target_image_id")!=contract["target_image_id"]
            or inspection.get("binary_metadata_independently_verified") is not True
            or candidate.get("schema")!="appsec.source-candidate/v1"
            or candidate.get("base_image_id")!=contract["target_image_id"]
            or candidate.get("status")!="candidate_prepared"):
        raise ValueError("Verified inspection and candidate receipts required")
    expected={(r["package"],r["architecture"]) for r in contract["required_binaries"]}
    rows=inspection["packages"]
    if len(rows)!=len(expected) or {(r["package"],r["architecture"]) for r in rows}!=expected:
        raise ValueError("Inspection coverage differs from target contract")
    archive_hashes=candidate.get("candidate_sha256") or {}
    if sorted(r["candidate_sha256"] for r in rows)!=sorted(archive_hashes.values()):
        raise ValueError("ELF manifest not bound to installed candidate archives")
    a=verify_image(candidate["base_image_id"],expected_files(inspection,"baseline"))
    b=verify_image(candidate["candidate_image_id"],expected_files(inspection,"candidate"))
    return {"schema":"appsec.source-installed-elf/v1",
            "status":"checked_elf_bytes_match" if a["files_verified"] and b["files_verified"] else "partial_or_no_elf_payload",
            "baseline":a,"candidate":b,"full_installed_payload_verified":False,
            "source_patch_semantic_fix_verified":False,"verified_fix_count":None,
            "publication_authorized":False}
