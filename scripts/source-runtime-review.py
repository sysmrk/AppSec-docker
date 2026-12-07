"""Operator-approved, application-independent runtime probes for a local lab candidate."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import selectors
import subprocess
import sys
import time
import uuid

SCRIPTS=Path(__file__).resolve().parent
ID=re.compile(r"sha256:[a-f0-9]{64}")
SHA=re.compile(r"[a-f0-9]{64}")
NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
EXEC=re.compile(r"/[A-Za-z0-9_./+-]{1,255}")
MAX_OUTPUT=1024*1024


def validate(data):
    if not isinstance(data,dict) or set(data)!={"schema","probes"} or data["schema"]!="appsec.runtime-probes/v1":
        raise ValueError("Invalid probe configuration")
    rows=data["probes"]
    if not isinstance(rows,list) or not 1<=len(rows)<=16:
        raise ValueError("One to sixteen explicit probes required")
    seen=set()
    for r in rows:
        if not isinstance(r,dict) or set(r)!={"name","argv","timeout_seconds","baseline","candidate"}:
            raise ValueError("Invalid probe record")
        name,argv,timeout=r["name"],r["argv"],r["timeout_seconds"]
        if not isinstance(name,str) or not NAME.fullmatch(name) or name in seen:
            raise ValueError("Invalid or duplicate probe name")
        seen.add(name)
        if (not isinstance(argv,list) or not 1<=len(argv)<=32
                or any(not isinstance(a,str) or len(a)>1024 or "\x00" in a or "\n" in a for a in argv)
                or not EXEC.fullmatch(argv[0]) or ".." in Path(argv[0]).parts):
            raise ValueError("Explicit absolute executable and bounded argv required")
        if type(timeout) is not int or not 1<=timeout<=120:
            raise ValueError("Invalid probe timeout")
        for side in ("baseline","candidate"):
            expected=r[side]
            if (not isinstance(expected,dict) or set(expected)!={"exit_code","stdout_sha256"}
                    or type(expected["exit_code"]) is not int or expected["exit_code"]!=0
                    or not isinstance(expected["stdout_sha256"],str) or not SHA.fullmatch(expected["stdout_sha256"])):
                raise ValueError("Each side requires exit zero and exact expected stdout hash")
    return rows


def execute(image,probe):
    name="appsec-runtime-probe-"+uuid.uuid4().hex
    cmd=["docker","run","--rm","--pull=never","--name",name,"--network","none",
         "--read-only","--cap-drop","ALL","--security-opt","no-new-privileges:true",
         "--pids-limit","96","--memory","1g","--cpus","2",
         "--tmpfs","/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777","--no-healthcheck",
         "--entrypoint",probe["argv"][0],image,*probe["argv"][1:]]
    p=None
    try:
        p=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
        deadline=time.monotonic()+probe["timeout_seconds"]
        h=hashlib.sha256()
        sizes={"stdout":0,"stderr":0}
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout,selectors.EVENT_READ,"stdout")
            sel.register(p.stderr,selectors.EVENT_READ,"stderr")
            while sel.get_map():
                left=deadline-time.monotonic()
                if left<=0:
                    raise TimeoutError("Probe timeout")
                for key,_ in sel.select(min(left,1)):
                    block=key.fileobj.read(65536)
                    if not block:
                        sel.unregister(key.fileobj)
                        continue
                    side=key.data
                    sizes[side]+=len(block)
                    if sum(sizes.values())>MAX_OUTPUT:
                        raise ValueError("Probe output limit exceeded")
                    if side=="stdout":
                        h.update(block)
        rc=p.wait(timeout=max(0.01,deadline-time.monotonic()))
        return {"exit_code":rc,"stdout_sha256":h.hexdigest(),"stdout_bytes":sizes["stdout"],
                "stderr_bytes":sizes["stderr"]}
    finally:
        if p is not None:
            if p.poll() is None:
                p.kill()
                p.wait()
            p.stdout.close()
            p.stderr.close()
        subprocess.run(["docker","rm","-f",name],timeout=15,check=False,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


def matches(actual,expected):
    return all(actual.get(k)==v for k,v in expected.items())


def review(receipt,probes):
    if (receipt.get("schema")!="appsec.source-candidate/v1" or receipt.get("status")!="candidate_prepared"
            or receipt.get("installed_package_identity_verified") is not True
            or receipt.get("publication_authorized") is not False):
        raise ValueError("Prepared candidate receipt required")
    base,candidate=receipt.get("base_image_id"),receipt.get("candidate_image_id")
    if not all(isinstance(i,str) and ID.fullmatch(i) for i in (base,candidate)) or base==candidate:
        raise ValueError("Distinct immutable image IDs required")
    deps=runpy.run_path(str(SCRIPTS/"source-dependency-preflight.py"))
    candidate_tool=runpy.run_path(str(SCRIPTS/"source-candidate.py"))
    candidate_tool["lineage"](deps["docker_image"](base),deps["docker_image"](candidate))
    results=[]
    for probe in probes:
        observed={}
        for side,image in (("baseline",base),("candidate",candidate)):
            try:
                actual=execute(image,probe)
                observed[side]={**actual,"passed":matches(actual,probe[side])}
            except (OSError,ValueError,subprocess.SubprocessError) as exc:
                observed[side]={"passed":False,"error":type(exc).__name__}
        results.append({"name":probe["name"],**observed})
    baseline_ok=all(r["baseline"]["passed"] for r in results)
    candidate_ok=all(r["candidate"]["passed"] for r in results)
    status="baseline_failed" if not baseline_ok else "candidate_failed" if not candidate_ok else "configured_probes_passed"
    return {"schema":"appsec.source-runtime-review/v1","status":status,
            "base_image_id":base,"candidate_image_id":candidate,"probes":results,
            "configured_probe_suite_passed":baseline_ok and candidate_ok,
            "full_application_compatibility_proven":False,"verified_fix_count":None,
            "publication_authorized":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--candidate-receipt",required=True,type=Path)
    p.add_argument("--probes",required=True,type=Path)
    p.add_argument("--allow-lab-runtime",action="store_true",required=True)
    a=p.parse_args()
    helper=runpy.run_path(str(SCRIPTS/"source-binary-inspect.py"))
    receipt=helper["read_json"](a.candidate_receipt)
    probes=validate(helper["read_json"](a.probes,65536))
    result=review(receipt,probes)
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="configured_probes_passed" else 2


if __name__=="__main__":
    sys.exit(main())
