"""Offline APT transaction preflight for a source-build quarantine.

No package installation, registry operation, or compatibility/fix credit.
Requires a dedicated lab host and a trusted, local Debian target image.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import uuid

SCRIPTS=Path(__file__).resolve().parent
INST=re.compile(r"^Inst ([a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?) \[([^\]]+)\] \(([^ ]+)(?: [^\r\n]*)?\)(?: \[[A-Za-z0-9+.:~ _-]*\])*$")
CONF=re.compile(r"^Conf ([a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?) \(([^ ]+)(?: [^\r\n]*)?\)(?: \[[A-Za-z0-9+.:~ _-]*\])*$")
SUMMARY=re.compile(r"^(\d+) upgraded, (\d+) newly installed, (\d+) to remove and (\d+) not upgraded\.$",re.M)
NAME=re.compile(r"[a-z0-9][a-z0-9+.-]{0,127}")
APT_CONFIG='''Dir::Etc::parts "/dev/null";
Dir::Etc::main "/dev/null";
Dir::Etc::sourcelist "/dev/null";
Dir::Etc::sourceparts "/dev/null";
Dir::State::lists "/tmp/appsec-empty-lists";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
APT::Get::List-Cleanup "false";
'''
FORMAT=r'${binary:Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t${db:Status-Status}\t${db:Status-Want}\n'


def exact_installed(output,contract):
    found={}
    gate=runpy.run_path(str(SCRIPTS/"source-build-target.py"))
    expected=gate["baseline_versions"](contract)
    for line in output.splitlines():
        fields=line.split("\t")
        if len(fields)!=7:
            raise ValueError("Malformed native inventory")
        name,binary,arch,source,version,state,want=fields
        if state!="installed":
            if state not in ("config-files","not-installed"):
                raise ValueError("Incomplete dpkg transaction")
            continue
        if source!=contract["source"]:
            continue
        package,sep,suffix=name.partition(":")
        key=(package,arch)
        if (not NAME.fullmatch(package) or (sep and suffix!=arch) or
                key in found or version!=contract["source_version"] or
                binary!=expected.get(key) or want!="install"):
            raise ValueError("Mixed, held or unsupported source binary inventory")
        found[key]=binary
    if found!=expected:
        raise ValueError("Actual installed source siblings differ from target contract")
    return found


def transaction(output,installed,local_version):
    versions=local_version if isinstance(local_version,dict) else {k:local_version for k in installed}
    if set(versions)!=set(installed):
        raise ValueError("Candidate version coverage mismatch")
    summary=SUMMARY.findall(output)
    if len(summary)!=1 or tuple(map(int,summary[0][:3]))!=(len(installed),0,0):
        raise ValueError("Transaction would change unexpected packages")
    def resolve(name):
        bare,sep,arch=name.partition(":")
        found=[k for k in installed if k[0]==bare and (not sep or k[1]==arch)]
        if len(found)!=1:
            raise ValueError("Unexpected or ambiguous transaction package")
        return found[0]
    upgrades={}
    configured=set()
    for line in output.splitlines():
        if line.startswith(("Remv ","Purg ")):
            raise ValueError("Package removal forbidden")
        if line.startswith("Inst "):
            m=INST.fullmatch(line)
            if not m:
                raise ValueError("Unrecognized APT install action")
            key=resolve(m[1])
            if key in upgrades or m[2]!=installed[key] or m[3]!=versions[key]:
                raise ValueError("Unexpected binary version in transaction")
            upgrades[key]=m[3]
        if line.startswith("Conf "):
            m=CONF.fullmatch(line)
            if not m:
                raise ValueError("Unrecognized APT configure action")
            key=resolve(m[1])
            if key in configured or m[2]!=versions[key]:
                raise ValueError("Unexpected configuration action")
            configured.add(key)
    if set(upgrades)!=set(installed) or configured!=set(installed):
        raise ValueError("Incomplete upgrade/configure transaction")
    return [{"package":p,"architecture":a,"before":installed[(p,a)],"after":upgrades[(p,a)]}
            for p,a in sorted(upgrades)]


def validate_receipts(quarantine,inspection,contract):
    # No untrusted binary parser is executed on the host.
    helper=runpy.run_path(str(SCRIPTS/"source-binary-inspect.py"))
    exporter=runpy.run_path(str(SCRIPTS/"source-binary-export.py"))
    receipt=helper["read_json"](quarantine/"manifest.json")
    if receipt.get("schema")!="appsec.source-binary-quarantine/v1" or receipt.get("target_contract")!=contract:
        raise ValueError("Quarantine contract mismatch")
    selected=exporter["manifest"](receipt.get("build_report"),contract)
    if selected!=receipt.get("exported_binaries"):
        raise ValueError("Export manifest mismatch")
    evidence=helper["read_json"](inspection)
    if (evidence.get("schema")!="appsec.source-binary-inspection/v1" or
            evidence.get("status")!="preflight_no_checked_regression" or
            evidence.get("target_image_id")!=contract["target_image_id"] or
            evidence.get("binary_metadata_independently_verified") is not True or
            evidence.get("installation_authorized") is not False):
        raise ValueError("Independent binary inspection required")
    rows=evidence.get("packages") or []
    observed={(p["package"],p["architecture"],p["candidate_sha256"]) for p in rows if not p.get("issues")}
    required={(r["package"],r["architecture"],r["sha256"]) for r in selected}
    if observed!=required or len(rows)!=len(required):
        raise ValueError("Inspection evidence does not match exported binaries")
    for row in selected:
        if helper["digest"](quarantine/row["file"],row["bytes"])!=row["sha256"]:
            raise ValueError("Quarantine binary changed after inspection")
    return selected


def docker_image(image):
    p=subprocess.run(["docker","image","inspect",image],check=True,capture_output=True,text=True,timeout=30)
    rows=json.loads(p.stdout)
    if len(rows)!=1 or rows[0].get("Id")!=image or rows[0].get("Os")!="linux":
        raise ValueError("Exact local Linux target required")
    info=rows[0]
    if (info.get("Config") or {}).get("Volumes"):
        raise ValueError("Images declaring volumes unsupported in offline preflight")
    return info


def mount(path,target):
    path=Path(path).resolve(strict=True)
    if "," in str(path) or "\n" in str(path):
        raise ValueError("Unsupported mount path")
    return ["--mount","type=bind,src="+str(path)+",dst="+target+",readonly"]


def run_target(image,entry,args,mounts=()):
    name="appsec-source-deps-"+uuid.uuid4().hex
    cmd=["docker","run","--rm","--pull=never","--name",name,"--network","none",
         "--read-only","--user","0:0","--cap-drop","ALL","--security-opt","no-new-privileges:true",
         "--pids-limit","96","--memory","1g","--cpus","2","--workdir","/",
         "--tmpfs","/tmp:rw,nosuid,nodev,noexec,size=128m,mode=1777",
         "--env","LC_ALL=C","--env","LANG=C","--env","APT_CONFIG=/appsec-apt.conf",
         *mounts,"--entrypoint",entry,image,*args]
    try:
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=120,check=False)
        if p.returncode or len(p.stdout)>16*1024*1024:
            raise ValueError("Target command failed: "+entry)
        return p.stdout
    finally:
        subprocess.run(["docker","rm","-f",name],timeout=15,check=False,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


def preflight(contract,quarantine,inspection):
    selected=validate_receipts(quarantine,inspection,contract)
    image=contract["target_image_id"]
    info=docker_image(image)
    if info.get("Architecture")!=contract["architecture"] or contract["architecture"]!="amd64":
        raise ValueError("Unsupported or mismatched target architecture")
    # Only read target metadata and run native APT simulation; no shell hooks.
    os_data=run_target(image,"/bin/cat",["/etc/os-release"])
    ids={}
    for line in os_data.splitlines():
        k,sep,v=line.partition("=")
        if sep and k in ("ID","VERSION_ID"):
            if k in ids:
                raise ValueError("Duplicate OS identity")
            ids[k]=v.strip('"').strip("'")
    if (ids.get("ID"),ids.get("VERSION_ID"))!=(contract["distribution"],contract["release"]):
        raise ValueError("Target distribution/release mismatch")
    installed=exact_installed(run_target(image,"/usr/bin/dpkg-query",["-W","-f="+FORMAT]),contract)
    if run_target(image,"/usr/bin/dpkg",["--audit"]).strip():
        raise ValueError("Existing package database audit failed")
    with tempfile.TemporaryDirectory(prefix="appsec-source-deps-") as tmp:
        conf=Path(tmp)/"apt.conf"
        conf.write_text(APT_CONFIG,encoding="utf-8")
        conf.chmod(0o644)
        mounts=mount(conf,"/appsec-apt.conf")+mount(quarantine,"/appsec-quarantine")
        common=["-s","--no-download","--no-install-recommends"]
        run_target(image,"/usr/bin/apt-get",[*common,"check"],mounts)
        output=run_target(image,"/usr/bin/apt-get",[*common,"--no-remove","--only-upgrade","install",
                           *["/appsec-quarantine/"+r["file"] for r in selected]],mounts)
    upgrades=transaction(output,installed,{(r["package"],r["architecture"]):r["version"] for r in selected})
    # Recheck original bytes after simulation, for consistency of the receipt.
    validate_receipts(quarantine,inspection,contract)
    return {"schema":"appsec.source-dependency-preflight/v1","status":"exact_upgrade_simulated",
            "target_image_id":image,"upgrades":upgrades,
            "candidate_sha256":{r["file"]:r["sha256"] for r in selected},
            "apt_simulation_sha256":hashlib.sha256(output.encode()).hexdigest(),
            "package_dependency_solver_passed":True,
            "added_packages":0,"removed_packages":0,"actual_installation_performed":False,
            "abi_compatibility_proven":False,"runtime_compatibility_proven":False,
            "installation_authorized":False,"verified_fix_count":None,"publication_authorized":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("quarantine","inspection","target-contract"):
        p.add_argument("--"+arg,required=True,type=Path)
    a=p.parse_args()
    gate=runpy.run_path(str(SCRIPTS/"source-build-target.py"))
    helper=runpy.run_path(str(SCRIPTS/"source-binary-inspect.py"))
    raw=helper["read_json"](a.target_contract,65536)
    contract=gate["validate"](raw,raw["source"],raw["source_version"])
    try:
        result=preflight(contract,a.quarantine,a.inspection)
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError) as exc:
        result={"schema":"appsec.source-dependency-preflight/v1","status":"review_required",
                "reason":str(exc)[:512],"installation_authorized":False,
                "verified_fix_count":None,"publication_authorized":False}
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="exact_upgrade_simulated" else 2


if __name__=="__main__":
    sys.exit(main())
