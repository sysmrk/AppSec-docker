"""Explicit, lab-only offline installation of source-built Debian binaries.

Never changes the base image or pushes to a registry. Maintainer scripts
execute in the network-disabled build, so use a dedicated disposable lab VM.
No proof of patch origin, ABI compatibility, functional safety or CVE fix.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import uuid

SCRIPTS=Path(__file__).resolve().parent
NAME=re.compile(r"[a-z0-9][a-z0-9+.-]{0,127}")
VERSION=re.compile(r"[0-9][A-Za-z0-9.+:~-]{0,191}")
ARCH=re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
USER=re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?")
CONFIG_KEYS=("Entrypoint","Cmd","User","Env","WorkingDir","ExposedPorts","Healthcheck",
             "Volumes","StopSignal","Labels","Shell","OnBuild","ArgsEscaped")


def inventory(raw):
    result={}
    for line in raw.splitlines():
        fields=line.split("\t")
        if len(fields)!=7:
            raise ValueError("Malformed native inventory")
        name,version,arch,source,sv,state,want=fields
        if state not in ("installed","config-files","not-installed"):
            raise ValueError("Unclean package state")
        if state!="installed":
            continue
        bare,sep,suffix=name.partition(":")
        key=(bare,arch)
        if (not NAME.fullmatch(bare) or not ARCH.fullmatch(arch) or (sep and suffix!=arch)
                or not NAME.fullmatch(source) or not VERSION.fullmatch(version)
                or not VERSION.fullmatch(sv) or key in result):
            raise ValueError("Invalid or ambiguous installed package identity")
        result[key]=(version,source,sv,want)
    if not result:
        raise ValueError("Empty installed inventory")
    return result


def compare_inventory(before,after,contract,candidates=None):
    expected=dict(before)
    gate=runpy.run_path(str(SCRIPTS/"source-build-target.py"))
    local=gate["local_source_version"](contract)
    required=gate["baseline_versions"](contract)
    if candidates is None:
        if gate["mixed_versions"](contract):
            raise ValueError("Mixed candidate manifest required")
        candidates={key:local for key in required}
    if set(candidates)!=set(required):
        raise ValueError("Candidate version coverage mismatch")
    for key,version in required.items():
        if expected.get(key)!=(version,contract["source"],contract["source_version"],"install"):
            raise ValueError("Original source sibling identity mismatch")
        gate["check_output_version"](contract,{"package":key[0],"architecture":key[1],"version":candidates[key],"source_version":local})
        expected[key]=(candidates[key],contract["source"],local,"install")
    if after!=expected:
        raise ValueError("Candidate installed inventory differs from exact approved transaction")
    return {"before_count":len(before),"after_count":len(after),
            "upgraded_count":len(required),"added_count":0,"removed_count":0,
            "upgrades":[{"package":p,"architecture":a,"before":before[(p,a)][0],"after":candidates[(p,a)]}
                        for p,a in sorted(required)]}


def lineage(base,candidate):
    layers=base.get("RootFS",{}).get("Layers")
    new=candidate.get("RootFS",{}).get("Layers")
    if (not isinstance(layers,list) or not layers or not isinstance(new,list)
            or len(new)<=len(layers) or new[:len(layers)]!=layers
            or candidate.get("Id")==base.get("Id")
            or any(base.get(k)!=candidate.get(k) for k in ("Os","Architecture","Variant"))):
        raise ValueError("Candidate image lineage or platform mismatch")
    original=base.get("Config") or {}
    patched=candidate.get("Config") or {}
    changed=[k for k in CONFIG_KEYS if original.get(k)!=patched.get(k)]
    if changed:
        raise ValueError("Runtime image configuration changed: "+", ".join(changed))


def docker(args,timeout=60,quiet=False):
    return subprocess.run(["docker",*args],check=True,text=True,timeout=timeout,
                          stdout=subprocess.DEVNULL if quiet else subprocess.PIPE,
                          stderr=subprocess.PIPE).stdout


def remove(tag):
    subprocess.run(["docker","image","rm",tag],check=False,timeout=30,
                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


def stage(source,inspection,contract,root,deps,helper):
    rows=deps["validate_receipts"](source,inspection,contract)
    dest=root/"debs"
    dest.mkdir()
    for row in rows:
        path=dest/row["file"]
        shutil.copyfile(source/row["file"],path)
        # Private parent remains 0700. Direct read-only bind mounts need
        # readable files for a container with all capabilities dropped.
        path.chmod(0o444)
        if helper["digest"](path,row["bytes"])!=row["sha256"]:
            raise ValueError("Staged archive digest mismatch")
    # Keep control metadata outside the binary mount used by the build.
    receipt=root/"receipt"
    receipt.mkdir()
    for row in rows:
        (receipt/row["file"]).hardlink_to(dest/row["file"])
    shutil.copyfile(source/"manifest.json",receipt/"manifest.json")
    pinned=root/"inspection.json"
    shutil.copyfile(inspection,pinned)
    if deps["validate_receipts"](receipt,pinned,contract)!=rows:
        raise ValueError("Evidence changed while staging")
    (receipt/"manifest.json").chmod(0o444)
    receipt.chmod(0o755)
    return rows,receipt,pinned


def dockerfile(base_tag,user,rows):
    # All archive names and hashes have passed the export-manifest validator.
    # No Dockerfile frontend is fetched. Exec-form RUN ignores base SHELL.
    if user not in ("","root","0","0:0",None) and not USER.fullmatch(user):
        raise ValueError("Unsupported base user configuration")
    script="""set -eu
export LC_ALL=C LANG=C DEBIAN_FRONTEND=noninteractive
export APT_CONFIG=/run/appsec-local-apt.conf
test ! -e /tmp/appsec-empty-lists
mkdir -p /tmp/appsec-empty-lists/partial
test -z "$(dpkg --audit)"
apt-get -s --no-download --no-install-recommends check
"""
    # Pin every installed archive byte inside the build as well as on the host.
    for row in rows:
        script+="printf '%s  %s\\n' "+row["sha256"]+" /run/appsec-debs/"+row["file"]+" | sha256sum -c -\n"
    args=" ".join("/run/appsec-debs/"+r["file"] for r in rows)
    # APT 3.0.3 --no-download breaks local .deb acquisition (exit 100).
    # Sources remain disabled and BuildKit RUN has no network.
    script+="apt-get -y --no-remove --only-upgrade --no-install-recommends install "+args+"\n"
    script+="test -z \"$(dpkg --audit)\"\napt-get -s --no-download --no-install-recommends check\nrm -rf /tmp/appsec-empty-lists\n"
    override=user not in ("","root","0","0:0",None)
    return ("FROM "+base_tag+"\n"+("USER 0:0\n" if override else "")+
            "RUN --mount=type=bind,source=debs,target=/run/appsec-debs,readonly "
            "--mount=type=bind,source=apt.conf,target=/run/appsec-local-apt.conf,readonly "+
            json.dumps(["/bin/sh","-ec",script])+"\n"+("USER "+user+"\n" if override else ""))


def prepare(contract,quarantine,inspection):
    deps=runpy.run_path(str(SCRIPTS/"source-dependency-preflight.py"))
    helper=runpy.run_path(str(SCRIPTS/"source-binary-inspect.py"))
    image=contract["target_image_id"]
    base=deps["docker_image"](image)
    config=base.get("Config") or {}
    if config.get("OnBuild"):
        raise ValueError("ONBUILD instructions forbidden in source candidate lab")
    uid=uuid.uuid4().hex
    base_tag="appsec-lab/source-base:"+uid
    output="appsec-lab/source-candidate:"+uid
    succeeded=False
    try:
        # Keep the actual Docker build context restricted to pinned archives/config.
        with tempfile.TemporaryDirectory(prefix="appsec-source-candidate-") as tmp:
            root=Path(tmp)
            rows,staged,staged_inspection=stage(quarantine,inspection,contract,root,deps,helper)
            preflight=deps["preflight"](contract,staged,staged_inspection)
            if preflight["status"]!="exact_upgrade_simulated":
                raise ValueError("Dependency preflight failed")
            before=inventory(deps["run_target"](image,"/usr/bin/dpkg-query",["-W","-f="+deps["FORMAT"]]))
            ctx=root/"context"
            ctx.mkdir()
            (root/"debs").rename(ctx/"debs")
            (ctx/"apt.conf").write_text(deps["APT_CONFIG"],encoding="utf-8")
            (ctx/"Dockerfile").write_text(dockerfile(base_tag,config.get("User"),rows),encoding="utf-8")
            docker(["tag",image,base_tag])
            if deps["docker_image"](image)["Id"]!=image:
                raise ValueError("Base identity changed")
            # No credentials, writable host mounts, remote build context or registry push.
            p=subprocess.run(["docker","buildx","build","--builder","default","--pull=false",
                              "--network=none","--no-cache","--load","--progress=plain",
                              "-t",output,str(ctx)],timeout=1800,stdout=sys.stderr,stderr=sys.stderr)
            if p.returncode:
                raise ValueError("Offline candidate build failed")
            candidate_id=docker(["image","inspect","--format","{{.Id}}",output]).strip()
            if not re.fullmatch(r"sha256:[a-f0-9]{64}",candidate_id):
                raise ValueError("Invalid candidate image ID")
            candidate=deps["docker_image"](candidate_id)
            lineage(base,candidate)
            after=inventory(deps["run_target"](candidate_id,"/usr/bin/dpkg-query",["-W","-f="+deps["FORMAT"]]))
            observed=compare_inventory(before,after,contract,{(r["package"],r["architecture"]):r["version"] for r in rows})
            if deps["run_target"](candidate_id,"/usr/bin/dpkg",["--audit"]).strip():
                raise ValueError("Candidate package database audit failed")
            if inventory(deps["run_target"](image,"/usr/bin/dpkg-query",["-W","-f="+deps["FORMAT"]]))!=before:
                raise ValueError("Original image inventory changed")
            succeeded=True
            return {"schema":"appsec.source-candidate/v1","status":"candidate_prepared",
                    "base_image_id":image,"candidate":output,"candidate_image_id":candidate_id,
                    "inventory":observed,"candidate_sha256":preflight["candidate_sha256"],
                    "apt_simulation_sha256":preflight["apt_simulation_sha256"],
                    "image_lineage_verified":True,"runtime_config_preserved":True,
                    "installed_package_identity_verified":True,"installed_payload_bytes_verified":False,
                    "patch_origin_verified":False,"binary_provenance_verified":False,
                    "abi_compatibility_proven":False,"functional_test_passed":False,
                    "rescan_required":True,"historical_layers_removed":False,
                    "verified_fix_count":None,"publication_authorized":False}
    finally:
        if not succeeded:
            remove(output)
        remove(base_tag)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("quarantine","inspection","target-contract"):
        p.add_argument("--"+arg,required=True,type=Path)
    p.add_argument("--allow-lab-install",action="store_true",required=True,
                   help="Explicit consent to execute reviewed package maintainer scripts in isolated build")
    a=p.parse_args()
    helper=runpy.run_path(str(SCRIPTS/"source-binary-inspect.py"))
    gate=runpy.run_path(str(SCRIPTS/"source-build-target.py"))
    raw=helper["read_json"](a.target_contract,65536)
    contract=gate["validate"](raw,raw["source"],raw["source_version"])
    try:
        r=prepare(contract,a.quarantine,a.inspection)
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError) as exc:
        r={"schema":"appsec.source-candidate/v1","status":"review_required",
           "reason":str(exc)[:512],"verified_fix_count":None,"publication_authorized":False}
    print(json.dumps(r,indent=2))
    return 0 if r["status"]=="candidate_prepared" else 2


if __name__=="__main__":
    sys.exit(main())
