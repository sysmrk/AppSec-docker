"""Generic image-to-source build contract; not an authorization or fix verdict."""
import json
from pathlib import Path
import re
import subprocess

NAME=re.compile(r"[a-z0-9][a-z0-9+.-]{0,127}")
VERSION=re.compile(r"[0-9][A-Za-z0-9.+:~-]{0,191}")
ARCH=re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
IMAGE=re.compile(r"sha256:[a-f0-9]{64}")


def validate(data,source,version):
    keys={"schema","target_image_id","distribution","release","architecture",
          "source","source_version","required_binaries"}
    if not isinstance(data,dict) or set(data)!=keys or data["schema"] not in ("appsec.source-build-target/v1","appsec.source-build-target/v2"):
        raise ValueError("Invalid source build target schema")
    if not isinstance(data["target_image_id"],str) or not IMAGE.fullmatch(data["target_image_id"]):
        raise ValueError("Target immutable image ID required")
    if data["distribution"]!="debian" or data["release"] not in ("12","13"):
        raise ValueError("Source build adapter currently supports Debian 12/13 only")
    if data["source"]!=source or data["source_version"]!=version or not NAME.fullmatch(source) or not VERSION.fullmatch(version):
        raise ValueError("Source build target identity mismatch")
    arch=data["architecture"]
    if not isinstance(arch,str) or not ARCH.fullmatch(arch) or arch=="all":
        raise ValueError("Invalid target architecture")
    rows=data["required_binaries"]
    if not isinstance(rows,list) or not 1<=len(rows)<=128:
        raise ValueError("Required installed binary inventory missing or excessive")
    seen=set()
    mixed=mixed_versions(data)
    for r in rows:
        if not isinstance(r,dict) or set(r)!=({"package","architecture","binary_version"} if mixed else {"package","architecture"}):
            raise ValueError("Invalid required binary identity")
        p,a=r["package"],r["architecture"]
        if not isinstance(p,str) or not NAME.fullmatch(p) or a not in (arch,"all") or (p,a) in seen:
            raise ValueError("Invalid or duplicate required binary identity")
        if mixed and (not isinstance(r["binary_version"],str) or not VERSION.fullmatch(r["binary_version"])):
            raise ValueError("Invalid baseline binary version")
        seen.add((p,a))
    return data


def mixed_versions(contract):
    return contract.get("schema")=="appsec.source-build-target/v2"


def baseline_versions(contract):
    return {(r["package"],r["architecture"]):r.get("binary_version",contract["source_version"])
            for r in contract["required_binaries"]}


def local_source_version(contract):
    return contract["source_version"]+("+zzappsec1" if mixed_versions(contract) else "+appsec1")


def check_output_version(contract,row):
    local=local_source_version(contract)
    if not mixed_versions(contract):
        if row["version"]!=local:
            raise ValueError("Unexpected local binary version")
        return
    if row.get("source_version")!=local or not isinstance(row["version"],str) or not VERSION.fullmatch(row["version"]):
        raise ValueError("Local source or binary version mismatch")
    old=baseline_versions(contract).get((row["package"],row["architecture"]))
    if old is not None and subprocess.run(["dpkg","--compare-versions",row["version"],"gt",old],timeout=10).returncode:
        raise ValueError("Built binary is not a strict upgrade: "+row["package"])


def load(path,source,version):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or not 0<path.stat().st_size<=65536:
        raise ValueError("Invalid target contract file")
    return validate(json.loads(path.read_text(encoding="utf-8")),source,version)


def os_identity(path="/etc/os-release"):
    result={}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        key,sep,value=line.partition("=")
        if sep and key in ("ID","VERSION_ID"):
            if key in result:
                raise ValueError("Duplicate OS identity")
            result[key]=value.strip('"').strip("'")
    return result.get("ID"),result.get("VERSION_ID")


def match_builder(data,identity,arch):
    if identity!=(data["distribution"],data["release"]) or arch!=data["architecture"]:
        raise ValueError("Builder distribution, release or architecture differs from target")


def coverage(data,binaries):
    expected={(r["package"],r["architecture"]) for r in data["required_binaries"]}
    actual={(r["package"],r["architecture"]) for r in binaries}
    def rows(items):
        return [{"package":p,"architecture":a} for p,a in sorted(items)]
    return {"status":"complete" if expected<=actual else "required_outputs_missing",
            "required_count":len(expected),"matched_count":len(expected&actual),
            "missing":rows(expected-actual),"additional":rows(actual-expected),
            "additional_installation_authorized":False}
