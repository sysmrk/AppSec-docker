"""Generic image-to-source build contract; not an authorization or fix verdict."""
import json
from pathlib import Path
import re

NAME=re.compile(r"[a-z0-9][a-z0-9+.-]{0,127}")
VERSION=re.compile(r"[0-9][A-Za-z0-9.+:~-]{0,191}")
ARCH=re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
IMAGE=re.compile(r"sha256:[a-f0-9]{64}")


def validate(data,source,version):
    keys={"schema","target_image_id","distribution","release","architecture",
          "source","source_version","required_binaries"}
    if not isinstance(data,dict) or set(data)!=keys or data["schema"]!="appsec.source-build-target/v1":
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
    for r in rows:
        if not isinstance(r,dict) or set(r)!={"package","architecture"}:
            raise ValueError("Invalid required binary identity")
        p,a=r["package"],r["architecture"]
        if not isinstance(p,str) or not NAME.fullmatch(p) or a not in (arch,"all") or (p,a) in seen:
            raise ValueError("Invalid or duplicate required binary identity")
        seen.add((p,a))
    return data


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
