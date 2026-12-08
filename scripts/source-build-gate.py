"""Lab-only binary build gate. No exported artifact or installed fix proof."""
import hashlib
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess

MAX_DEBS = 128
MAX_DEB_BYTES = 512 * 1024 * 1024
NAME = re.compile(r"[a-z0-9][a-z0-9+.-]{0,127}")
VERSION = re.compile(r"[0-9][A-Za-z0-9.+:~-]{0,191}")
ARCH = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")


def environment():
    return {"PATH":"/usr/bin:/bin","HOME":"/tmp","LANG":"C.UTF-8",
            "DEB_BUILD_OPTIONS":"parallel=2","DEB_BUILD_PROFILES":"",
            "DPKG_COLORS":"never"}


def run(args, cwd, timeout):
    return subprocess.run(args,cwd=cwd,env=environment(),timeout=timeout,
                          stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode


def inspect_deb(path, source, version, arch, *, source_version=None):
    if not stat.S_ISREG(path.lstat().st_mode) or not 0 < path.stat().st_size <= MAX_DEB_BYTES:
        raise ValueError("Invalid binary archive")
    info = subprocess.run(["dpkg-deb","-f",str(path),"Package","Version","Architecture","Source"],
                          capture_output=True,text=True,check=True,timeout=15,env=environment()).stdout
    fields={}
    for line in info.splitlines():
        key,sep,value=line.partition(": ")
        if not sep or key in fields:
            raise ValueError("Malformed binary metadata")
        fields[key]=value
    name=fields.get("Package","")
    source_field=fields.get("Source",name)
    binary=fields.get("Version","")
    match=re.fullmatch(r"([a-z0-9][a-z0-9+.-]*)(?: \(([^()]+)\))?",source_field)
    actual_source_version=(match[2] or binary) if match else None
    if (not NAME.fullmatch(name) or not VERSION.fullmatch(binary)
            or (version is not None and binary!=version)
            or fields.get("Architecture") not in (arch,"all") or not match
            or match[1]!=source or actual_source_version!=(source_version if source_version is not None else version)):
        raise ValueError("Unexpected binary package identity")
    h=hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda:stream.read(1024*1024),b""):
            h.update(block)
    return {"package":name,"version":binary,"architecture":fields["Architecture"],
            "source":source,**({"source_version":actual_source_version} if source_version is not None else {}),"file":path.name,"sha256":h.hexdigest(),"bytes":path.stat().st_size}


def build(target, work, source, version, patches, contract):
    if os.getuid()!=65534:
        raise ValueError("Build requires the disposable unprivileged sandbox")
    result={"status":"blocked","build_attempted":False,"binaries":[],
            "binary_exported":False,"verified_fix_count":None,"publication_authorized":False}
    if not NAME.fullmatch(source) or not VERSION.fullmatch(version):
        raise ValueError("Invalid source identity")
    if not patches or any(p["status"]!="applied_to_disposable_source" for p in patches):
        return {**result,"reason":"Incomplete patch application"}
    # Distinct local version prevents confusion with the official unmodified archive.
    gate=runpy.run_path(str(Path(__file__).resolve().parent/"source-build-target.py"))
    local=gate["local_source_version"](contract)
    if not VERSION.fullmatch(local):
        raise ValueError("Local version exceeds limit")
    try:
        arch=subprocess.run(["dpkg","--print-architecture"],check=True,capture_output=True,
                            text=True,timeout=10,env=environment()).stdout.strip()
        if not ARCH.fullmatch(arch):
            raise ValueError("Invalid build architecture")
        gate=runpy.run_path(str(Path(__file__).resolve().parent/"source-build-target.py"))
        gate["match_builder"](contract,gate["os_identity"](),arch)
        result["target_image_id"]=contract["target_image_id"]
        result["target_inventory_origin"]="operator_supplied_not_independently_verified"
        changelog=target/"debian/changelog"
        if changelog.is_symlink() or not changelog.is_file() or changelog.stat().st_size>16*1024*1024:
            raise ValueError("Invalid source changelog")
        old=changelog.read_text(encoding="utf-8")
        if not old.startswith(source+" ("+version+") "):
            raise ValueError("Source changelog does not match verified identity")
        header=(source+" ("+local+") UNRELEASED; urgency=medium\n\n"
                "  * Disposable AppSec patch trial; not an official distribution build.\n\n"
                " -- AppSec Lab <lab@example.invalid>  Sun, 06 Dec 2026 00:00:00 +0000\n\n")
        changelog.write_text(header+old,encoding="utf-8")
        if run(["dpkg-checkbuilddeps"],target,30):
            return {**result,"reason":"Build dependencies unavailable in preloaded image"}
        if list(work.glob("*.deb")):
            raise ValueError("Unexpected pre-existing binary archives")
        result["build_attempted"]=True
        if run(["dpkg-buildpackage","-b","-us","-uc","-j2"],target,1200):
            return {**result,"status":"failed","reason":"dpkg-buildpackage failed"}
        files=sorted(work.glob("*.deb"))
        if not 1<=len(files)<=MAX_DEBS:
            raise ValueError("Unexpected binary count")
        binaries=[inspect_deb(p,source,None,arch,source_version=local) if gate["mixed_versions"](contract)
                  else inspect_deb(p,source,local,arch) for p in files]
        for row in binaries:
            gate["check_output_version"](contract,row)
        if len({(p["package"],p["architecture"]) for p in binaries})!=len(binaries):
            raise ValueError("Duplicate output package identity")
        coverage=gate["coverage"](contract,binaries)
        return {**result,"status":"built" if coverage["status"]=="complete" else "required_outputs_missing",
                "local_version":local,"architecture":arch,"binaries":binaries,"required_output_coverage":coverage}
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        return {**result,"status":"failed","reason":type(exc).__name__}
