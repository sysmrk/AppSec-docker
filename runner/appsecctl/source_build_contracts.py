"""Derive Debian source build contracts from a native-verified image inventory.

Research evidence only. No execution, source authorization or installation.
The caller must have just verified the full scanner/native inventory pair.
"""
from collections import defaultdict
import re
import subprocess

from . import direct_db_review as review, fix_discovery as vendor, scan_evidence


def unavailable(reason):
    return {"status":"unavailable","reason":reason,"publication_authorized":False}


def derive(index, rows, image, release, architecture):
    if release not in ("12","13") or architecture!="amd64" or not re.fullmatch(r"sha256:[a-f0-9]{64}",image):
        raise ValueError("Unsupported source build target platform")
    by_source=defaultdict(set)
    for name, entries in index.items():
        for binary, source, version, arch in entries:
            by_source[source].add((name,arch,version,binary))
    residual=defaultdict(set)
    for row in rows:
        after=row.get("after_identity")
        if (row.get("after_occurrences",0)>0 and row.get("assessment")!="identity_or_coverage_unknown"
                and after and len(after)==4):
            residual[after[1]].add(after[2])
    contracts=[]
    blocked=[]
    for source, versions in sorted(residual.items()):
        entries=by_source.get(source,set())
        installed={v for _,_,v,_ in entries}
        if len(versions)!=1 or versions!=installed:
            blocked.append({"source":source,"reason":"Missing or mixed installed source versions"})
            continue
        version=next(iter(versions))
        if version.endswith(("+appsec1","+zzappsec1")) or any(not vendor.VERSION.fullmatch(binary) for _,_,_,binary in entries):
            blocked.append({"source":source,"reason":"Invalid or previously local-built source version"})
            continue
        identities={(p,a) for p,a,_,_ in entries}
        if (not 1<=len(identities)<=128 or len(identities)!=len(entries)
                or not vendor.NAME.fullmatch(source) or not vendor.VERSION.fullmatch(version)
                or any(not vendor.NAME.fullmatch(p) or ":" in p or a not in (architecture,"all")
                       for p,a in identities)):
            blocked.append({"source":source,"reason":"Unsupported, ambiguous or excessive binary identities"})
            continue
        mixed=any(binary!=version for _,_,_,binary in entries)
        pins={(name,arch):binary for name,arch,_,binary in entries}
        contracts.append({"schema":"appsec.source-build-target/v2" if mixed else "appsec.source-build-target/v1","target_image_id":image,
                          "distribution":"debian","release":release,"architecture":architecture,
                          "source":source,"source_version":version,
                          "required_binaries":[{"package":p,"architecture":a,**({"binary_version":pins[(p,a)]} if mixed else {})} for p,a in sorted(identities)]})
    return {"status":"partial" if blocked else "observed","target_image_id":image,
            "platform":"linux/"+architecture,"contracts":contracts,"blocked":blocked,
            "inventory_origin":"scanner_inventory_matched_native_dpkg",
            "publication_authorized":False}


def from_verified_report(report, result, native_check):
    if (report.get("Metadata",{}).get("OS") or {}).get("Family")!="debian":
        return unavailable("Source build adapter currently supports Debian 12/13 only")
    if native_check.get("matches") is not True:
        return unavailable("Native inventory comparison unavailable")
    try:
        release,target=review.target(report)
        index=vendor.package_index(target)
        if sum(len(v) for v in index.values())!=native_check.get("package_identities"):
            return unavailable("Native inventory count mismatch")
        image=report["_appsec"]["image_id"]
        platform,info=scan_evidence.archive_platform(image)
        if platform!="linux/amd64" or info.get("Id")!=image:
            return unavailable("Source build target currently supports exact linux/amd64 only")
        return derive(index,result.get("rows") or [],image,release,"amd64")
    except (ValueError,TypeError,KeyError,OSError,RuntimeError,subprocess.SubprocessError):
        return unavailable("Cannot establish source build target identity")
