"""Bounded Debian Sources reference review. Not a binary or remediation verdict."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from collections import Counter

from . import fix_discovery as vendor, job_watch

BASE = "https://sources.debian.org/api/src/"
HOST = Path("/vendor-snapshots/debian-sources")
MAX_BYTES = 1024 * 1024
MAX_SOURCES = 4
TTL = 6 * 3600
NAME = re.compile(r"[a-z0-9][a-z0-9+.-]{0,127}")


def compare(source, installed, release, data):
    if not NAME.fullmatch(source) or not vendor.VERSION.fullmatch(installed):
        raise ValueError("Invalid source identity")
    if release not in vendor.RELEASES or not isinstance(data,dict) or data.get("package") != source:
        raise ValueError("Reference package or release mismatch")
    suite = vendor.RELEASES[release]
    allowed = {suite,suite+"-updates",suite+"-security",suite+"-backports"}
    versions = data.get("versions")
    if not isinstance(versions,list) or not 0 < len(versions) <= 512:
        raise ValueError("Invalid reference versions")
    newest = {}
    for entry in versions:
        if not isinstance(entry,dict):
            raise ValueError("Invalid reference entry")
        v, suites = entry.get("version"), entry.get("suites")
        if not isinstance(v,str) or not vendor.VERSION.fullmatch(v) or not isinstance(suites,list) or any(not isinstance(s,str) for s in suites):
            raise ValueError("Invalid reference version or suite")
        if entry.get("area") != "main":
            continue
        for name in allowed.intersection(suites):
            if name not in newest or vendor.ge(v,newest[name]):
                newest[name] = v
    higher = any(not vendor.ge(installed,v) for v in newest.values())
    return {"newest_by_suite":newest,"status":"newer_source_listed" if higher else
            "no_newer_source_observed" if newest else "suite_coverage_unavailable"}


def read(path):
    with path.open("rb") as stream:
        age = time.time() - os.fstat(stream.fileno()).st_mtime
        if not 0 <= age < TTL:
            raise ValueError("Reference snapshot stale")
        raw = stream.read(MAX_BYTES+1)
    if not raw or len(raw)>MAX_BYTES:
        raise ValueError("Reference size invalid")
    return raw


def reference(source, release, installed_versions):
    if not NAME.fullmatch(source):
        raise ValueError("Invalid source name")
    url=BASE+source+"/"
    try:
        raw=read(HOST/(source+".json"))
        data=json.loads(raw)
        results={v:compare(source,v,release,data) for v in installed_versions}
        origin="operator_host_snapshot"
    except (OSError,ValueError):
        from . import advisory_transport
        with tempfile.TemporaryDirectory(prefix="appsec-debsources-") as tmp:
            path=Path(tmp)/"reference.json"
            advisory_transport.fetch(url,path,max_bytes=MAX_BYTES,connect_timeout=4,max_time=8)
            raw=read(path)
            data=json.loads(raw)
            results={v:compare(source,v,release,data) for v in installed_versions}
        origin="worker_https_download"
    return results,{"url":url,"sha256":hashlib.sha256(raw).hexdigest(),"origin":origin}


def review(rows, release):
    if os.getenv("APPSEC_V5_ARCHIVE_REFERENCE","false").lower()!="true":
        return {"status":"disabled"}
    counts=Counter()
    source_counts=Counter()
    for row in rows:
        after=row.get("after_identity")
        n=row.get("after_occurrences",0)
        if (row.get("assessment")=="identity_or_coverage_unknown" or not after or
                len(after)!=4 or not n or not isinstance(after[1],str) or
                not NAME.fullmatch(after[1]) or not isinstance(after[2],str) or
                not vendor.VERSION.fullmatch(after[2])):
            continue
        counts[(after[1],after[2])]+=n
        source_counts[after[1]]+=n
    selected=sorted(source_counts,key=lambda s:(-source_counts[s],s))[:MAX_SOURCES]
    out=[]
    for source in selected:
        job_watch.checkpoint()
        identities=sorted(v for s,v in counts if s==source)
        try:
            results,evidence=reference(source,release,identities)
        except (OSError,ValueError,TypeError,subprocess.SubprocessError):
            results={v:{"status":"reference_unavailable"} for v in identities}
            evidence={"url":BASE+source+"/"}
        for installed in identities:
            out.append({"source":source,"installed":installed,"occurrences":counts[(source,installed)],
                        **results[installed],**evidence})
    return {"status":"observed" if out and all(r["status"]!="reference_unavailable" for r in out) else
            "partial_or_unavailable","rows":out,"selected_sources":len(selected),
            "unselected_sources":len(source_counts)-len(selected),
            "publication_authorized":False,"verified_fix_count":None}
