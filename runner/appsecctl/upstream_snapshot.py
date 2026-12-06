"""Independent curl advisory snapshot; never used to suppress Trivy results."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from . import job_watch

URL="https://curl.se/docs/vuln.json"
TTL=6*3600
MAX_BYTES=16*1024*1024
HOST=Path("/vendor-snapshots/curl-vuln.json")
ROOT=Path("/optimization/v5-upstream")
# Avoid a network timeout per candidate/alternative rank in one worker process.
_last_failure=0.0


def read(path):
    with path.open("rb") as stream:
        if not 0<=time.time()-os.fstat(stream.fileno()).st_mtime<TTL:
            raise ValueError("Upstream snapshot stale")
        data=stream.read(MAX_BYTES+1)
    if not data or len(data)>MAX_BYTES:
        raise ValueError("Upstream snapshot size invalid")
    feed=json.loads(data)
    if not isinstance(feed,list) or not any(isinstance(v,dict) and
            isinstance(v.get("database_specific"),dict) and
            v["database_specific"].get("package")=="curl" for v in feed):
        raise ValueError("Unexpected curl advisory schema")
    return data,feed


def curl_feed():
    global _last_failure
    root=ROOT
    dest=root/"curl-vuln.json"
    for path,origin in ((HOST,"operator_host_snapshot"),(dest,"worker_https_cache")):
        try:
            data,feed=read(path)
            return data,feed,origin
        except (OSError,ValueError):
            pass
    if _last_failure and time.monotonic()-_last_failure<300:
        raise ValueError("Recent upstream transfer failure")
    job_watch.checkpoint()
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=root,delete=False) as tmp:
        path=Path(tmp.name)
    try:
        from . import advisory_transport
        advisory_transport.fetch(URL,path,max_bytes=MAX_BYTES,connect_timeout=10,max_time=40)
        job_watch.checkpoint()
        data,feed=read(path)
        path.replace(dest)
        _last_failure=0.0
        return data,feed,"worker_https_download"
    except (OSError,ValueError,subprocess.SubprocessError):
        _last_failure=time.monotonic()
        raise
    finally:
        path.unlink(missing_ok=True)


class CurlResidualReview:
    """Compare actual installed identities even if no trial catalog or archive exists."""
    def __init__(self):
        self.loaded=False
        self.snapshot=None

    def compare(self,row):
        import hashlib
        import re
        from . import upstream_curl
        before,after=row.get("before_identity"),row.get("after_identity")
        if (not before or not after or before[1]!="curl" or after[1]!="curl"
                or not row.get("after_occurrences") or row.get("assessment")=="identity_or_coverage_unknown"):
            return None
        a,b=(re.fullmatch(r"(\d+\.\d+\.\d+)-[A-Za-z0-9.+~]+",x[2]) for x in (before,after))
        if not a or not b:
            return None
        if not self.loaded:
            self.loaded=True
            try:
                raw,feed,origin=curl_feed()
                self.snapshot=(hashlib.sha256(raw).hexdigest(),feed,origin)
            except (OSError,ValueError,TypeError,subprocess.SubprocessError):
                return None
        if not self.snapshot:
            return None
        digest,feed,origin=self.snapshot
        ident=row["advisory_id"]
        matches=[v for v in feed if isinstance(v,dict) and
                 (v.get("database_specific") or {}).get("package")=="curl" and ident in (v.get("aliases") or [])]
        if len(matches)!=1:
            return None
        try:
            old,new=(upstream_curl.affected(matches[0],upstream_curl.version(v)) for v in (a[1],b[1]))
        except (ValueError,TypeError,AttributeError,KeyError):
            return None
        if old is None or new is None:
            return None
        category={(True,False):"UPSTREAM_REMEDIATION_LEAD",(True,True):"UPSTREAM_BOTH_AFFECTED",
                  (False,True):"UPSTREAM_NEW_EXPOSURE_LEAD",(False,False):"UPSTREAM_NEITHER_AFFECTED_REVIEW"}[(old,new)]
        return {"feed_sha256":digest,"feed_origin":origin,"upstream_before":a[1],"upstream_after":b[1],
                "advisory":{"category":category,"original_affected":old,"candidate_affected":new,
                            "url":"https://curl.se/docs/"+ident+".html","source":"curl official vulnerability feed",
                            **upstream_curl.advisory_metadata(matches[0])}}
