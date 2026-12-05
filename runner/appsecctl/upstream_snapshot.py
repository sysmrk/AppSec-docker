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
        subprocess.run(["curl","--disable","--fail","--silent","--show-error",
            "--proto","=https","--connect-timeout","10","--max-time","40",
            "--max-filesize",str(MAX_BYTES),"--output",str(path),URL],
            check=True,timeout=45,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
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
