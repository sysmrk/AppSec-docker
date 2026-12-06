"""NGINX official upstream security advisory ranges, evidence only."""
from html.parser import HTMLParser
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile
import time
from . import advisory_transport, job_watch

URL="https://nginx.org/en/security_advisories.html"
HOST=Path("/vendor-snapshots/nginx-security.html")
CACHE=Path("/optimization/v5-upstream/nginx-security.html")
TTL=21600
LIMIT=2*1024*1024
CVE=re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")
VER=r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
DEB=re.compile(r"(?:(?:0|[1-9][0-9]*):)?("+VER+r")-[A-Za-z0-9.+~]+")


class AdvisoryParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack=[]
        self.entries=[]
    def handle_starttag(self,tag,attrs):
        if tag=="li":
            self.stack.append([])
        elif tag in ("br","p") and self.stack:
            self.stack[-1].append("\n")
    def handle_endtag(self,tag):
        if tag=="li" and self.stack:
            self.entries.append("".join(self.stack.pop()))
        elif tag=="p" and self.stack:
            self.stack[-1].append("\n")
    def handle_data(self,data):
        if self.stack:
            self.stack[-1].append(data)


def parse(data):
    parser=AdvisoryParser()
    parser.feed(data.decode("utf-8"))
    parser.close()
    records={}
    for entry in parser.entries:
        ids=set(CVE.findall(entry))
        if len(ids)!=1:
            continue
        fixed=re.findall(r"^\s*Not vulnerable:\s*([^\r\n]+)",entry,re.M)
        affected=re.findall(r"^\s*Vulnerable:\s*([^\r\n]+)",entry,re.M)
        if len(fixed)!=1 or len(affected)!=1:
            continue
        ident=next(iter(ids))
        row=(fixed[0].strip(),affected[0].strip())
        if ident in records:
            records[ident]=None
        else:
            records[ident]=row
    if not records:
        raise ValueError("No compatible nginx advisories")
    return records


def version(value):
    if not re.fullmatch(VER,value):
        raise ValueError("Invalid nginx version")
    return tuple(map(int,value.split(".")))


def affected(record,target):
    if not record:
        return None
    fixed,ranges=record
    try:
        # '+' is a threshold within the explicit release line only.
        # It must not be used to declare a separate branch fixed.
        known=[]
        for item in fixed.split(","):
            m=re.fullmatch("("+VER+r")(\+)?",item.strip())
            if not m:
                return None
            v=version(m[1])
            known.append(target==v or bool(m[2] and target[:2]==v[:2] and target>=v))
        hits=[]
        for item in ranges.split(","):
            m=re.fullmatch("("+VER+")(?:-("+VER+"))?",item.strip())
            if not m:
                return None
            lo,hi=version(m[1]),version(m[2] or m[1])
            if hi<lo:
                return None
            hits.append(lo<=target<=hi)
        # Vendor lists fixed stable releases inside a broad affected
        # mainline range. Explicit same-branch exclusions take precedence.
        if any(known):
            return False
        return True if any(hits) else None
    except (ValueError,TypeError):
        return None


def read(path):
    if path.is_symlink() or not path.is_file() or not 0<=time.time()-path.stat().st_mtime<TTL:
        raise ValueError("Missing or stale nginx snapshot")
    with path.open("rb") as stream:
        raw=stream.read(LIMIT+1)
    if not raw or len(raw)>LIMIT:
        raise ValueError("Invalid nginx snapshot size")
    return parse(raw),hashlib.sha256(raw).hexdigest()


class Review:
    def __init__(self):
        self.loaded=False
        self.snapshot=None
        self.network_attempts=0

    def load(self):
        if self.loaded:
            return self.snapshot
        self.loaded=True
        for path,origin in ((HOST,"operator_host_snapshot"),(CACHE,"worker_https_cache")):
            try:
                self.snapshot=(*read(path),origin)
                return self.snapshot
            except (OSError,ValueError):
                pass
        path=None
        try:
            job_watch.checkpoint()
            CACHE.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=CACHE.parent,delete=False) as tmp:
                path=Path(tmp.name)
            self.network_attempts+=1
            advisory_transport.fetch(URL,path,max_bytes=LIMIT,connect_timeout=5,max_time=15)
            self.snapshot=(*read(path),"worker_https_download")
            path.replace(CACHE)
        except (OSError,ValueError,subprocess.SubprocessError):
            self.snapshot=None
        finally:
            if path:
                path.unlink(missing_ok=True)
        return self.snapshot

    def compare(self,row):
        old,new=row.get("before_identity"),row.get("after_identity")
        if (not old or not new or old[1]!="nginx" or new[1]!="nginx"
                or not row.get("after_occurrences") or row.get("assessment")=="identity_or_coverage_unknown"):
            return None
        a,b=DEB.fullmatch(old[2]),DEB.fullmatch(new[2])
        if not a or not b:
            return None
        snapshot=self.load()
        if not snapshot:
            return None
        records,digest,origin=snapshot
        record=records.get(row["advisory_id"])
        before,after=affected(record,version(a[1])),affected(record,version(b[1]))
        if before is None or after is None:
            return None
        category={(True,False):"UPSTREAM_REMEDIATION_LEAD",(True,True):"UPSTREAM_BOTH_AFFECTED",
                  (False,True):"UPSTREAM_NEW_EXPOSURE_LEAD",(False,False):"UPSTREAM_NEITHER_AFFECTED_REVIEW"}[(before,after)]
        return {"feed_sha256":digest,"feed_origin":origin,"upstream_before":a[1],"upstream_after":b[1],
                "advisory":{"category":category,"original_affected":before,"candidate_affected":after,
                            "url":URL,"source":"NGINX official security advisory list"}}
