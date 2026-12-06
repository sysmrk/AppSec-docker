"""OpenSSL CNA CVE 5 records are upstream range evidence, not Debian fix proof."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time
from . import advisory_transport, job_watch

ORG="3a12439a-ef3a-4c79-92e6-6081a721f1e5"
BASE="https://cveawg.mitre.org/api/cve/"
CVE=re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")
SEM=re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
DEBIAN=re.compile(r"((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))-[A-Za-z0-9.+~]+")
MAX_BYTES=4*1024*1024
TTL=6*3600
HOST=Path("/vendor-snapshots/openssl-cna")
CACHE=Path("/optimization/v5-upstream/openssl-cna")


def version(s):
    if not isinstance(s,str) or not SEM.fullmatch(s):
        raise ValueError("Unsupported OpenSSL version format")
    return tuple(map(int,s.split(".")))


def affected(record,ident,target):
    """Only explicit OpenSSL-published numeric semver ranges, fail closed."""
    meta=record.get("cveMetadata") or {}
    cna=(record.get("containers") or {}).get("cna") or {}
    if (record.get("dataType")!="CVE_RECORD" or not str(record.get("dataVersion","")).startswith("5.")
            or meta.get("state")!="PUBLISHED" or meta.get("cveId")!=ident
            or meta.get("assignerOrgId")!=ORG or (cna.get("providerMetadata") or {}).get("orgId")!=ORG):
        return None
    blocks=[b for b in cna.get("affected") or [] if isinstance(b,dict)
            and b.get("vendor")=="OpenSSL" and b.get("product")=="OpenSSL"]
    if len(blocks)!=1:
        return None
    block=blocks[0]
    if any(block.get(k) for k in ("platforms","modules","programFiles","programRoutines","packageName","cpes")):
        return None
    if block.get("defaultStatus") not in ("affected","unaffected","unknown"):
        return None
    ranges=block.get("versions")
    if not isinstance(ranges,list) or not ranges:
        return None
    states=set()
    try:
        for v in ranges:
            if (not isinstance(v,dict) or v.get("changes")
                    or v.get("status") not in ("affected","unaffected","unknown")):
                return None
            # Real CNA records include pre-3.0 letter-suffixed release lines
            # alongside semver. Skip ONLY explicitly bounded legacy 1.x ranges
            # that provably cannot contain a numeric 3.x+ target.
            if v.get("versionType")=="custom" and target[0]>=3:
                legacy_upper=v.get("lessThan") or v.get("lessThanOrEqual")
                if ("lessThan" in v) != ("lessThanOrEqual" in v) and all(
                    isinstance(x,str) and re.fullmatch(r"1\\.[01]\\.[0-9]+[a-z]*",x)
                    for x in (v.get("version"),legacy_upper)):
                    continue
                return None
            lower=version(v["version"])
            if "lessThan" in v and "lessThanOrEqual" in v:
                return None
            if "lessThan" in v or "lessThanOrEqual" in v:
                if v.get("versionType")!="semver":
                    return None
                inclusive="lessThanOrEqual" in v
                upper=version(v["lessThanOrEqual"] if inclusive else v["lessThan"])
                if upper<lower or (upper==lower and not inclusive):
                    return None
                hit=lower<=target and (target<=upper if inclusive else target<upper)
            else:
                hit=target==lower
            if hit:
                states.add(v["status"])
    except (ValueError,TypeError,KeyError):
        return None
    if len(states)>1:
        return None
    state=next(iter(states),block["defaultStatus"])
    return {"affected":True,"unaffected":False,"unknown":None}[state]


def read(path):
    if path.is_symlink() or not path.is_file() or not 0<=time.time()-path.stat().st_mtime<TTL:
        raise ValueError("CNA snapshot unavailable or stale")
    with path.open("rb") as stream:
        raw=stream.read(MAX_BYTES+1)
    if not raw or len(raw)>MAX_BYTES:
        raise ValueError("CNA snapshot size invalid")
    record=json.loads(raw)
    if not isinstance(record,dict) or record.get("dataType")!="CVE_RECORD":
        raise ValueError("CNA snapshot format invalid")
    return record,hashlib.sha256(raw).hexdigest()


class Review:
    def __init__(self):
        self.deadline=time.monotonic()+40
        self.records={}
        self.network_failed=False
        self.network_attempts=0

    def snapshot(self,ident):
        if not CVE.fullmatch(ident):
            return None
        if ident in self.records:
            return self.records[ident]
        for root,origin in ((HOST,"operator_host_snapshot"),(CACHE,"worker_https_cache")):
            try:
                record,digest=read(root/(ident+".json"))
                self.records[ident]=(record,digest,origin)
                return self.records[ident]
            except (OSError,ValueError):
                pass
        self.records[ident]=None
        if self.network_failed or self.network_attempts>=8 or time.monotonic()+8>self.deadline:
            return None
        job_watch.checkpoint()
        self.network_attempts+=1
        path=None
        try:
            CACHE.mkdir(parents=True,mode=0o700,exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=CACHE,delete=False) as tmp:
                path=Path(tmp.name)
            advisory_transport.fetch(BASE+ident,path,max_bytes=MAX_BYTES,connect_timeout=3,max_time=7)
            record,digest=read(path)
            if (record.get("cveMetadata") or {}).get("cveId")!=ident:
                raise ValueError("CNA response identity mismatch")
            path.replace(CACHE/(ident+".json"))
            self.records[ident]=(record,digest,"worker_https_download")
        except subprocess.CalledProcessError as exc:
            # Missing CVE is not a network-wide outage; transport errors are.
            if exc.returncode!=22:
                self.network_failed=True
        except (OSError,ValueError,subprocess.SubprocessError):
            self.network_failed=True
        finally:
            if path:
                path.unlink(missing_ok=True)
        return self.records[ident]

    def compare(self,row):
        before,after=row.get("before_identity"),row.get("after_identity")
        if (not before or not after or before[1]!="openssl" or after[1]!="openssl"
                or not row.get("after_occurrences") or row.get("assessment")=="identity_or_coverage_unknown"):
            return None
        a,b=DEBIAN.fullmatch(before[2]),DEBIAN.fullmatch(after[2])
        if not a or not b:
            return None
        ident=row["advisory_id"]
        snapshot=self.snapshot(ident)
        if not snapshot:
            return None
        record,digest,origin=snapshot
        try:
            old,new=affected(record,ident,version(a[1])),affected(record,ident,version(b[1]))
        except (AttributeError,TypeError,ValueError,KeyError):
            return None
        if old is None or new is None:
            return None
        category={(True,False):"UPSTREAM_REMEDIATION_LEAD",(True,True):"UPSTREAM_BOTH_AFFECTED",
                  (False,True):"UPSTREAM_NEW_EXPOSURE_LEAD",(False,False):"UPSTREAM_NEITHER_AFFECTED_REVIEW"}[(old,new)]
        return {"feed_sha256":digest,"feed_origin":origin,"upstream_before":a[1],"upstream_after":b[1],
                "advisory":{"category":category,"original_affected":old,"candidate_affected":new,
                            "url":BASE+ident,"source":"OpenSSL CNA CVE 5 record"}}
