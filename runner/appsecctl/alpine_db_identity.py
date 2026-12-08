"""Read-only native Alpine identity and version comparison, no repository changes."""
from collections import defaultdict
import re
from urllib.parse import urlsplit

from . import apt_optimization as apt

NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9+_.-]{0,127}")
VERSION=re.compile(r"[0-9][A-Za-z0-9+_.~-]{0,191}")
RELEASES=("3.22","3.23","3.24")
ARCHES=("x86_64","noarch")
VIRTUAL=re.compile(r"\.[A-Za-z0-9][A-Za-z0-9+_.-]{0,126}")

def virtual_name(name):
    return isinstance(name,str) and VIRTUAL.fullmatch(name) is not None


def package_index(target):
    rows=defaultdict(set)
    for p in target.get("Packages") or []:
        name,source,v,sv,arch=(p.get(k) for k in ("Name","SrcName","Version","SrcVersion","Arch"))
        # APK-generated virtual groups have no origin. Retain their
        # identity for exact inventory reconciliation, not advisory lookup.
        if (virtual_name(name) and source in (None,"") and sv in (None,"",v)
                and arch=="noarch" and isinstance(v,str) and VERSION.fullmatch(v)
                and not any(p.get(k) for k in ("Epoch","Release","SrcEpoch","SrcRelease"))):
            rows[name].add((v,"",v,arch))
            continue
        if (not all(isinstance(x,str) and NAME.fullmatch(x) for x in (name,source))
                or not all(isinstance(x,str) and VERSION.fullmatch(x) for x in (v,sv))
                or arch not in ARCHES or v!=sv
                or any(p.get(k) for k in ("Epoch","Release","SrcEpoch","SrcRelease"))):
            raise ValueError("Unsupported Alpine scanner package identity")
        rows[name].add((v,source,sv,arch))
    if not rows or any(len(v)!=1 for v in rows.values()):
        raise ValueError("Missing or ambiguous Alpine scanner inventory")
    return rows


def repositories(text,release):
    # Trivy prefers repository stream over os-release. Do not apply release
    # thresholds to mixed streams, edge, local indexes or tagged repositories.
    found=False
    for line in text.splitlines():
        line=line.strip()
        if not line or line.startswith("#"):
            continue
        url=urlsplit(line)
        if (url.scheme not in ("http","https") or not url.hostname or url.username or url.password
                or url.query or url.fragment or any(c.isspace() for c in line)
                or not re.search(r"/v"+re.escape(release)+r"/(?:main|community)/?$",url.path)):
            raise ValueError("Mixed or unsupported Alpine repository stream")
        found=True
    if not found:
        raise ValueError("Alpine repository stream unavailable")


def native_inventory(image,release):
    output=apt.container(image,r'''
export LC_ALL=C
test "$(cut -d. -f1,2 /etc/alpine-release)" = "$1"
test "$(apk --print-arch)" = x86_64
awk '/^P:/{p=substr($0,3)} /^V:/{v=substr($0,3)} /^A:/{a=substr($0,3)} /^o:/{o=substr($0,3)} /^T:/{virtual=(substr($0,3)=="virtual meta package")}
  /^$/{if(p!=""){print p "\t" v "\t" o "\t" a "\t" (virtual?1:0)};p=v=a=o="";virtual=0} END{if(p!=""){print p "\t" v "\t" o "\t" a "\t" (virtual?1:0)}}' /lib/apk/db/installed
echo '@@REPOSITORIES'
cat /etc/apk/repositories
''',[release])
    lines=output.split("\n@@REPOSITORIES\n")
    if len(lines)!=2:
        raise ValueError("Missing Alpine repository evidence")
    repositories(lines[1],release)
    rows=defaultdict(set)
    for line in lines[0].splitlines():
        parts=line.split("\t")
        if len(parts) not in (4,5):
            raise ValueError("Invalid native APK inventory row")
        name,v,source,arch=parts[:4]
        virtual=(len(parts)==5 and parts[4]=="1" and virtual_name(name)
                 and not source and arch=="noarch")
        if (not (virtual or (NAME.fullmatch(name) and NAME.fullmatch(source)))
                or not VERSION.fullmatch(v) or arch not in ARCHES or name in rows):
            raise ValueError("Invalid native APK origin identity")
        rows[name].add((v,source,v,arch))
    if not rows:
        raise ValueError("Empty native APK inventory")
    return rows


def comparison(image,pairs):
    """Batch native apk ordering in the verified image, never shell interpolation."""
    pairs=sorted(set(pairs))
    if len(pairs)>12000 or any(not all(isinstance(x,str) and VERSION.fullmatch(x) for x in p) for p in pairs):
        raise ValueError("Invalid or excessive APK version comparison input")
    results={}
    for i in range(0,len(pairs),128):
        batch=pairs[i:i+128]
        out=apt.container(image,r'''
export LC_ALL=C
while test "$#" -gt 0; do
    apk version -t "$1" "$2"
    shift 2
done
''',[v for pair in batch for v in pair],timeout=120).splitlines()
        if len(out)!=len(batch) or any(v not in ("<","=",">") for v in out):
            raise ValueError("Invalid native APK version comparison")
        results.update(zip(batch,out))
    def ge(a,b):
        if (a,b) not in results:
            raise ValueError("Unbound APK version comparison")
        return results[(a,b)] in ("=",">")
    return ge
