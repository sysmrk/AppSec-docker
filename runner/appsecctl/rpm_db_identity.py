"""Read-only EL9 binary/module identity and RPM EVR ordering."""
from collections import defaultdict
import re
from . import apt_optimization as apt

FAMILIES={"alma":"almalinux","rocky":"rocky","oracle":"ol","redhat":"rhel"}
NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9+_.-]{0,127}")
PART=r"[A-Za-z0-9][A-Za-z0-9+_.~^]{0,191}"
VERSION=re.compile(r"(?:[0-9]+:)?"+PART+"-"+PART)
KEY=re.compile(r"(?:(?:[A-Za-z0-9][A-Za-z0-9+_.-]{0,127}):(?:[A-Za-z0-9][A-Za-z0-9+_.-]{0,127})::)?[A-Za-z0-9][A-Za-z0-9+_.-]{0,127}")
ARCHES=("x86_64","noarch")


def split(value):
    if not isinstance(value,str) or not VERSION.fullmatch(value):
        raise ValueError("Invalid RPM EVR")
    epoch,sep,rest=value.partition(":")
    if not sep:
        epoch,rest="0",value
    version,release=rest.rsplit("-",1)
    return epoch,version,release


def evr(epoch,version,release):
    if type(epoch) is not int or epoch<0 or not isinstance(version,str) or not isinstance(release,str):
        raise ValueError("Invalid RPM EVR")
    value=(str(epoch)+":" if epoch else "")+version+"-"+release
    split(value)
    return value


def key(name,label,release):
    if not isinstance(name,str) or not NAME.fullmatch(name):
        raise ValueError("Invalid RPM name")
    if not label:
        if ".module_el" in release:
            raise ValueError("Missing RPM module label")
        return name
    if not isinstance(label,str) or len(label.split(":"))<3:
        raise ValueError("Invalid RPM module label")
    value=":".join(label.split(":")[:2])+"::"+name
    if not KEY.fullmatch(value):
        raise ValueError("Invalid RPM module namespace")
    return value


def package_index(target):
    family=target.get("Type")
    rows=defaultdict(set)
    for p in target.get("Packages") or []:
        name=p.get("Name")
        if name=="gpg-pubkey":
            continue
        version=evr(p.get("Epoch",0),p.get("Version"),p.get("Release"))
        arch=p.get("Arch")
        if arch not in ARCHES:
            raise ValueError("Unsupported RPM architecture")
        k=key(name,"" if family=="oracle" else p.get("Modularitylabel",""),p["Release"]) if family!="oracle" else oracle_key(name)
        rows[name].add((version,k,version,arch))
    if not rows or any(len(v)!=1 for v in rows.values()):
        raise ValueError("Missing or ambiguous RPM package identities")
    return rows


def native_inventory(image,family):
    output=apt.container(image,"export LC_ALL=C; . /etc/os-release; test \"$ID\" = \"$1\"; test \"${VERSION_ID%%.*}\" = 9; test \"$(uname -m)\" = x86_64; rpm -qa --qf \"$2\"",
        [FAMILIES[family],r"%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{MODULARITYLABEL}\n"])
    rows=defaultdict(set)
    for line in output.splitlines():
        name,e,v,r,a,label=line.split("\t")
        if name=="gpg-pubkey":
            continue
        if not e.isdigit() or a not in ARCHES or name in rows:
            raise ValueError("Invalid or ambiguous native RPM identity")
        version=evr(int(e),v,r)
        k=oracle_key(name) if family=="oracle" else key(name,"" if label=="(none)" else label,r)
        rows[name].add((version,k,version,a))
    if not rows:
        raise ValueError("Empty native RPM inventory")
    return rows


def oracle_key(name):
    if not isinstance(name,str) or not NAME.fullmatch(name):
        raise ValueError("Invalid Oracle binary name")
    return name


def flavor(value):
    value=value.lower()
    if value.endswith("_fips"):
        return "fips"
    if any(part.startswith("ksplice") for part in value.split(".")):
        return "ksplice"
    return "normal"


def advisory_entries(raw,family,arch,installed=None):
    if not isinstance(raw,dict):
        raise ValueError("Malformed RPM advisory")
    entries=raw.get("Entries")
    if not entries:
        # Oracle's legacy primary value has no architecture binding.
        if family in ("oracle","redhat"):
            return [{"UnsupportedRPM":True}]
        return [raw]
    if family not in ("rocky","oracle","redhat") or not isinstance(entries,list):
        return [{"UnsupportedRPM":True}]
    selected=[]
    for entry in entries:
        if not isinstance(entry,dict) or not isinstance(entry.get("Arches"),list) or not all(isinstance(a,str) for a in entry["Arches"]):
            return [{"UnsupportedRPM":True}]
        if arch in entry["Arches"] or (family=="redhat" and (not entry["Arches"] or arch=="noarch")):
            if family=="oracle":
                fixed=entry.get("FixedVersion")
                if not isinstance(fixed,str) or not VERSION.fullmatch(fixed) or not installed:
                    return [{"UnsupportedRPM":True}]
                if flavor(fixed)!=flavor(split(installed)[2]):
                    continue
            selected.append({k:v for k,v in entry.items() if k!="Arches"})
    return selected


def comparison(image,pairs):
    pairs=sorted(set(pairs))
    if len(pairs)>12000:
        raise ValueError("Excessive RPM comparison input")
    results={}
    for i in range(0,len(pairs),128):
        batch=pairs[i:i+128]
        args=[v for pair in batch for value in pair for v in split(value)]
        script="import sys,rpm\n"+"a=sys.argv[1:]\nassert len(a)%6==0\nfor i in range(0,len(a),6):\n c=rpm.labelCompare(tuple(a[i:i+3]),tuple(a[i+3:i+6]))\n print('=' if c==0 else '>' if c>0 else '<')"
        output=apt.container(image,'exec /usr/bin/python3 -c "$@"',[script,*args],timeout=120).splitlines()
        if len(output)!=len(batch) or any(v not in ("<","=",">") for v in output):
            raise ValueError("Invalid native RPM comparison")
        results.update(zip(batch,output))
    def ge(a,b):
        if (a,b) not in results:
            raise ValueError("Unbound RPM comparison")
        return results[(a,b)] in ("=",">")
    return ge
