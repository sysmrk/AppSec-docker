"""Red Hat OVAL evidence normalization; no independent vendor fix verdict.

BuildInfo is bound to a verified scanner report, not a signed vendor claim.
Only unchanged resolved CPE unions with identical unmapped keys may support
threshold comparison. Missing individual mappings are exposed separately.
"""
from collections import defaultdict
import re
from . import rpm_db_identity as rpm

DEFAULT=("rhel-9-for-x86_64-baseos-rpms","rhel-9-for-x86_64-appstream-rpms")
KEY=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+:-]{0,255}")
CVE=re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")
RHSA=re.compile(r"RH(?:SA|BA)-[0-9]{4}:[0-9]+")


def contexts(target):
    result={}
    for p in target.get("Packages") or []:
        if p.get("Name")=="gpg-pubkey":
            continue
        key=rpm.key(p["Name"],p.get("Modularitylabel",""),p["Release"])
        info=p.get("BuildInfo")
        if info is None:
            repos,nvrs=DEFAULT,()
            origin="scanner_default_content_sets"
        else:
            if not isinstance(info,dict):
                raise ValueError("Invalid Red Hat BuildInfo")
            repos=info.get("ContentSets") or []
            if not isinstance(repos,list) or not all(isinstance(x,str) for x in repos):
                raise ValueError("Invalid Red Hat content sets")
            repos=tuple(sorted(set(re.sub(r"__\d+$","",x) for x in repos)))
            nvr,arch=info.get("Nvr"),info.get("Arch")
            if not isinstance(nvr,str) or not isinstance(arch,str) or arch not in rpm.ARCHES:
                raise ValueError("Invalid Red Hat build NVR")
            nvrs=(nvr+"-"+arch,)
            origin="scanner_buildinfo"
        if not repos and not nvrs or not all(KEY.fullmatch(x) for x in (*repos,*nvrs)):
            raise ValueError("Invalid Red Hat context keys")
        if key in result:
            raise ValueError("Ambiguous Red Hat advisory package")
        result[key]={"repositories":tuple(repos),"nvrs":nvrs,"origin":origin}
    return result


def requested(a,b,packages):
    repos=set()
    nvrs=set()
    for source in (a,b):
        for key in packages:
            info=source.get(key)
            if info:
                repos.update(info["repositories"])
                nvrs.update(info["nvrs"])
    return sorted(repos),sorted(nvrs)


def normalize(raw,a,b,packages):
    """Normalize RHSA/CVE records only after exact same-context CPE selection.

    Mirror Trivy's union of repository/NVR mappings, retaining missing keys.
    Empty unions, changed CPE sets or changed unmapped keys remain unresolved.
    The union is scanner applicability evidence, not independent provenance.
    """
    repos,nvrs=requested(a,b,packages)
    expected={("repository",x) for x in repos}|{("nvr",x) for x in nvrs}
    mappings={}
    for item in raw.get("redhat_mappings") or []:
        k=(item.get("kind"),item.get("key"))
        ids=item.get("indices")
        if k not in expected or k in mappings or not isinstance(ids,list) or any(type(x) is not int or x<0 for x in ids):
            raise ValueError("Invalid Red Hat mapping evidence")
        present=item.get("present")
        if type(present) is not bool or (not present and ids):
            raise ValueError("Inconsistent Red Hat mapping evidence")
        mappings[k]=set(ids) if present and ids else None
    if set(mappings)!=expected:
        raise ValueError("Incomplete Red Hat mapping response")

    def resolve(info):
        if not info:
            return set(),set()
        keys=[("repository",x) for x in info["repositories"]]+[("nvr",x) for x in info["nvrs"]]
        indices=set()
        missing=set()
        for k in keys:
            if mappings.get(k) is None:
                missing.add(k)
            else:
                indices.update(mappings[k])
        return indices,missing

    selected={}
    details=[]
    for key in packages:
        before,missing_before=resolve(a.get(key))
        after,missing_after=resolve(b.get(key))
        chosen=before if (before and before==after and missing_before==missing_after
                          and a.get(key) and b.get(key)
                          and a[key]["origin"]==b[key]["origin"]) else None
        selected[key]=chosen
        details.append({"package_key":key,"before_context":a.get(key),"after_context":b.get(key),
                        "before_cpe_indices":sorted(before),"after_cpe_indices":sorted(after),
                        "before_unmapped_keys":[{"kind":k,"key":v} for k,v in sorted(missing_before)],
                        "after_unmapped_keys":[{"kind":k,"key":v} for k,v in sorted(missing_after)],
                        "mapping_complete":not missing_before and not missing_after and bool(before and after),
                        "status":"same_cpe_context" if chosen else "unresolved_context"})
    grouped=defaultdict(list)
    counts=defaultdict(int)
    seen=set()
    for row in raw.get("records") or []:
        key,ident=row["source_package"],row["advisory_id"]
        if row["bucket"]!="Red Hat" or key not in selected or (key,ident) in seen:
            raise ValueError("Unexpected Red Hat advisory record")
        seen.add((key,ident));counts[key]+=1
        if not selected[key]:
            continue
        entries=row["raw_advisory"].get("Entries")
        if not isinstance(entries,list) or not entries:
            raise ValueError("Unsupported Red Hat OVAL record")
        for e in entries:
            affected=e.get("Affected")
            if not isinstance(affected,list) or any(type(x) is not int or x<0 for x in affected):
                raise ValueError("Invalid Red Hat affected CPE indices")
            if not selected[key].intersection(affected):
                continue
            cves=e.get("Cves")
            if not isinstance(cves,list) or not cves:
                raise ValueError("Missing Red Hat CVE mapping")
            for cve in cves:
                vid=ident if CVE.fullmatch(ident) else cve.get("ID","")
                if not (CVE.fullmatch(vid) and (CVE.fullmatch(ident) or RHSA.fullmatch(ident))):
                    raise ValueError("Invalid Red Hat CVE/RHSA identity")
                entry={"FixedVersion":e.get("FixedVersion",""),"Arches":e.get("Arches") or [],
                       "Status":e.get("Status"),"VendorIDs":[ident] if RHSA.fullmatch(ident) else []}
                if not isinstance(entry["Arches"],list) or not all(isinstance(x,str) for x in entry["Arches"]):
                    raise ValueError("Invalid Red Hat advisory architecture")
                grouped[(key,vid)].append(entry)
    coverage={}
    for c in raw.get("coverage") or []:
        key=c.get("source_package")
        if c.get("bucket")!="Red Hat" or key not in selected or key in coverage or c.get("records")!=counts[key]:
            raise ValueError("Incomplete Red Hat package coverage")
        coverage[key]=c
    if set(coverage)!=set(packages):
        raise ValueError("Missing Red Hat package coverage")
    records=[{"bucket":"Red Hat 9","source_package":key,"advisory_id":vid,
              "raw_advisory":{"Entries":entries}} for (key,vid),entries in sorted(grouped.items())]
    normalized_counts=defaultdict(int)
    for row in records:
        normalized_counts[row["source_package"]]+=1
    return {**raw,"records":records,"coverage":[{"bucket":"Red Hat 9","source_package":key,
                "package_present":bool(selected[key] and coverage[key]["package_present"]),
                "records":normalized_counts[key]} for key in packages],
            "redhat_context_review":details}
