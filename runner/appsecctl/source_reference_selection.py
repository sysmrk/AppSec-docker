"""Rank exact reference source version leads from reconciled historical DB rows.

A fixed-version threshold is a discovery lead, never a verified patch or a
claim of archive availability. Never use another release's binary packages.
"""
from collections import defaultdict
import re

from . import fix_discovery as vendor

# Only known Debian source archive codenames. No arbitrary repository URL.
SUITES={"12":"bookworm","13":"trixie","14":"forky"}
CVE=re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")


def valid(v):
    return isinstance(v,str) and v!="0" and vendor.VERSION.fullmatch(v) is not None


def highest(versions):
    result=None
    for v in sorted(versions):
        if result is None or vendor.ge(v,result):
            result=v
    return result


def options(entry,rows):
    contract=entry.get("contract")
    if not contract:
        return []
    release=contract["release"]
    wanted=set(entry["advisories"])
    if not wanted or any(not CVE.fullmatch(v) for v in wanted):
        return []
    members=defaultdict(list)
    for row in rows:
        ident=row.get("after_identity")
        if (row.get("after_occurrences",0)>0 and ident and len(ident)==4
                and tuple(ident[1:3])==(entry["source"],entry["source_version"])
                and row.get("assessment")!="identity_or_coverage_unknown"
                and row["advisory_id"] in wanted):
            members[row["advisory_id"]].append(row)
    result=[]
    for rel,suite in SUITES.items():
        if int(rel)<int(release):
            continue
        bounds={}
        for cve in sorted(wanted):
            per_row=[]
            for row in members[cve]:
                candidates=[t for t in row.get("thresholds",[]) if t.get("release")==rel]
                # Do not treat conflicting, unknown or unsupported bounds as
                # a complete reference version lead.
                if (not candidates or any(t.get("unsupported_advisory_format") is not False
                          or t.get("same_release")!=(rel==release)
                          or not valid(t.get("fixed_source_version"))
                          for t in candidates)):
                    per_row=[]
                    break
                per_row.append(highest({t["fixed_source_version"] for t in candidates}))
            if per_row:
                bounds[cve]=highest(set(per_row))
        if not bounds:
            continue
        version=highest(set(bounds.values()))
        if vendor.ge(entry["source_version"],version):
            continue
        result.append({"source":entry["source"],"installed_source_version":entry["source_version"],
                       "reference_release":rel,"reference_suite":suite,
                       "reference_version":version,"covered_cves":sorted(bounds),
                       "uncovered_cves":sorted(wanted-set(bounds)),
                       "thresholds_by_cve":bounds,"complete":set(bounds)==wanted,
                       "same_release":rel==release,"origin":"stored_trivy_direct_db_thresholds",
                       "archive_availability_verified":False,"semantic_fix_verified":False,
                       "cross_release_binary_installation_authorized":False})
    return sorted(result,key=lambda x:(not x["complete"],not x["same_release"],-len(x["covered_cves"]),int(x["reference_release"])))


def select(entry,allow_newer=False):
    wanted=set(entry["advisories"])
    contract=entry["contract"]
    for row in entry.get("reference_options",[]):
        release=row.get("reference_release")
        same=release==contract["release"]
        if (row.get("complete") is not True or row.get("uncovered_cves")
                or set(row.get("covered_cves",[]))!=wanted
                or set(row.get("thresholds_by_cve",{}))!=wanted
                or row.get("source")!=contract["source"]
                or row.get("installed_source_version")!=contract["source_version"]
                or row.get("origin")!="stored_trivy_direct_db_thresholds"
                or row.get("same_release")!=same
                or row.get("cross_release_binary_installation_authorized") is not False
                or release not in SUITES or row.get("reference_suite")!=SUITES[release]
                or int(release)<int(contract["release"]) or (not same and not allow_newer)
                or not valid(row.get("reference_version"))
                or vendor.ge(contract["source_version"],row["reference_version"])):
            continue
        versions=row["thresholds_by_cve"].values()
        if not all(valid(v) for v in versions) or highest(set(versions))!=row["reference_version"]:
            continue
        return row
    raise ValueError("No complete newer reference threshold in permitted release scope; manual review required")
