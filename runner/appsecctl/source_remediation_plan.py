"""Source-scoped research plan from existing identity-bound scan evidence.

No network, package mutation, source building, publication or fix credit.
A threshold from another release is a lead, not an installation target.
"""
from collections import defaultdict

from . import fix_discovery as vendor


def valid_version(value):
    return isinstance(value,str) and value!="0" and vendor.VERSION.fullmatch(value) is not None


def build(rows, release, captured, trusted_tracker=False):
    if release not in vendor.RELEASES:
        raise ValueError("Unsupported Debian release")
    groups = defaultdict(list)
    unmapped = 0
    for row in rows:
        n = row.get("after_occurrences",0)
        if not n:
            continue
        after = row.get("after_identity")
        ident = row.get("advisory_id")
        if (row.get("assessment")=="identity_or_coverage_unknown" or not after or len(after)!=4
                or not isinstance(after[1],str) or not vendor.NAME.fullmatch(after[1])
                or not valid_version(after[2]) or not isinstance(ident,str) or not vendor.ADVISORY.fullmatch(ident)):
            unmapped += n
            continue
        groups[(after[1],after[2])].append(row)
    result=[]
    for (source,version), members in groups.items():
        advisory_rows=defaultdict(list)
        for row in members:
            advisory_rows[row["advisory_id"]].append(row)
        advisories=[]
        by_release=defaultdict(dict)
        for ident, matches in sorted(advisory_rows.items()):
            leads=defaultdict(set)
            evidence=set()
            same=set()
            for row in matches:
                for threshold in row.get("thresholds") or []:
                    fixed=threshold.get("fixed_source_version")
                    rel=threshold.get("release")
                    if threshold.get("unsupported_advisory_format") or not valid_version(fixed) or not isinstance(rel,str):
                        continue
                    if threshold.get("same_release") is True:
                        same.add("Trivy DB same release "+rel+": "+fixed)
                    elif threshold.get("same_release") is False and rel.isdigit() and int(rel)>int(release):
                        leads[rel].add(fixed)
                        evidence.add("Trivy DB other release "+rel+": "+fixed)
                before=row.get("before_identity")
                if not before or len(before)!=4 or before[1]!=source:
                    continue
                records=captured.get((row["package"],ident,before[0],before[1],before[2]),[])
                if not records or not all(x==records[0] for x in records):
                    continue
                record=records[0]
                current=record.get("vendor_release") or {}
                label="Debian Tracker" if trusted_tracker else "Operator tracker snapshot (unverified)"
                if current.get("status"):
                    evidence.add(label+" same release: "+str(current["status"]))
                if current.get("nodsa"):
                    evidence.add(label+" no-dsa: "+str(current["nodsa"]))
                if current.get("status")=="resolved" and valid_version(current.get("fixed_version")):
                    same.add(label+" same release: "+current["fixed_version"])
                for suite, detail in (record.get("newer_releases") or {}).items():
                    if suite not in vendor.NEWER[vendor.RELEASES[release]] or not isinstance(detail,dict):
                        continue
                    fixed=detail.get("fixed_version")
                    if detail.get("status")=="resolved" and valid_version(fixed):
                        leads[suite].add(fixed)
                        evidence.add(label+" "+suite+": "+fixed)
            for rel, versions in leads.items():
                highest=None
                for fixed in sorted(versions):
                    if highest is None or vendor.ge(fixed,highest):
                        highest=fixed
                by_release[rel][ident]=highest
            advisories.append({"id":ident,"binary_packages":sorted({m["package"] for m in matches}),
                               "occurrences":sum(m["after_occurrences"] for m in matches),
                               "other_release_thresholds":{k:sorted(v) for k,v in sorted(leads.items())},
                               "evidence":sorted(evidence|same)})
        release_leads={}
        for rel, thresholds in by_release.items():
            highest=None
            for fixed in thresholds.values():
                if highest is None or vendor.ge(fixed,highest):
                    highest=fixed
            release_leads[rel]={"highest_observed_threshold":highest,"advisories_covered":len(thresholds),
                                "all_observed_advisories_have_threshold":len(thresholds)==len(advisories)}
        result.append({"source":source,"installed_source_version":version,
                       "binary_packages":sorted({m["package"] for m in members}),
                       "occurrences":sum(m["after_occurrences"] for m in members),
                       "advisory_count":len(advisories),
                       "advisories_with_other_release_leads":sum(bool(a["other_release_thresholds"]) for a in advisories),
                       "release_leads":release_leads,"advisories":advisories})
    result.sort(key=lambda g:(-g["occurrences"],g["source"],g["installed_source_version"]))
    return {"status":"observed","groups":result,"mapped_occurrences":sum(g["occurrences"] for g in result),
            "unmapped_occurrences":unmapped,"verified_fix_count":None,"publication_authorized":False}
