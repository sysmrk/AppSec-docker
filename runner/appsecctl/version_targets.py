"""Prioritize official repository version trials from raw scanner findings.

FixedVersion and newer-release advisory thresholds are optional information.
Exact installed binary identity is required. No finding is suppressed and
a version trial is not a verified security fix.
"""
from collections import defaultdict

from . import apt_optimization as apt, remediation_audit as audit

SEVERITY = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}


def targets(report, plan):
    if (not audit.verified({"status":"success","raw_report":report})
            or report["_appsec"]["image_id"] != plan["image_id"]):
        raise ValueError("Verified original image evidence required for version discovery")
    rows = plan["inventory"]
    result = {}
    unmatched = 0
    for target in report["Results"]:
        if target.get("Class") != "os-pkgs" or target.get("Type") != "debian":
            continue
        for finding in target.get("Vulnerabilities") or []:
            try:
                name = apt.resolve(finding["PkgName"], rows)
            except ValueError:
                unmatched += 1
                continue
            if finding["InstalledVersion"] != rows[name]["version"]:
                unmatched += 1
                continue
            row = result.setdefault(name, {"advisory_ids":set(),"without_fixed_version_ids":set(),
                                          "highest_severity_rank":0,"finding_occurrences":0})
            vid = finding["VulnerabilityID"]
            row["advisory_ids"].add(vid)
            if not audit.scan_evidence.has_fix(finding):
                row["without_fixed_version_ids"].add(vid)
            row["finding_occurrences"] += 1
            row["highest_severity_rank"] = max(row["highest_severity_rank"],
                                                SEVERITY.get(finding.get("Severity"),0))
    for row in result.values():
        for key in ("advisory_ids","without_fixed_version_ids"):
            row[key] = sorted(row[key])
    return result, unmatched


def scoped_inventory(report,inventory,selected):
    """Include same-source binary companions for coherent exact transactions."""
    from . import severity_scope, fix_discovery
    if not severity_scope.focused(report):
        return inventory
    sources=set()
    indexes=[fix_discovery.package_index(t) for t in report["Results"]
             if t.get("Class")=="os-pkgs" and t.get("Type")=="debian"]
    if len(indexes)!=1:
        raise ValueError("Expected one Debian inventory")
    index=indexes[0]
    for name in selected:
        match=fix_discovery.match_source(index,name,inventory[name]["version"])
        if not match:
            raise ValueError("Missing source identity for HIGH/CRITICAL target")
        sources.add(match[0])
    out={}
    for name,row in inventory.items():
        match=fix_discovery.match_source(index,name,row["version"])
        if name in selected or (match and match[0] in sources):
            out[name]=row
    return out


def ordered_inventory(inventory, selected):
    return sorted(inventory, key=lambda n: (
        n not in selected,
        -selected.get(n,{}).get("highest_severity_rank",0),
        -len(selected.get(n,{}).get("advisory_ids",[])), n))


def annotate(catalog, selected, unmatched):
    candidates = catalog.get("candidates") or []
    for c in candidates:
        target = selected.get(c["package"],{})
        c["original_advisory_ids"] = target.get("advisory_ids",[])
        c["original_no_fixed_version_ids"] = target.get("without_fixed_version_ids",[])
        c["original_highest_severity_rank"] = target.get("highest_severity_rank",0)
    catalog["version_target_summary"] = {
        "strategy":"latest_official_version_for_reported_binary",
        "matched_vulnerable_binaries":len(selected),
        "unmatched_finding_occurrences":unmatched,
        "binaries_with_no_fixed_version_findings":sum(bool(r["without_fixed_version_ids"]) for r in selected.values()),
        "matched_binaries_with_signed_candidate":len({c["package"] for c in candidates
            if c["package"] in selected and c.get("status")=="signed_binary_found"}),
        "fixed_version_required":False,
        "publication_authorized":False}
    return catalog


def observations(reports, updates):
    """Report each trial binary's raw Trivy advisory sets, including rejected trials."""
    def collect(report):
        result = defaultdict(set)
        for t in report["raw_report"]["Results"]:
            if t.get("Class") != "os-pkgs" or t.get("Type") != "debian":
                continue
            for v in t.get("Vulnerabilities") or []:
                try:
                    name = apt.resolve(v["PkgName"], updates)
                except ValueError:
                    continue
                result[name].add(v["VulnerabilityID"])
        return result
    old,new = map(collect,reports)
    return [{"package":n,"before_version":u["before"],"candidate_version":u["after"],
             "before_advisory_ids":sorted(old[n]),"candidate_advisory_ids":sorted(new[n]),
             "remaining_advisory_ids":sorted(old[n]&new[n]),
             "no_longer_reported_ids":sorted(old[n]-new[n]),
             "newly_reported_ids":sorted(new[n]-old[n]),"verified_fixed":False}
            for n,u in sorted(updates.items())]
