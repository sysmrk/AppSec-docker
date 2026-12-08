"""Persist a read-only, complete residual source worklist in the normal worker report.

No build execution, new source authorization, scanner suppression or publication.
"""
from collections import Counter, defaultdict
import hashlib
import json
import re
import subprocess

from . import severity_scope

ID=re.compile(r"sha256:[a-f0-9]{64}")
REQUIRED_INPUTS=("signed_original_source_bundle","trusted_original_signer",
                 "signed_reference_source_bundle","trusted_reference_signer",
                 "reviewed_cve_patch_associations","exact_baseline_binary_archives",
                 "trusted_offline_builder_image","trusted_offline_inspector_image",
                 "approved_runtime_probes","isolated_lab_execution")


def unavailable(reason):
    return {"schema":"appsec.source-worklist/v1","status":"unavailable","reason":reason,
            "execution_authorized":False,"publication_authorized":False,"verified_fix_count":None}


def build(report,review,contracts):
    if not severity_scope.focused(report):
        return unavailable("Fresh HIGH/CRITICAL scan required")
    severity_scope.validate(report)
    image=report["_appsec"]["image_id"]
    if not ID.fullmatch(image):
        raise ValueError("Exact image ID required")
    os_rows=Counter()
    other=0
    for target in report.get("Results",[]):
        for v in target.get("Vulnerabilities") or []:
            if target.get("Class")=="os-pkgs":
                os_rows[(v["PkgName"],v["VulnerabilityID"],v["InstalledVersion"])]+=1
            else:
                other+=1
    total=sum(os_rows.values())
    if contracts.get("status") not in ("observed","partial"):
        return {**unavailable(contracts.get("reason","No compatible source adapter")),
                "target_image_id":image,"raw_remaining_os_occurrences":total,
                "non_os_occurrences_outside_source_adapter":other}
    if contracts.get("target_image_id")!=image:
        raise ValueError("Source contracts belong to a different image")
    available={}
    for item in contracts["contracts"]:
        if item["target_image_id"]!=image or item["source"] in available:
            raise ValueError("Invalid source contract identity")
        available[item["source"]]=item
    blocked={r["source"]:r["reason"] for r in contracts["blocked"]}
    groups=defaultdict(Counter)
    unresolved=Counter()
    accounted=Counter()
    for row in review["rows"]:
        n=row["after_occurrences"]
        if type(n) is not int or n<0:
            raise ValueError("Invalid remaining occurrence count")
        if not n:
            continue
        ident=row.get("after_identity")
        reported=row.get("after_reported_versions") or []
        if len(reported)!=1:
            # Cannot safely attribute a multi-version row. No worklist claim.
            return unavailable("Ambiguous final package versions in direct DB review")
        key=(row["package"],row["advisory_id"],reported[0])
        accounted[key]+=n
        if not ident or len(ident)!=4 or ident[0]!=reported[0] or row.get("assessment")=="identity_or_coverage_unknown":
            unresolved[key]+=n
            continue
        groups[(ident[1],ident[2])][key]+=n
    if accounted!=os_rows or review.get("after_os_occurrences")!=total:
        raise ValueError("Direct DB rows do not reconcile to raw final OS findings")
    entries=[]
    for (source,version),members in groups.items():
        contract=available.get(source)
        if contract and contract["source_version"]!=version:
            contract=None
        item={"source":source,"source_version":version,
              "remaining_occurrences":sum(members.values()),
              "advisories":sorted({k[1] for k in members}),
              "affected_binary_packages":sorted({k[0] for k in members}),
              "findings":[{"package":p,"cve":v,"installed_version":bv,"occurrences":n}
                          for (p,v,bv),n in sorted(members.items())],
              "status":"awaiting_reviewed_lab_inputs" if contract else "blocked",
              "reason":"Source contract prepared; acquisition and lab execution not authorized" if contract else blocked.get(source,"No compatible exact source contract"),
              "contract":contract,
              "required_inputs":list(REQUIRED_INPUTS) if contract else []}
        if contract:
            item["contract_sha256"]=hashlib.sha256(json.dumps(contract,sort_keys=True,separators=(",",":")).encode()).hexdigest()
        entries.append(item)
    entries.sort(key=lambda r:(-r["remaining_occurrences"],r["source"],r["source_version"]))
    ready=sum(r["remaining_occurrences"] for r in entries if r["contract"])
    rejected=sum(r["remaining_occurrences"] for r in entries if not r["contract"])
    unknown=sum(unresolved.values())
    if ready+rejected+unknown!=total:
        raise ValueError("Source worklist coverage mismatch")
    return {"schema":"appsec.source-worklist/v1","status":"observed","target_image_id":image,
            "raw_remaining_os_occurrences":total,"non_os_occurrences_outside_source_adapter":other,
            "awaiting_inputs_occurrences":ready,"blocked_occurrences":rejected,"unresolved_occurrences":unknown,
            "entries":entries,"unresolved_findings":[{"package":p,"cve":v,"installed_version":bv,"occurrences":n}
                                      for (p,v,bv),n in sorted(unresolved.items())],
            "execution_authorized":False,"publication_authorized":False,"verified_fix_count":None}


def from_pipeline(payload, *, replan=False):
    from . import remediation_audit
    result=remediation_audit.analyze(payload)
    if result.get("comparison")!="observed" or result.get("severity_scope")!="critical_high":
        return unavailable("Linked verified HIGH/CRITICAL before/after pipeline required")
    final=next((s for s in reversed(payload["scans"]) if str(s["id"])==result["patched_scan_id"]),None)
    if not final:
        return unavailable("Final scan missing")
    raw=final["raw_report"]
    record=raw["_appsec"].get("direct_db_review") or {}
    worklist=record.get("source_worklist") or {}
    if record.get("status")!="observed" or worklist.get("status")!="observed":
        return unavailable(worklist.get("reason","No persisted source worklist; run a fresh V5 pipeline"))
    if (worklist.get("target_image_id")!=result["patched_image_id"]
            or record.get("db_sha256")!=(raw["_appsec"].get("direct_db_snapshot") or {}).get("db_sha256")):
        return unavailable("Stored source worklist identity or DB mismatch")
    expected=build(raw,record,record.get("source_build_contracts") or {})
    if expected!=worklist:
        return unavailable("Persisted source worklist does not reconcile to current report")
    if not replan:
        return worklist
    return replan_verified(raw,record,worklist)


def replan_verified(raw,record,previous):
    """Re-evaluate only the source contract gate on historical scan evidence.

    The local candidate must still match its recorded immutable ID and
    native inventory. Does not refresh or re-evaluate advisory data.
    Never updates the stored report.
    """
    from . import direct_db_review, source_build_contracts
    try:
        native=direct_db_review.verify_inventory(raw)
        if native!=record.get("candidate_native_inventory_check") or native.get("matches") is not True:
            return unavailable("Current native inventory differs from stored candidate evidence")
        contracts=source_build_contracts.from_verified_report(raw,record,native)
        if contracts.get("status") not in ("observed","partial"):
            return unavailable(contracts.get("reason","Current contract planning unavailable"))
        updated=build(raw,record,contracts)
        if (updated.get("status")!="observed"
                or any(updated.get(k)!=previous.get(k) for k in (
                    "target_image_id","raw_remaining_os_occurrences",
                    "non_os_occurrences_outside_source_adapter","unresolved_occurrences","unresolved_findings"))):
            return unavailable("Replanned worklist differs from recorded finding coverage")
        from . import source_reference_selection
        for entry in updated["entries"]:
            entry["reference_options"]=source_reference_selection.options(entry,record["rows"])
        return {**updated,"planning_origin":"historical_report_live_native_inventory_recheck",
                "db_sha256":record["db_sha256"],"fresh_scan_performed":False,
                "persisted_report_changed":False,
                "previous_awaiting_inputs_occurrences":previous["awaiting_inputs_occurrences"],
                "previous_blocked_occurrences":previous["blocked_occurrences"]}
    except (OSError,ValueError,KeyError,TypeError,RuntimeError,subprocess.SubprocessError):
        return unavailable("Historical candidate missing or current native recheck failed")