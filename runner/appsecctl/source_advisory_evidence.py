"""Separate source reference evidence from raw scanner observations."""
from collections import Counter


def findings(report,names,version,cves):
    rows=Counter()
    for target in report.get("Results",[]):
        if target.get("Class")!="os-pkgs" or target.get("Type")!="debian":
            continue
        for v in target.get("Vulnerabilities") or []:
            name,cve=v.get("PkgName"),v.get("VulnerabilityID")
            if name not in names or cve not in cves:
                continue
            expected=version.get(name) if isinstance(version,dict) else version
            if v.get("InstalledVersion")!=expected or v.get("Severity") not in ("HIGH","CRITICAL"):
                raise ValueError("Unexpected mapped finding identity")
            rows[(name,cve)]+=1
    return rows


def review(reference,export,candidate,inspection,elf,before,after,contract):
    if (reference.get("schema")!="appsec.source-reference-patches/v1"
            or reference.get("status")!="signed_reference_patch_bytes_match"
            or reference.get("source")!=contract["source"]
            or reference.get("original_source_version")!=contract["source_version"]
            or export.get("target_contract")!=contract
            or candidate.get("base_image_id")!=contract["target_image_id"]
            or before["_appsec"]["image_id"]!=candidate["base_image_id"]
            or after["_appsec"]["image_id"]!=candidate["candidate_image_id"]
            or inspection.get("target_image_id")!=candidate["base_image_id"]
            or elf["baseline"]["image_id"]!=candidate["base_image_id"]
            or elf["candidate"]["image_id"]!=candidate["candidate_image_id"]):
        raise ValueError("Source advisory evidence identity mismatch")
    expected={r["file"]:r["sha256"] for r in reference["patches"]}
    applied=export["build_report"]["patches"]
    observed={r["patch"]:r["sha256"] for r in applied if r["status"]=="applied_to_disposable_source"}
    if expected!=observed or len(expected)!=len(applied):
        raise ValueError("Applied patch differs from signed reference")
    if sorted(candidate["candidate_sha256"].values())!=sorted(r["sha256"] for r in export["exported_binaries"]):
        raise ValueError("Installed archive set differs from build export")
    names={r["package"] for r in contract["required_binaries"]}
    cves={r["cve"] for r in reference["associations"]}
    if contract.get("schema")=="appsec.source-build-target/v2":
        old_versions={r["package"]:r["binary_version"] for r in contract["required_binaries"]}
        new_versions={r["package"]:r["after"] for r in candidate["inventory"]["upgrades"]}
        if set(old_versions)!=names or set(new_versions)!=names:
            raise ValueError("Mixed advisory identity mismatch")
        old=findings(before,names,old_versions,cves)
        new=findings(after,names,new_versions,cves)
    else:
        old=findings(before,names,contract["source_version"],cves)
        new=findings(after,names,contract["source_version"]+"+appsec1",cves)
    checked={r["package"] for r in inspection["packages"]
             if r["before_elf_count"]>0 and r["after_elf_count"]>0}
    if elf["status"]!="checked_elf_bytes_match":
        checked=set()
    rows=[]
    for name,cve in sorted(set(old)|set(new)):
        rows.append({"package":name,"cve":cve,
                     "before_occurrences":old[(name,cve)],"after_occurrences":new[(name,cve)],
                     "reference_patch_bytes_matched":True,
                     "association_origin":"operator_supplied_not_independently_verified",
                     "patch_applied_and_candidate_installed":True,
                     "checked_installed_elf_bytes_match":name in checked,
                     "scanner_status":"still_reported" if new[(name,cve)] else "not_reported_after",
                     "independent_fix_status":"unverified","verified_fixed":False})
    return {"schema":"appsec.source-advisory-evidence/v1","status":"reference_evidence_observed",
            "base_image_id":candidate["base_image_id"],"candidate_image_id":candidate["candidate_image_id"],
            "source":contract["source"],"reference_source_version":reference["reference_source_version"],
            "reference_dsc_sha256":reference["reference_bundle"]["dsc_sha256"],
            "rows":rows,"mapped_remaining_occurrences":sum(new.values()),
            "verified_fix_count":None,"publication_authorized":False,
            "note":"Reference patch equality and installation evidence do not establish semantic fix or change scanner totals."}
