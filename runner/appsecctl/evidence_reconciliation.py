"""Read-only Debian before/after advisory review.

Use captured original vendor evidence and final inventory. Version thresholds
are research leads, not proof of patch content, origin, or CVE remediation.
Never alter raw findings, policy, publication eligibility, or VEX.
"""
from collections import Counter, defaultdict
import re
from . import fix_discovery as vendor, scan_evidence

DIGEST = re.compile(r"[a-f0-9]{64}")


def _target(report):
    targets = [t for t in report["Results"] if t.get("Class") == "os-pkgs" and t.get("Type") == "debian"]
    if len(targets) != 1:
        raise ValueError("Expected one Debian target")
    return targets[0]


def _release(report):
    os = report["Metadata"].get("OS") or {}
    return vendor.RELEASES.get(str(os.get("Name", "")).split(".")[0]) if os.get("Family") == "debian" else None


def _findings(target):
    result = defaultdict(list)
    for v in target.get("Vulnerabilities") or []:
        result[(v["PkgName"], v["VulnerabilityID"])].append(v["InstalledVersion"])
    return result


def _identities(index, name):
    bare, _, arch = name.partition(":")
    return {entry for entry in index.get(bare, set()) if not arch or entry[3] == arch}


def _thresholds(row, version, base_release):
    result = []
    for suite, evidence in [(base_release, row.get("vendor_release") or {}),
                            *sorted((row.get("newer_releases") or {}).items())]:
        fixed = evidence.get("fixed_version")
        if (suite and evidence.get("status") == "resolved" and isinstance(fixed, str)
                and fixed != "0" and vendor.VERSION.fullmatch(fixed)):
            result.append({"release": suite, "fixed_source_version": fixed,
                           "threshold_met": vendor.ge(version, fixed)})
    return result


def reconcile(original, patched, execution):
    scan_evidence.validate_pair(original, patched)
    a, b = original["raw_report"], patched["raw_report"]
    release = _release(a)
    if not release or release != _release(b):
        return {"status": "unsupported_release", "publication_authorized": False}
    ae, be = a["_appsec"], b["_appsec"]
    at, bt = _target(a), _target(b)
    ai, bi = vendor.package_index(at), vendor.package_index(bt)
    af, bf = _findings(at), _findings(bt)
    before_ids, after_ids = {k[1] for k in af}, {k[1] for k in bf}
    remaining_source_ids = set()
    for (name, vid), versions in bf.items():
        for version in versions:
            mapping = vendor.match_source(bi, name, version)
            if mapping:
                remaining_source_ids.add((mapping[0], vid))
    discovery = ae.get("fix_discovery") or {}
    digest = discovery.get("snapshot_sha256")
    evidence_available = (discovery.get("status") == "completed" and
                          isinstance(digest, str) and DIGEST.fullmatch(digest))
    captured = defaultdict(list)
    if evidence_available:
        for row in discovery.get("findings") or []:
            if row.get("scanner") == "trivy":
                captured[(row.get("package"), row.get("id"), row.get("installed_binary_version"))].append(row)
    candidate = execution.get("native_candidate") or {}
    provenance = candidate.get("package_provenance") or {} if candidate.get("candidate_image_id") == be["image_id"] else {}
    rows = []
    for name, vid in sorted(af.keys() | bf.keys()):
        old_versions, new_versions = af.get((name,vid), []), bf.get((name,vid), [])
        old_entries = {p for p in _identities(ai, name) if p[0] in old_versions}
        final_entries = _identities(bi, name)
        row = {"package":name,"id":vid,"before_occurrences":len(old_versions),"after_occurrences":len(new_versions),
               "before_versions":sorted(set(old_versions)),"after_reported_versions":sorted(set(new_versions)),
               "advisory_still_reported_in_image":vid in after_ids,
               "base_release":release,"origin_status":"not_verified","thresholds":[],
               "installed_archive_identity_verified":False,"verified_fixed":False}
        status = "INSUFFICIENT_EVIDENCE"
        if not old_versions:
            status = "NEW_BINARY_FINDING_EXISTING_ADVISORY" if vid in before_ids else "NEW_ADVISORY_FINDING"
        elif len(old_entries) != 1 or len(final_entries) != 1:
            status = "PACKAGE_IDENTITY_OR_COVERAGE_UNKNOWN"
        else:
            old_version, old_source, old_sv, old_arch = next(iter(old_entries))
            version, source, sv, arch = next(iter(final_entries))
            row.update(before_source=old_source,before_source_version=old_sv,
                       after_source=source,after_source_version=sv,after_binary_version=version,
                       same_source_advisory_still_reported=(source,vid) in remaining_source_ids)
            matching = [p for k,p in provenance.items() if k.split(":")[0] == name.split(":")[0]
                        and p.get("architecture") == arch and p.get("binary_version") == version
                        and p.get("source_package") == source and p.get("source_version") == sv
                        and p.get("installed_identity_verified") is True
                        and DIGEST.fullmatch(p.get("archive_sha256") or "")]
            if len(matching) == 1:
                row.update(installed_archive_identity_verified=True,archive_sha256=matching[0]["archive_sha256"])
            if old_source != source or old_arch != arch:
                status = "SOURCE_OR_ARCHITECTURE_CHANGED_REVIEW"
            elif new_versions and set(new_versions) != {version}:
                status = "PACKAGE_IDENTITY_OR_COVERAGE_UNKNOWN"
            else:
                records = captured.get((name,vid,old_version), [])
                if records and all(x == records[0] for x in records):
                    evidence = records[0]
                    if evidence.get("source_package") == source and evidence.get("installed_source_version") == old_sv:
                        row["vendor_category"] = evidence.get("category")
                        row["vendor_release_status"] = (evidence.get("vendor_release") or {}).get("status")
                        row["thresholds"] = _thresholds(evidence,sv,release)
                met_base = any(x["release"] == release and x["threshold_met"] for x in row["thresholds"])
                met_other = any(x["release"] != release and x["threshold_met"] for x in row["thresholds"])
                if not new_versions and row["same_source_advisory_still_reported"]:
                    status = "ADVISORY_STILL_REPORTED_ON_SOURCE_SIBLING"
                elif new_versions and met_base:
                    status = "SCANNER_REPORTS_AT_OR_ABOVE_BASE_RELEASE_THRESHOLD"
                elif new_versions and met_other:
                    status = "NEWER_RELEASE_THRESHOLD_MET_ORIGIN_UNVERIFIED"
                elif not new_versions:
                    status = "NO_LONGER_REPORTED_NOT_VERIFIED_FIXED"
                elif version == old_version:
                    status = "REPORTED_PACKAGE_VERSION_UNCHANGED"
                elif row.get("vendor_release_status") == "open":
                    status = "REPORTED_VENDOR_BASE_RELEASE_OPEN"
                elif row["thresholds"]:
                    status = "REPORTED_FIX_THRESHOLD_NOT_REACHED"
                else:
                    status = "REPORTED_VENDOR_EVIDENCE_INSUFFICIENT"
        row["assessment"] = status
        rows.append(row)
    return {"schema":"appsec.evidence-reconciliation/v1","status":"observed",
            "original_image_id":ae["image_id"],"candidate_image_id":be["image_id"],
            "snapshot_sha256":digest if evidence_available else None,
            "snapshot_scope":"captured_original_vendor_evidence_only",
            "assessment_counts":dict(Counter(r["assessment"] for r in rows)),
            "rows":rows,"verified_fix_count":None,"publication_authorized":False,
            "limitations":["No verified package repository origin or patch content.",
                           "Only original Trivy advisory evidence is used; new findings require separate research.",
                           "Missing findings and newer-release thresholds do not prove remediation."]}
