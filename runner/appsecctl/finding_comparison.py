"""Match finding occurrences across comparable image scans."""
from collections import Counter, defaultdict, deque

from .remediation_audit import index as remediation_index
from .scan_evidence import stable_target


def findings(scan: dict | None) -> list[dict]:
    if not scan:
        return []
    raw = scan.get("raw_report") or {}
    if not isinstance(raw, dict):
        return []
    result = []
    for target in raw.get("Results", []) or []:
        for v in target.get("Vulnerabilities", []) or []:
            result.append({
                "cve": v.get("VulnerabilityID"),
                "severity": (v.get("Severity") or "UNKNOWN").upper(),
                "class": target.get("Class") or "",
                "type": target.get("Type") or "",
                "severity_source": v.get("SeveritySource"),
                "vendor_severity": v.get("VendorSeverity") or {},
                "cvss": v.get("CVSS") or {},
                "status": v.get("Status"),
                "url": v.get("PrimaryURL"),
                "title": v.get("Title"),
                "package": v.get("PkgName"),
                "installed": v.get("InstalledVersion"),
                "fixed": v.get("FixedVersion"),
                "target": target.get("Target"),
            })
    return result


def report_metrics(scan):
    """Single all-severity source of truth; never infer zero from absent evidence."""
    from .remediation_audit import verified
    if not verified(scan):
        return None
    entries=findings(scan)
    from . import severity_scope
    focused=severity_scope.focused(scan["raw_report"])
    levels=severity_scope.LEVELS if focused else ("CRITICAL","HIGH","MEDIUM","LOW","UNKNOWN")
    counts=Counter(v["severity"] if v["severity"] in levels else "UNKNOWN" for v in entries)
    severity={s:counts[s] for s in levels}
    return {"total":len(entries),"severity":severity,
            "unique_advisory_ids":len({v["cve"] for v in entries}),
            "scope":"critical_high" if focused else "all_severities","source":"verified_raw_trivy_report"}


def normalized_target(cls, name):
    return stable_target(str(name or "")) if cls == "os-pkgs" else str(name or "")


def finding_key(v: dict) -> tuple:
    return (v["cve"], v["package"], v["class"], v["type"],
            normalized_target(v["class"], v["target"]))


def compare_findings(original, patched, verified, *, include_low=False):
    coverage = remediation_index(patched["raw_report"])[2] if verified else set()
    # Match using all severities, so a severity change to LOW is not a fix.
    pending = defaultdict(deque)
    for v in findings(patched) if verified else []:
        pending[finding_key(v)].append(v)
    rows = []
    for v in findings(original):
        bucket = pending[finding_key(v)]
        new = bucket.popleft() if verified and bucket else None
        if not include_low and v["severity"] == "LOW" and (not new or new["severity"] == "LOW"):
            continue
        target = (v["class"], v["type"], normalized_target(v["class"], v["target"]))
        state = ("Remaining" if new else "Not rescanned" if not verified else
                 "Fixed" if target in coverage else "Coverage unknown")
        rows.append((v, new, state))
    if verified:
        rows.extend((None, v, "Introduced") for bucket in pending.values() for v in bucket if include_low or v["severity"] != "LOW")
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "UNKNOWN": 3, "LOW": 4}
    return sorted(rows, key=lambda row: (order.get((row[1] or row[0])["severity"], 3),
                                        str((row[1] or row[0])["cve"]), str((row[1] or row[0])["package"])))

def stored_finding(row):
    """Preserve the public scan-diff row format."""
    return {
        "target": row["target"], "vulnerability_id": row["cve"], "pkg_name": row["package"],
        "installed_version": row["installed"], "fixed_version": row["fixed"],
        "severity": row["severity"], "title": row["title"], "primary_url": row["url"],
    }


def scan_pair(conn, left, right):
    rows = conn.execute("""
        SELECT id, pipeline_id, image_ref, phase, status,
               jsonb_build_object('Results', raw_report->'Results', 'Metadata', raw_report->'Metadata',
                 'ArtifactType', raw_report->'ArtifactType', '_appsec', jsonb_build_object(
                 'image_id', raw_report#>'{_appsec,image_id}', 'verified', raw_report#>'{_appsec,verified}',
                 'scope', raw_report#>'{_appsec,scope}')) AS raw_report
        FROM scan_runs WHERE id IN (%s,%s)
    """, (left, right)).fetchall()
    by_id = {r["id"]: r for r in rows}
    return by_id.get(left), by_id.get(right)
