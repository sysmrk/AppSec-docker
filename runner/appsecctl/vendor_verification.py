"""V5 independent Debian advisory evidence; never suppress scanner findings.

A signed archive and a same-release vendor threshold support a package-level
remediation conclusion, not proof of executable code or runtime exploitability.
Cross-release and upstream-only evidence remain explicitly unverified.
"""
from collections import Counter, defaultdict
import re

from . import fix_discovery as vendor

DIGEST = re.compile(r"[a-f0-9]{64}")
TRACKER_URL = "https://security-tracker.debian.org/tracker/data/json"
CURL_URL = "https://curl.se/docs/vuln.json"
STABLE = "debian_stable_authenticated_apt"
BACKPORT = "debian_stable_backports_signed_index"


def digest(value):
    return isinstance(value, str) and DIGEST.fullmatch(value) is not None


def archive_for(row, candidate, release):
    after = row.get("after_identity")
    if not after or len(after) != 4:
        return None
    binary, source, sv, arch = after
    name = row["package"].split(":")[0]
    matches = [
        p for k, p in (candidate.get("package_provenance") or {}).items()
        if k.split(":")[0] == name and p.get("binary_package") == name
        and (p.get("binary_version"), p.get("source_package"), p.get("source_version"),
             p.get("architecture")) == (binary, source, sv, arch)
        and p.get("installed_identity_verified") is True
        and p.get("repository_release") == release
        and digest(p.get("archive_sha256"))
    ]
    return matches[0] if len(matches) == 1 else None


def original_vendor_records(discovery):
    out = defaultdict(list)
    if discovery.get("status") != "completed" or not digest(discovery.get("snapshot_sha256")):
        return out
    for v in discovery.get("findings") or []:
        if v.get("scanner") == "trivy":
            out[(v.get("package"), v.get("id"), v.get("installed_binary_version"),
                 v.get("source_package"), v.get("installed_source_version"))].append(v)
    return out


def upstream_lead(row, archive, catalog, release):
    """Match the exact signed candidate archive to captured upstream ranges."""
    if (archive.get("repository_origin_status") != BACKPORT
            or archive.get("approved_index_digest_matched") is not True):
        return None
    before, after = row["before_identity"], row["after_identity"]
    if after[1] != "curl":
        return None
    matches = []
    from .binary_discovery import version_catalogs
    for cat in version_catalogs(catalog):
        if archive.get("repository_mirror") and cat.get("mirror") != archive["repository_mirror"]:
            continue
        if cat.get("status") != "completed" or cat.get("suite") != vendor.RELEASES[release] + "-backports":
            continue
        review = cat.get("curl_upstream_review") or {}
        if (review.get("status") != "completed" or review.get("feed_url") != CURL_URL
                or not digest(review.get("snapshot_sha256"))):
            continue
        if not any(c.get("status") == "signed_binary_found"
                   and c.get("package", "").split(":")[0] == row["package"].split(":")[0]
                   and (c.get("candidate"), c.get("source_package"), c.get("source_version"),
                        c.get("architecture"), c.get("sha256"))
                   == (*after, archive["archive_sha256"])
                   and c.get("installed_source_version") == before[2]
                   for c in cat.get("candidates") or []):
            continue
        old, new = review.get("original_upstream"), review.get("candidate_upstream")
        if not all(isinstance(v, str) and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", v) for v in (old, new)):
            continue
        if not re.fullmatch(re.escape(old) + r"-[A-Za-z0-9.+~]+", before[2]):
            continue
        if not re.fullmatch(re.escape(new) + r"-[A-Za-z0-9.+~]+", after[2]):
            continue
        for finding in review.get("advisory_evidence") or []:
            if (finding.get("id"), finding.get("package"), finding.get("installed_binary_version"),
                finding.get("installed_source_version")) != (row["advisory_id"], row["package"], before[0], before[2]):
                continue
            info = finding.get("upstream") or {}
            category=info.get("category")
            pair=(info.get("original_affected"),info.get("candidate_affected"))
            expected={"UPSTREAM_REMEDIATION_LEAD":(True,False),
                      "UPSTREAM_BOTH_AFFECTED":(True,True),
                      "UPSTREAM_NEW_EXPOSURE_LEAD":(False,True),
                      "UPSTREAM_NEITHER_AFFECTED_REVIEW":(False,False)}
            if category in expected and pair==expected[category]:
                matches.append({"feed_sha256": review["snapshot_sha256"], "feed_origin": review.get("feed_origin"),
                                "upstream_before": old, "upstream_after": new, "advisory": info})
    return matches[0] if matches and all(x == matches[0] for x in matches) else None


def residual_reason(row, evidence, captured):
    """Explain every final occurrence without inferring a fix from a version jump."""
    before, after = row.get("before_identity"), row.get("after_identity")
    if row.get("assessment") == "identity_or_coverage_unknown" or not after:
        return "identity_or_coverage_unknown"
    if evidence.get("status") in ("vendor_supported_fix", "upstream_fix_lead",
                                  "vendor_threshold_lead", "conflicting_advisory",
                                  "upstream_still_affected", "upstream_regression_lead", "upstream_not_affected_review"):
        return evidence["status"]
    if not row.get("before_occurrences"):
        return "newly_reported"
    items = captured.get((row["package"], row["advisory_id"], before[0], before[1], before[2]), []) if before else []
    if items and all(item == items[0] for item in items):
        same = items[0].get("vendor_release") or {}
        fixed = same.get("fixed_version")
        if same.get("status") == "resolved" and isinstance(fixed,str) and vendor.VERSION.fullmatch(fixed):
            if fixed == "0":
                return "vendor_not_affected_review"
            if vendor.ge(after[2],fixed):
                return "vendor_threshold_met_review"
            return "vendor_threshold_not_met"
        if same.get("status") == "open":
            if any(t.get("same_release") is False and t.get("threshold_met") is True
                   for t in row.get("thresholds") or []):
                return "vendor_open_other_release_threshold_met"
            return "vendor_open"
        if same.get("status") == "undetermined":
            return "vendor_undetermined"
    if row.get("direct_db_match") == "no_match":
        return "scanner_db_disagreement"
    if row.get("direct_db_match") == "vulnerable_match":
        return "db_threshold_not_met"
    if row.get("direct_db_match") == "match_no_known_fix":
        if any(t.get("same_release") is False and t.get("threshold_met") is True
               for t in row.get("thresholds") or []):
            return "other_release_threshold_met_only"
        return "db_no_known_fix_vendor_evidence_missing"
    return "insufficient_evidence"


def residual_summary(rows):
    by_reason=Counter()
    by_change=Counter()
    by_source=defaultdict(Counter)
    for row in rows:
        n=row.get("after_occurrences",0)
        if not n:
            continue
        reason=row["residual_reason"]
        change=row.get("binary_version_change","unknown")
        source=(row.get("after_identity") or [None,None])[1] or "unmapped"
        by_reason[reason]+=n
        by_change[change]+=n
        by_source[source][reason]+=n
    return {"remaining_occurrences":sum(by_reason.values()),
            "by_reason":dict(by_reason),"by_binary_change":dict(by_change),
            "by_source":[{"source":source,"occurrences":sum(counts.values()),"reasons":dict(counts)}
                         for source,counts in sorted(by_source.items(),key=lambda x:(-sum(x[1].values()),x[0]))]}


def attach(review, original, execution):
    """Annotate grouped findings, preserve all raw totals and policy inputs."""
    if review.get("status") != "observed":
        return review
    if original["Metadata"]["OS"]["Family"]!="debian":
        # Never interpret Ubuntu package evidence using Debian suite/tracker rules.
        rows=[]
        for row in review.get("rows") or []:
            evidence={"status":"unverified","reason":"Independent distribution vendor adapter not yet available"}
            rows.append({**row,"vendor_verification":evidence,
                         "residual_reason":residual_reason(row,evidence,{}) if row.get("after_occurrences") else None})
        return {**review,"rows":rows,"residual_review":residual_summary(rows),
                "vendor_verification":{"status":"unavailable","message":"Independent distribution vendor verification not yet available; direct DB evidence retained"}}
    release = str(original["Metadata"]["OS"]["Name"]).split(".")[0]
    discovery = (original.get("_appsec") or {}).get("fix_discovery") or {}
    captured = original_vendor_records(discovery)
    trusted_tracker = (discovery.get("snapshot_source") == TRACKER_URL
                       and discovery.get("snapshot_origin") in ("worker_https_download", "worker_https_cache")
                       and digest(discovery.get("snapshot_sha256")))
    candidate = execution.get("native_candidate") or {}
    bound = candidate.get("candidate_image_id") == review.get("candidate_image_id")
    catalog = (execution.get("native_plan") or {}).get("binary_discovery") or {}
    from . import severity_scope
    openssl_review=None
    nginx_review=None
    curl_review=None
    if severity_scope.focused(original):
        from . import openssl_cna, nginx_upstream, upstream_snapshot
        openssl_review=openssl_cna.Review()
        nginx_review=nginx_upstream.Review()
        curl_review=upstream_snapshot.CurlResidualReview()
    rows = []
    for row in review.get("rows") or []:
        evidence = {"status": "unverified", "reason": "No applicable authenticated remediation evidence"}
        before, after = row.get("before_identity"), row.get("after_identity")
        archive = archive_for(row, candidate, release) if bound else None
        if (row.get("before_occurrences") and before and after and archive
                and row.get("source_version_change") == "upgraded"
                and row.get("binary_version_change") == "upgraded"
                and row.get("assessment") != "identity_or_coverage_unknown"):
            evidence.update(archive_sha256=archive["archive_sha256"],
                            repository_origin_status=archive.get("repository_origin_status"))
            items = captured.get((row["package"], row["advisory_id"], before[0], before[1], before[2]), [])
            if items and all(item == items[0] for item in items):
                same = items[0].get("vendor_release") or {}
                fixed = same.get("fixed_version")
                if (same.get("status") == "resolved" and isinstance(fixed, str)
                        and fixed != "0" and vendor.VERSION.fullmatch(fixed)):
                    if not vendor.ge(before[2], fixed) and vendor.ge(after[2], fixed):
                        evidence.update(fixed_source_version=fixed, vendor_snapshot_sha256=discovery["snapshot_sha256"],
                                        vendor_url=items[0].get("vendor_url"), vendor_snapshot_origin=discovery.get("snapshot_origin"))
                        contradiction = any(t.get("same_release") is True and t.get("threshold_met") is False
                                            for t in row.get("thresholds") or [])
                        if contradiction:
                            evidence.update(status="conflicting_advisory", reason="Trivy has a higher same-release threshold")
                        elif trusted_tracker and archive.get("repository_origin_status") == STABLE:
                            evidence.update(status="vendor_supported_fix", reason="Authenticated stable archive and applicable Debian tracker fix threshold")
                        else:
                            evidence.update(status="vendor_threshold_lead", reason="Snapshot or archive suite applicability is not independently established")
            if evidence["status"] == "unverified":
                upstream = upstream_lead(row, archive, catalog, release)
                if upstream:
                    category=upstream["advisory"]["category"]
                    status,reason={
                        "UPSTREAM_REMEDIATION_LEAD":("upstream_fix_lead","Upstream range excludes exact candidate source version; distribution patch content remains unverified"),
                        "UPSTREAM_BOTH_AFFECTED":("upstream_still_affected","Official upstream range includes candidate release; Debian backported fixes and build applicability remain unverified"),
                        "UPSTREAM_NEW_EXPOSURE_LEAD":("upstream_regression_lead","Upstream range includes candidate but not original release; review distribution patch content"),
                        "UPSTREAM_NEITHER_AFFECTED_REVIEW":("upstream_not_affected_review","Upstream range excludes both releases; review Debian advisory and build applicability"),
                    }[category]
                    evidence.update(status=status,reason=reason,upstream=upstream)
        if evidence["status"]=="unverified":
            for adapter in (curl_review,openssl_review,nginx_review):
                if adapter is None:
                    continue
                upstream=adapter.compare(row)
                if not upstream:
                    continue
                category=upstream["advisory"]["category"]
                status={"UPSTREAM_REMEDIATION_LEAD":"upstream_fix_lead",
                        "UPSTREAM_BOTH_AFFECTED":"upstream_still_affected",
                        "UPSTREAM_NEW_EXPOSURE_LEAD":"upstream_regression_lead",
                        "UPSTREAM_NEITHER_AFFECTED_REVIEW":"upstream_not_affected_review"}[category]
                evidence.update(status=status,reason="Official upstream range; Debian patch content and build applicability remain unverified",upstream=upstream)
                break
        rows.append({**row, "vendor_verification": evidence,
                     "residual_reason": residual_reason(row,evidence,captured) if row.get("after_occurrences") else None})
    supported = [r for r in rows if r["vendor_verification"]["status"] == "vendor_supported_fix"]
    # Only initial occurrences may receive remediation credit. A higher
    # final multiplicity remains in the raw residual count.
    supported_remaining = sum(min(r["before_occurrences"], r["after_occurrences"]) for r in supported)
    leads = sum(r["after_occurrences"] for r in rows
                if r["vendor_verification"]["status"] in ("upstream_fix_lead", "vendor_threshold_lead"))
    from . import archive_reference
    reference = archive_reference.review(rows, release) if severity_scope.focused(original) else {"status":"disabled"}
    from . import source_remediation_plan
    source_plan = source_remediation_plan.build(rows, release, captured, trusted_tracker) if severity_scope.focused(original) else {"status":"disabled"}
    return {**review, "rows": rows, "residual_review": residual_summary(rows), "archive_reference": reference, "source_remediation_plan": source_plan, "vendor_verification": {
        "status": "observed", "assessment_counts": dict(Counter(r["vendor_verification"]["status"] for r in rows)),
        "authenticated_tracker_snapshot": bool(trusted_tracker),
        "candidate_archive_evidence_bound": bool(bound),
        "openssl_cna_network_attempts": openssl_review.network_attempts if openssl_review else 0,
        "openssl_cna_records_available": sum(x is not None for x in openssl_review.records.values()) if openssl_review else 0,
        "nginx_upstream_network_attempts": nginx_review.network_attempts if nginx_review else 0,
        "nginx_upstream_snapshot_available": bool(nginx_review and nginx_review.snapshot),
        "curl_residual_snapshot_available": bool(curl_review and curl_review.snapshot),
        "vendor_supported_original_occurrences": sum(r["before_occurrences"] for r in supported),
        "vendor_supported_still_reported_occurrences": supported_remaining,
        "remaining_upstream_or_vendor_lead_occurrences": leads,
        "raw_after_os_occurrences": review["after_os_occurrences"],
        "raw_after_os_without_vendor_supported_occurrences": review["after_os_occurrences"] - supported_remaining,
        "publication_authorized": False,
        "note": "Separate Debian advisory evidence metric, not a replacement scanner total or proof of patch content. Leads are not subtracted."
    }}
