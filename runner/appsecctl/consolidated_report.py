"""A single, self-contained, accessible Before/After pipeline report.

The report is regenerated at the same URL after patch/rescan. All counts come
from persisted Trivy scan rows and scan_diff records, never synthetic data.
"""
from __future__ import annotations

from html import escape
from typing import Any
from collections import defaultdict, Counter
from .finding_comparison import compare_findings, findings, normalized_target, report_metrics
from . import package_versions, source_correlation, severity_scope
from .remediation_audit import analyze as analyze_remediation
from .remediation_plan import build as build_remediation_plan, STRATEGIES


SEVERITIES = (("CRITICAL", "critical_count", "#d94362"),
              ("HIGH", "high_count", "#ef923c"),
              ("MEDIUM", "medium_count", "#e5bd56"),
              ("LOW", "low_count", "#2aa88a"),
              ("UNKNOWN", "unknown_count", "#8894a8"))


def e(value: Any) -> str:
    return escape(str(value) if value is not None else "—", quote=True)


def number(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (ValueError, TypeError):
        return 0


def phase(scans: list[dict], name: str) -> dict[str, Any] | None:
    matches = [s for s in scans if s.get("phase") == name]
    return matches[-1] if matches else None


def badge(value: str, kind: str) -> str:
    return '<span class="badge ' + kind + '">' + e(value) + "</span>"


def bars(scans: list[dict], original: dict | None, patched: dict | None) -> str:
    before, after = report_metrics(original), report_metrics(patched)
    if before is None:
        return '<p class="muted">Original scan evidence is missing or unverified; counts are unavailable.</p>'
    scale = max([v for m in (before,after) if m for v in m["severity"].values()] + [1])
    body = []
    for label, field, color in SEVERITIES:
        if label not in before["severity"]:
            continue
        old = before["severity"][label]
        new = after["severity"].get(label) if after else None
        old_width = max(1, round(old / scale * 100)) if old else 0
        new_width = max(1, round(new / scale * 100)) if new else 0
        body.append(
            '<div class="severity-row"><div class="severity-label" style="color:' + color + '">' + label + '</div>'
            '<div class="bar-pair"><div class="bar-lane"><div class="bar before" style="width:' +
            str(old_width) + '%;background:' + color + '"></div></div>'
            '<div class="bar-lane"><div class="bar after" style="width:' +
            str(new_width) + '%;background:' + color + '"></div></div></div>'
            '<div class="bar-count">' + str(old) + ' <span>→</span> ' + (str(new) if new is not None else "—") + "</div></div>"
        )
    return '<div class="legend"><span class="legend-before">■ Initial</span><span class="legend-after">■ After patch</span></div>' + "".join(body)


def unknown_detail(v):
    if v["severity"] != "UNKNOWN":
        return ""
    # Retain vendor rating as evidence, not an invented authoritative rating.
    vendor = v["vendor_severity"]
    mapping = {0: "UNKNOWN", 1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}
    ratings = ", ".join(str(k) + ": " + str(mapping.get(x, x)) for k, x in vendor.items()) if isinstance(vendor, dict) else ""
    scores = []
    if isinstance(v["cvss"], dict):
        for name, data in v["cvss"].items():
            if isinstance(data, dict):
                scores.extend(str(name) + " " + key + "=" + str(data[key]) for key in ("V3Score", "V2Score", "V40Score") if key in data)
    return "Unrated by Trivy. " + ("Vendor: " + ratings + ". " if ratings else "") + ("CVSS: " + ", ".join(scores) if scores else "No CVSS in scan evidence.")


def comparison_table(rows, verified, patched=None, *, low_only=False, focused=False):
    if not rows:
        return '<p class="muted">No recorded in-scope findings, or no verified results.</p>'
    body = []
    versions = package_inventory(patched) if verified else {}
    for old, new, state in rows:
        v = new or old
        sev = (old["severity"] + " → " + new["severity"]) if old and new and old["severity"] != new["severity"] else v["severity"]
        details = unknown_detail(v) or (unknown_detail(old) if old else "")
        if v["severity"] == "UNKNOWN" or (old and old["severity"] == "UNKNOWN"):
            details += " Source: " + str(v.get("severity_source") or "not supplied") + ". " + str(v.get("url") or "Advisory URL unavailable")
            if str(v["cve"]).startswith("TEMP-"):
                details += ". Temporary vendor/advisory ID, not an assigned CVE ID."
        key = (v["class"], v["type"], normalized_target(v["class"], v["target"]), v["package"])
        installed_after = new["installed"] if new else ", ".join(sorted(versions.get(key, []))) or None
        body.append("<tr>" + "".join("<td>" + e(x) + "</td>" for x in (
            v["cve"],))
            + "<td>" + e(sev) + ("<small class=\"unknown-evidence\">" + e(details) + "</small>" if details else "") + "</td>"
            + "".join("<td>" + e(x) + "</td>" for x in (v["package"], old["installed"] if old else None,
                installed_after, v["fixed"] or "No known fix", v["target"]))
            + '<td><span class="finding-state ' + ("fixed" if state == "Fixed" else "pending-state") + '">' + e("No longer detected" if state=="Fixed" else state)
            + '</span></td></tr>')
    return ('<p class="muted">No longer detected (Fixed) = absent in a linked rescan with target inventory; not proof of remediation. Coverage unknown = target inventory missing. '
            + ('HIGH/CRITICAL scope only; a finding leaving scope is not a verified fix.' if focused else ('LOW-only detail rows; included in all summary counts.' if low_only else 'LOW-only detail rows are available separately; included in all summary counts.')) + '</p>'
            '<div class="table-scroll"><table><thead><tr><th>CVE / ID</th><th>Severity</th><th>Package</th>'
            '<th>Before</th><th>After</th><th>Vendor fix version</th><th>Target</th><th>Status</th>'
            '</tr></thead><tbody>' + "".join(body) + "</tbody></table></div>")


def package_inventory(scan):
    data = defaultdict(set)
    for target in ((scan or {}).get("raw_report") or {}).get("Results", []):
        for pkg in target.get("Packages") or []:
            if pkg.get("Name") and pkg.get("Version"):
                data[(target.get("Class") or "", target.get("Type") or "", normalized_target(target.get("Class"), target.get("Target")), pkg["Name"])].add(package_versions.version(pkg,target.get("Type")) if target.get("Class")=="os-pkgs" else str(pkg["Version"]))
    return data


def package_upgrades(original, patched, verified, finding_rows=()):
    if not verified:
        return '<p class="muted">Package comparison requires verified scans.</p>'
    before, after = package_inventory(original), package_inventory(patched)
    if not before or not after:
        return '<p class="muted">Full package inventories not available in this historical scan.</p>'
    removed = Counter((v["class"], v["type"], normalized_target(v["class"], v["target"]), v["package"])
                      for v, new, state in finding_rows if v and state == "Fixed")
    rows = []
    for key in sorted(before.keys() & after.keys(), key=str):
        if before[key] != after[key]:
            rows.append("<tr>" + "".join("<td>" + e(x) + "</td>" for x in (key[-1], ", ".join(sorted(before[key])), ", ".join(sorted(after[key])), key[2], removed[key])) + "</tr>")
    return '<p class="muted">Version changes from actual Trivy package inventories; added/removed inventory keys: ' + str(len(after.keys()-before.keys())) + '/' + str(len(before.keys()-after.keys())) + '.</p><table><thead><tr><th>Package</th><th>Before</th><th>After</th><th>Target</th><th>Findings no longer detected</th></tr></thead><tbody>' + "".join(rows) + "</tbody></table>"



def independent_section(a,b):
    original=a.get("independent_scan") or {}
    patched=b.get("independent_scan") or {}
    comparison=b.get("independent_comparison") or {}
    if not original and not patched:
        return ""
    html='<section><h2>Independent Syft / Grype evidence</h2>'
    for label,record in (("Original",original),("Patched",patched)):
        html+='<p>'+e(label)+': '+e(record.get("status"))+' · packages: '+e(record.get("package_count"))+' · Grype matches: '+e(record.get("matches"))+' · '+e(record.get("message"))+'</p>'
        if record.get("status")=="completed":
            overlap=record.get("exact_id_overlap") or {}
            html+='<p class="muted">Exact advisory ID overlap: '+e(overlap.get("common"))+' · Trivy only: '+e(overlap.get("trivy_only"))+' · Grype only: '+e(overlap.get("grype_only"))+' · scanner-reported fix matches: '+e(len(record.get("reported_fixes") or []))+'</p>'
    if comparison:
        html+='<p>Comparison: '+e(comparison.get("status"))+' · No longer reported: '+e(comparison.get("no_longer_reported_count"))+' · Introduced: '+e(comparison.get("introduced_count"))+' · '+e(comparison.get("message"))+'</p>'
    return html+'<p class="muted">Independent counts are not additive. This evidence does not authorize publication or automatically suppress findings. Raw JSON artifacts retain exact findings.</p></section>'


def fleet_section(original, execution):
    evidence=((original or {}).get("raw_report") or {}).get("_appsec") or {}
    discovery=evidence.get("fix_discovery")
    plan=evidence.get("fleet_plan")
    if not discovery and not plan:
        return ""
    discovery=discovery or {}
    plan=plan or {}
    summary=(discovery.get("summary") or {}).get("trivy") or {}
    counts=summary.get("all_categories") or {}
    rows="".join("<tr><td>"+e(k)+"</td><td>"+e(v)+"</td></tr>" for k,v in sorted(counts.items()))
    updates=plan.get("updates") or {}
    changes="".join("<tr>"+"".join("<td>"+e(x)+"</td>" for x in (name, item.get("before"), item.get("after")))+"</tr>" for name,item in sorted(updates.items()))
    binary=plan.get("binary_discovery") or {}
    binary_rows="".join("<tr>"+"".join("<td>"+e(x)+"</td>" for x in (c.get("package"),c.get("before"),c.get("candidate"),c.get("source_version"),c.get("sha256"),c.get("dependency_status"),len(c.get("threshold_leads") or []),c.get("security_status")))+"</tr>" for c in binary.get("candidates") or [])
    binary_html=""
    if binary:
        binary_html=('<h3>Official signed package discovery</h3><p>'+e(binary.get("status"))+' · '+e(binary.get("suite"))+' · Candidates: '+e(binary.get("candidate_count"))+' · Automatic selections: '+e(binary.get("automatic_selection_count"))+'</p>'
                     '<p class="muted">'+e(binary.get("message"))+'</p><div class="table-scroll"><table><thead><tr><th>Package</th><th>Installed</th><th>Candidate</th><th>Source version</th><th>Archive SHA256</th><th>Dependency review</th><th>Threshold leads</th><th>Security review</th></tr></thead><tbody>'+binary_rows+'</tbody></table></div>')
        if binary.get("mirror_checks"):
            binary_html+='<h3>Approved mirror coverage</h3><p class="muted">Each mirror is independently authenticated. Incomplete coverage is not a no-update conclusion.</p><table><thead><tr><th>Mirror</th><th>Status</th><th>Version rounds</th><th>Detail</th></tr></thead><tbody>'
            for check in binary["mirror_checks"]:
                binary_html+='<tr>'+''.join('<td>'+e(check.get(k))+'</td>' for k in ("mirror","status","version_round_count","message"))+'</tr>'
            binary_html+='</tbody></table>'
            if len(binary["mirror_checks"])==1:
                binary_html+='<p class="muted">Only one authorized mirror was checked. Configure additional approved mirrors in Package Mirrors to broaden coverage; no newer version here does not mean no newer version exists elsewhere.</p>'
        scope=binary.get("version_target_summary") or {}
        if scope:
            binary_html+='<p>Version discovery: '+e(scope.get("matched_vulnerable_binaries"))+' vulnerable binaries matched · '+e(scope.get("binaries_with_no_fixed_version_findings"))+' with findings lacking FixedVersion · '+e(scope.get("matched_binaries_with_signed_candidate"))+' with signed newer candidates · '+e(scope.get("unmatched_finding_occurrences"))+' unmatched occurrences. FixedVersion is not a trial prerequisite.</p>'
        catalog=binary.get("official_repository_catalog") or {}
        if catalog:
            binary_html+='<h3>Official repository version availability</h3><p>'+e(catalog.get("status"))+' · With newer version: '+e(catalog.get("vulnerable_binaries_with_newer_version"))+' · Without newer version: '+e(catalog.get("vulnerable_binaries_without_newer_version"))+'</p><p class="muted">Versions listed in authenticated repository indexes; not an installation decision or a verified fix.</p><details><summary>All matched vulnerable packages</summary><div class="table-scroll"><table><thead><tr><th>Package</th><th>Installed</th>'
            for suite in catalog.get("suites") or []:
                binary_html+='<th>'+e(suite)+'</th>'
            binary_html+='</tr></thead><tbody>'
            for row in catalog.get("packages") or []:
                binary_html+='<tr><td>'+e(row.get("package"))+'</td><td>'+e(row.get("installed_version"))+'</td>'
                for suite in catalog.get("suites") or []:
                    binary_html+='<td>'+e(", ".join((row.get("newer_versions") or {}).get(suite) or []) or "—")+'</td>'
                binary_html+='</tr>'
            binary_html+='</tbody></table></div></details>'
        for source,sim in sorted((binary.get("simulations") or {}).items()):
            binary_html+='<p>'+e(source)+': '+e(sim.get("status"))+' · upgrades: '+e(sim.get("updates"))+' · additions: '+e(sim.get("additions"))+' · removals: '+e(sim.get("removals"))+(' · '+e(sim["reason"]) if sim.get("reason") else '')+'</p>'
            closure=sim.get("closure_review") or {}
            if closure:
                binary_html+='<p>Dependency closure review: '+e(closure.get("status"))+' · Changes: '+e(closure.get("package_changes"))+' · New dependencies: '+e(closure.get("additions"))+' · Blockers: '+e(", ".join(closure.get("blockers") or []) or "—")+'</p>'
                for row in closure.get("changes") or []:
                    archive=row.get("archive_metadata") or {}
                    binary_html+='<p>'+e(row.get("role"))+' · '+e(row.get("package"))+' · '+e(row.get("before") or "NEW")+' → '+e(row.get("after"))+' · Source: '+e(archive.get("source_package"))+' · SHA256: '+e(archive.get("sha256"))+'</p>'
        for alternative in binary.get("alternative_catalogs") or []:
            binary_html+='<h3>Alternative official Backports versions</h3><p>Version rank: '+e(alternative.get("version_rank"))+' · '+e(alternative.get("status"))+' · Candidates: '+e(alternative.get("candidate_count"))+'</p>'
            for c in alternative.get("candidates") or []:
                source=c.get("installed_source")
                binary_html+='<p>'+e(c.get("package"))+' · '+e(c.get("before"))+' → '+e(c.get("candidate"))+' · '+e(c.get("status"))+' · '+e(c.get("dependency_status"))+' · SHA256: '+e(c.get("sha256"))+' · Fallback blocker: '+e((alternative.get("fallback_blocked_groups") or {}).get(source) or "—")+'</p>'
        upstream=binary.get("curl_upstream_review") or {}
        if upstream:
            binary_html+='<p>Curl upstream review: '+e(upstream.get("status"))+' · New exposure leads: '+e(", ".join(upstream.get("new_exposure_ids") or []) or "—")+'</p>'
    external=plan.get("approved_binary_discovery") or {}
    if external:
        binary_html+='<h3>Approved external binary sources (review only)</h3><p>'+e(external.get("status"))+' · Policy SHA256: '+e(external.get("policy_sha256"))+'</p>'
        for source in external.get("repositories") or []:
            binary_html+='<p>'+e(source.get("id"))+' · '+e(source.get("status"))+' · '+e(source.get("suite"))+' · Keyring SHA256: '+e(source.get("keyring_sha256"))+' · Advisory evidence: '+e(source.get("advisory_status"))+'</p>'
            for c in source.get("candidates") or []:
                binary_html+='<p>'+e(c.get("package"))+' · '+e(c.get("before"))+' → '+e(c.get("candidate"))+' · '+e(c.get("status"))+' · Archive SHA256: '+e(c.get("sha256"))+' · Dependencies: '+e(c.get("dependency_status"))+' · Security: '+e(c.get("security_status"))+' · Matched CVEs: '+e(", ".join(v["id"] for v in c.get("operator_advisory_matches") or []))+'</p>'
    if discovery.get("repository")=="official Alpine main/community":
        binary_html+='<h3>Alpine APK candidate preview (review only)</h3><p>Release: '+e(discovery.get("release"))+' · Candidates: '+e(discovery.get("candidate_count"))+'</p>'
        for c in discovery.get("candidates") or []:
            binary_html+='<p>'+e(c.get("package"))+' · '+e(c.get("before"))+' → '+e(c.get("candidate"))+'</p>'
    if plan.get("backend")=="native_apk":
        val=plan.get("validation") or {}
        binary_html+='<h3>Native APK trial</h3><p>'+e(plan.get("status"))+' · Release: '+e(plan.get("release"))+' · Key policy SHA256: '+e(plan.get("key_policy_sha256"))+' · Signed index SHA256: '+e(plan.get("signed_index_sha256"))+'</p>'
        binary_html+='<p>Trivy reduction: '+e(val.get("trivy_net_reduction"))+' · Grype reduction: '+e(val.get("grype_net_reduction"))+' · Blockers: '+e(", ".join(val.get("blockers") or []))+'</p>'
    if plan.get("backend")=="native_ubuntu":
        val=plan.get("validation") or {}
        binary_html+='<h3>Native Ubuntu APT trial</h3><p>'+e(plan.get("status"))+' · '+e(plan.get("release"))+' · '+e(plan.get("message"))+'</p>'
        binary_html+='<p>Trivy reduction: '+e(val.get("trivy_net_reduction"))+' · Grype reduction: '+e(val.get("grype_net_reduction"))+' · Blockers: '+e(", ".join(val.get("blockers") or []))+'</p>'
    if plan.get("backend")=="native_rpm":
        val=plan.get("validation") or {}
        binary_html+='<h3>Native RPM trial</h3><p>'+e(plan.get("status"))+' · '+e(plan.get("distribution"))+' · '+e(plan.get("message"))+'</p>'
        binary_html+='<p>Trivy reduction: '+e(val.get("trivy_net_reduction"))+' · Grype reduction: '+e(val.get("grype_net_reduction"))+' · Blockers: '+e(", ".join(val.get("blockers") or []))+'</p>'
    trial=plan.get("backport_trial") or {}
    if trial:
        binary_html+='<h3>Local Backports trial</h3><p>'+e(trial.get("status"))+' · '+e(trial.get("source"))+' · '+e(trial.get("message"))+'</p>'
        binary_html+='<p>Incremental reduction: Trivy '+e(trial.get("trivy_net_reduction"))+' · Grype '+e(trial.get("grype_net_reduction"))+' · Blockers: '+e(", ".join(trial.get("blockers") or []) or "—")+'</p>'
        if "accepted_group_count" in trial:
            binary_html+='<p>Accepted groups: '+e(trial.get("accepted_group_count"))+' · '+e(", ".join(trial.get("accepted_groups") or []) or "—")+' · Eligible groups not attempted: '+e(trial.get("unattempted_group_count"))+' · Eligible version options: '+e(trial.get("eligible_version_options"))+' · Trial budget: '+e(trial.get("trial_limit"))+'</p>'
        scans=trial.get("scan_reuse") or {}
        if scans:
            binary_html+='<p>Trial scan reuse: '+e(scans.get("actual_trial_scans"))+' actual scans · '+e(scans.get("reused_trial_scans"))+' validated reuses · '+e(scans.get("frozen_db_snapshots"))+' frozen DB snapshots. Final workflow scan remains independent.</p>'
        if trial.get("elapsed_seconds") is not None:
            binary_html+='<p>Total trial elapsed time: '+e(trial["elapsed_seconds"])+' seconds.</p>'
        reuse=trial.get("archive_reuse") or {}
        if reuse:
            binary_html+='<p>Archive reuse: '+e(reuse.get("archive_cache_hits"))+' cache hits · '+e(reuse.get("archive_download_count"))+' archives downloaded · '+e(round(reuse.get("archive_download_bytes_avoided",0)/1048576,2))+' MiB download avoided. Exact pins rechecked before install.</p>'
        if trial.get("contains_version_only_steps"):
            binary_html+='<p class="muted">Local version-only upgrades retained: '+e(", ".join(trial.get("version_only_groups") or []))+' · These steps had unchanged findings or incomplete upstream review. No verified fix or production approval.</p>'
        for attempt in trial.get("attempts") or []:
            binary_html+='<p>Attempt: '+e(attempt.get("source"))+' · Version rank: '+e(attempt.get("version_rank"))+' · '+e(attempt.get("status"))+' · '+e(attempt.get("message"))+' · Blockers: '+e(", ".join(attempt.get("blockers") or []) or "—")+'</p>'
            if attempt.get("upstream_review_status"):
                binary_html+='<p>Upstream review: '+e(attempt["upstream_review_status"])+'</p>'
            if attempt.get("security_assessment"):
                binary_html+='<p>Security observation: '+e(attempt["security_assessment"])+' · Trivy net reduction: '+e(attempt.get("trivy_net_reduction"))+' · Grype net reduction: '+e(attempt.get("grype_net_reduction"))+'</p>'
            if attempt.get("added_dependencies"):
                binary_html+='<p>Planned additional dependencies: '+e(", ".join(attempt["added_dependencies"]))+' · Candidate result: '+e(attempt.get("status"))+'</p>'
            if attempt.get("superseded_packages"):
                binary_html+='<p>Previously upgraded packages advanced again: '+e(", ".join(attempt["superseded_packages"]))+'</p>'
            for row in attempt.get("target_observations") or []:
                binary_html+='<p>Trial package: '+e(row.get("package"))+' · '+e(row.get("before_version"))+' → '+e(row.get("candidate_version"))+' · Remaining raw advisory IDs: '+e(", ".join(row.get("remaining_advisory_ids") or []) or "—")+' · No longer reported (not verified fixed): '+e(", ".join(row.get("no_longer_reported_ids") or []) or "—")+' · Newly reported: '+e(", ".join(row.get("newly_reported_ids") or []) or "—")+'</p>'
    records=(execution.get("native_candidate") or {}).get("package_provenance") or {}
    if records:
        binary_html+='<h3>Archive and installed package identity</h3><p class="muted">Exact package/archive identity, not proof of repository origin or CVE remediation.</p><div class="table-scroll"><table><thead><tr><th>Binary</th><th>Version</th><th>Architecture</th><th>Source</th><th>Source version</th><th>SHA256</th><th>Approved index digest matched</th><th>Installed identity verified</th></tr></thead><tbody>'
        for name,row in sorted(records.items()):
            binary_html+='<tr>'+"".join('<td>'+e(v)+'</td>' for v in (name,row.get("binary_version"),row.get("architecture"),row.get("source_package"),row.get("source_version"),row.get("archive_sha256"),row.get("approved_index_digest_matched"),row.get("installed_identity_verified")))+'</tr>'
        binary_html+='</tbody></table></div>'
    external_trial=plan.get("external_trial") or {}
    if external_trial:
        binary_html+='<h3>Local external binary trial</h3><p>'+e(external_trial.get("status"))+' · '+e(external_trial.get("repository_id"))+' · '+e(external_trial.get("source"))+' · '+e(external_trial.get("message"))+'</p>'
        binary_html+='<p>Incremental reduction: Trivy '+e(external_trial.get("trivy_net_reduction"))+' · Grype '+e(external_trial.get("grype_net_reduction"))+' · Blockers: '+e(", ".join(external_trial.get("blockers") or []) or "—")+'</p>'
        binary_html+='<p>Observed advisory CVEs no longer reported: '+e(", ".join(v["package"]+" "+v["id"] for v in external_trial.get("observed_advisory_cves") or []) or "—")+'</p>'
    return ('<section><h2>V4 Fix Discovery &amp; signed binary plan</h2>'
            '<p>Vendor evidence: '+e(discovery.get("status"))+' · Snapshot SHA256: '+e(discovery.get("snapshot_sha256"))+'<br>Snapshot origin: '+e(discovery.get("snapshot_origin"))+' · File mtime (UTC): '+e(discovery.get("snapshot_file_mtime"))+'</p>'
            '<p>Repository plan: '+e(plan.get("status"))+' · Mirror: '+e(plan.get("mirror"))+'</p>'
            '<p class="muted">'+e(discovery.get("message"))+' '+e(plan.get("message"))+'</p>'
            '<table><thead><tr><th>Vendor evidence category</th><th>Findings</th></tr></thead><tbody>'+rows+'</tbody></table>'
            '<table><thead><tr><th>Planned existing package</th><th>Before</th><th>Candidate</th></tr></thead><tbody>'+changes+'</tbody></table>'
            +binary_html+
            '<p class="muted">Source leads are not installed fixes. Stable/security/updates and explicitly authorized local Backports trials. No package removal or custom compilation. '
            'A local test candidate is not authorized for publication. Workload tests remain required.</p></section>')


def source_correlation_section(original, patched, verified_pair):
    if not verified_pair:
        return ""
    result=source_correlation.compare(original["raw_report"],patched["raw_report"])
    if result["status"]=="unavailable":
        return ""
    html=('<section><h2>Debian source and binary correlation</h2><p class="muted">Observational counts, not verified fixes. Source migrations, new binary occurrences and missing source mappings remain visible.</p>'
          '<p>Mapping status: '+e(result["status"])+' · Binary finding occurrences: '+e(result["before_binary_occurrences"])+' → '+e(result["after_binary_occurrences"])+' · Unique advisory IDs: '+e(result["before_unique_advisory_ids"])+' → '+e(result["after_unique_advisory_ids"])+' · Source/advisory pairs: '+e(result["before_source_advisory_pairs"])+' → '+e(result["after_source_advisory_pairs"])+'</p>'
          '<p>New advisory IDs: '+e(", ".join(result["new_advisory_ids"]) or "—")+' · New binary occurrences of existing advisory IDs: '+e(result["new_binary_occurrences_existing_advisory"])+' · Unmapped occurrences: '+e(result["before_unmapped_occurrences"])+' → '+e(result["after_unmapped_occurrences"])+'</p>')
    for row in result["source_migrations"]:
        html+='<p>Source migration: '+e(row["binary_package"])+' · '+e(row["before_source"])+' → '+e(row["after_source"])+'</p>'
    html+='<div class="table-scroll"><table><thead><tr><th>Source package</th><th>Before occurrences</th><th>After occurrences</th><th>Before advisory IDs</th><th>After advisory IDs</th><th>No longer observed IDs (not verified fixed)</th><th>Newly observed IDs</th></tr></thead><tbody>'
    for row in result["sources"]:
        html+='<tr>'+"".join('<td>'+e(v)+'</td>' for v in (row["source_package"],row["before_occurrences"],row["after_occurrences"],row["before_advisory_ids"],row["after_advisory_ids"],", ".join(row["no_longer_observed_ids"]),", ".join(row["newly_observed_ids"])))+'</tr>'
    return html+'</tbody></table></div></section>'


def evidence_reconciliation_section(patched, verified_pair):
    if not verified_pair or not patched:
        return ""
    record=((patched.get("raw_report") or {}).get("_appsec") or {}).get("evidence_reconciliation")
    if not record:
        return ""
    html='<section><h2>Advisory evidence reconciliation</h2><p class="muted">Captured original vendor evidence compared with final binary/source inventory. Findings are not suppressed and thresholds are not verified fixes.</p>'
    html+='<p>Status: '+e(record.get("status"))+' · Vendor snapshot SHA256: '+e(record.get("snapshot_sha256"))+'</p>'
    if record.get("status")!="observed":
        return html+'<p>'+e(record.get("message"))+'</p></section>'
    html+='<table><thead><tr><th>Assessment</th><th>Binary/advisory identities</th></tr></thead><tbody>'
    for status,count in sorted((record.get("assessment_counts") or {}).items()):
        html+='<tr><td>'+e(status)+'</td><td>'+e(count)+'</td></tr>'
    html+='</tbody></table><details><summary>Per-finding evidence (all severities)</summary><div class="table-scroll"><table><thead><tr><th>Package</th><th>Advisory</th><th>Before / after occurrences</th><th>Before source version</th><th>After source version</th><th>Release thresholds</th><th>Assessment</th><th>Archive identity verified</th></tr></thead><tbody>'
    for row in record.get("rows") or []:
        thresholds=", ".join(str(t["release"])+" "+str(t["fixed_source_version"])+(" (met)" if t["threshold_met"] else " (not met)") for t in row.get("thresholds") or [])
        html+='<tr>'+"".join('<td>'+e(v)+'</td>' for v in (row["package"],row["id"],str(row["before_occurrences"])+" / "+str(row["after_occurrences"]),row.get("before_source_version"),row.get("after_source_version"),thresholds or "—",row["assessment"],row.get("installed_archive_identity_verified")))+'</tr>'
    return html+'</tbody></table></div></details><p class="muted">Repository origin and patch content remain unverified. No automatic publication or VEX.</p></section>'



def direct_db_section(original, patched, verified_pair):
    initial = ((original or {}).get("raw_report") or {}).get("_appsec") or {}
    final = ((patched or {}).get("raw_report") or {}).get("_appsec") or {}
    snapshot = initial.get("direct_db_snapshot")
    record = final.get("direct_db_review")
    if not snapshot and not record:
        return ""
    html = '<section><h2>V5 direct vulnerability database review</h2>'
    html += '<p class="muted">Native package versions compared independently with the Trivy DB. No scanner finding is hidden or counted as a verified fix solely because a package version increased.</p>'
    if not verified_pair or not record:
        return html + '<p>Review unavailable: a completed, comparable final scan is required.</p></section>'
    html += '<p>Status: ' + e(record.get("status")) + '</p>'
    if record.get("status") != "observed":
        return html + '<p>' + e(record.get("message")) + '</p></section>'
    html += '<p>Database SHA256: ' + e(record.get("db_sha256")) + '<br>Scanner image ID: ' + e(record.get("scanner_image_id")) + '</p>'
    family=e(record.get("os_family","debian"))
    rpm_scope=record.get("advisory_package_kind")=="binary_module_evr"
    version_label="Binary EVR" if rpm_scope else "Source version"
    package_label="Binary/module advisory key" if rpm_scope else "Source package"
    html += '<p>Advisory key: '+e(package_label)+' · Version order: '+e(version_label)+'</p>'
    html += '<p>Initial '+family+' OS occurrences: ' + e(record.get("before_os_occurrences")) + ' · Final '+family+' OS occurrences: ' + e(record.get("after_os_occurrences")) + ' · Independently verified fixes: ' + e(record.get("verified_fix_count")) + ' (not established)</p>'
    contexts=record.get("redhat_context_review") or []
    if contexts:
        html += '<details><summary>Red Hat CPE context evidence — '+e(sum(x["status"]=="same_cpe_context" for x in contexts))+' / '+e(len(contexts))+' mapped package keys</summary>'
        html += '<p class="muted">Scanner-bound Content Sets/NVR mappings; not signed independent vendor provenance. Missing or changed CPE contexts cannot establish a fix.</p><div class="table-scroll"><table><thead><tr><th>Advisory key</th><th>Before context</th><th>After context</th><th>Before CPE indices</th><th>After CPE indices</th><th>Status</th></tr></thead><tbody>'
        for item in contexts:
            def describe(ctx):
                if not ctx:
                    return "—"
                return str(ctx["origin"])+": "+", ".join(list(ctx["repositories"])+list(ctx["nvrs"]))
            vals=(item["package_key"],describe(item.get("before_context")),describe(item.get("after_context")),item["before_cpe_indices"],item["after_cpe_indices"],item["status"])
            html += '<tr>'+''.join('<td>'+e(v)+'</td>' for v in vals)+'</tr>'
        html += '</tbody></table></div></details>'
    focused=severity_scope.focused((original or {}).get("raw_report"))
    if "package_version_review" in record:
        html += '<h3>All originally vulnerable packages — direct DB result</h3><p>Fixed by DB applicability: ' + e(record.get("db_fixed_original_occurrences")) + ' · Still matches (including unknown fix version): ' + e(record.get("db_vulnerable_original_occurrences")) + ' · Unresolved: ' + e(record.get("db_unknown_original_occurrences")) + '</p>'
        html += '<p class="muted">' + ("HIGH/CRITICAL only. " if focused else "All initial severities. ") + 'Fixed by DB means the installed '+e(version_label.lower())+' crossed an applicable same-release threshold; not independent runtime proof. Missing or contradictory evidence remains unresolved. Raw Trivy totals are separate.</p>'
        html += '<div class="table-scroll"><table><thead><tr><th>Package</th><th>Installed before</th><th>Installed after</th><th>'+e(version_label)+' after</th><th>Change</th><th>Initial</th><th>Final Trivy</th><th>Fixed by DB</th><th>DB matches</th><th>Match without known fix</th><th>Unresolved</th><th>Upgrade outcome</th><th>Newer repository versions / trial details</th></tr></thead><tbody>'
        for p in record["package_version_review"]:
            values = [p.get(k) for k in ("package", "before_version", "after_version", "source_version_after", "version_change", "initial_occurrences", "final_scanner_occurrences", "fixed_by_db", "db_vulnerable_match", "db_match_no_known_fix")]
            values.append(p["db_unknown"] + p["db_no_match_without_upgrade"])
            values.append(p.get("upgrade_status"))
            choices = "; ".join(str(entry.get("mirror") or "—") + " / " + suite + ": " + ", ".join(versions)
                                for entry in p.get("repository_versions_by_mirror") or []
                                for suite, versions in (entry.get("newer_versions") or {}).items() if versions)
            if not choices:
                choices = "; ".join(suite + ": " + ", ".join(versions)
                                    for suite, versions in (p.get("newer_versions_by_suite") or {}).items() if versions)
            trials = "; ".join(" / ".join(str(x) for x in (t.get("mirror"), t.get("status"), t.get("reason"),
                                  ", ".join(t.get("blockers") or [])) if x)
                               for t in p.get("trial_outcomes") or [])
            rejected = "; ".join(str(g.get("mirror") or "—") + " / rank " + str(g.get("version_rank")) + ": " +
                                 ", ".join(g.get("reasons") or []) +
                                 (" / " + g["simulation_reason"] if g.get("simulation_reason") else "")
                                 for g in p.get("candidate_group_review") or [] if g.get("status")=="blocked")
            values.append(" · ".join(x for x in (choices, trials, rejected) if x) or "—")
            html += '<tr>' + "".join('<td>' + e(v) + '</td>' for v in values) + '</tr>'
        html += '</tbody></table></div>'
    vendor_review = record.get("vendor_verification") or {}
    if vendor_review.get("status") == "observed":
        html += '<h3>Independent vendor advisory evidence</h3><p>Vendor-supported initial occurrences: ' + e(vendor_review.get("vendor_supported_original_occurrences")) + ' · Still reported but vendor-supported: ' + e(vendor_review.get("vendor_supported_still_reported_occurrences")) + ' · Remaining upstream/vendor leads: ' + e(vendor_review.get("remaining_upstream_or_vendor_lead_occurrences")) + '</p>'
        html += '<p>Raw final Debian OS count: ' + e(vendor_review.get("raw_after_os_occurrences")) + ' · Raw final count excluding vendor-supported occurrences (advisory review only): ' + e(vendor_review.get("raw_after_os_without_vendor_supported_occurrences")) + '</p><p class="muted">' + e(vendor_review.get("note")) + '</p>'
    elif vendor_review:
        html += '<p>Independent vendor review unavailable: ' + e(vendor_review.get("message")) + '</p>'
    residual = record.get("residual_review") or {}
    if residual:
        html += '<h3>Why findings remain — final occurrences</h3><p>All remaining '+family+' OS occurrences: ' + e(residual.get("remaining_occurrences")) + '</p>'
        html += '<p class="muted">Each final occurrence has one primary explanation. Cross-release thresholds and upstream leads are research evidence, not confirmed fixes. Raw scanner counts are unchanged.</p>'
        html += '<table><thead><tr><th>Reason</th><th>Occurrences</th></tr></thead><tbody>'
        for reason, count in sorted((residual.get("by_reason") or {}).items(), key=lambda x:(-x[1],x[0])):
            html += '<tr><td>' + e(reason.replace("_"," ")) + '</td><td>' + e(count) + '</td></tr>'
        html += '</tbody></table><p>Version changes: ' + e(" · ".join(str(k)+": "+str(v) for k,v in sorted((residual.get("by_binary_change") or {}).items()))) + '</p>'
        html += '<details><summary>Remaining findings by '+e(package_label.lower())+'</summary><div class="table-scroll"><table><thead><tr><th>'+e(package_label)+'</th><th>Occurrences</th><th>Reason breakdown</th></tr></thead><tbody>'
        for source in residual.get("by_source") or []:
            html += '<tr><td>' + e(source["source"]) + '</td><td>' + e(source["occurrences"]) + '</td><td>' + e(" · ".join(k.replace("_"," ")+": "+str(v) for k,v in sorted(source["reasons"].items()))) + '</td></tr>'
        html += '</tbody></table></div></details>'
    source_plan = record.get("source_remediation_plan") or {}
    if source_plan.get("status") == "observed":
        html += '<h3>Source-level remediation research plan</h3><p class="muted">Group residual binary occurrences by exact source version and advisory. Cross-release thresholds are patch research leads only, never install targets or verified fixes.</p>'
        html += '<p>Mapped residual occurrences: '+e(source_plan.get("mapped_occurrences"))+' · Unmapped occurrences: '+e(source_plan.get("unmapped_occurrences"))+'</p>'
        html += '<div class="table-scroll"><table><thead><tr><th>Source / installed version</th><th>Binary packages</th><th>Occurrences</th><th>Unique advisories</th><th>Advisories with other-release leads</th><th>Highest observed thresholds by release (partial coverage labelled)</th></tr></thead><tbody>'
        for group in source_plan.get("groups") or []:
            floors = " · ".join(str(k)+": "+str(val["highest_observed_threshold"])+" ("+str(val["advisories_covered"])+"/"+str(group["advisory_count"])+")" for k,val in sorted(group["release_leads"].items()))
            html += '<tr>'+"".join('<td>'+e(x)+'</td>' for x in (group["source"]+" / "+group["installed_source_version"],", ".join(group["binary_packages"]),group["occurrences"],group["advisory_count"],group["advisories_with_other_release_leads"],floors or "—"))+'</tr>'
            for item in group["advisories"]:
                html += '<tr><td>'+e(item["id"])+'</td><td>'+e(", ".join(item["binary_packages"]))+'</td><td>'+e(item["occurrences"])+'</td><td colspan="3">'+e(" · ".join(item["evidence"]) or "No known applicable threshold")+'</td></tr>'
        html += '</tbody></table></div>'
    contracts = record.get("source_build_contracts") or {}
    if contracts.get("status") in ("observed","partial"):
        html += '<h3>Source build targets from verified image inventory</h3><p class="muted">All installed sibling binaries of each residual source version are required, including binaries with no findings. These are research contracts, not build or installation authorization.</p>'
        html += '<p>Target image: '+e(contracts.get("target_image_id"))+' · Platform: '+e(contracts.get("platform"))+' · Prepared contracts: '+e(len(contracts.get("contracts") or []))+' · Blocked sources: '+e(len(contracts.get("blocked") or []))+'</p>'
        html += '<details><summary>Required binary outputs</summary><div class="table-scroll"><table><thead><tr><th>Source / installed version</th><th>Required binary package identities</th></tr></thead><tbody>'
        for item in contracts.get("contracts") or []:
            required = ", ".join(x["package"]+":"+x["architecture"] for x in item["required_binaries"])
            html += '<tr><td>'+e(item["source"]+" / "+item["source_version"])+'</td><td>'+e(required)+'</td></tr>'
        for item in contracts.get("blocked") or []:
            html += '<tr><td>'+e(item["source"])+'</td><td>'+e(item["reason"])+'</td></tr>'
        html += '</tbody></table></div></details>'
    elif contracts:
        html += '<p>Source build contract unavailable: '+e(contracts.get("reason"))+'</p>'
    worklist=record.get("source_worklist") or {}
    if worklist.get("status")=="observed":
        html += '<h3>Source remediation worklist — awaiting reviewed lab inputs</h3>'
        html += '<p>OS occurrences remaining: '+e(worklist["raw_remaining_os_occurrences"])+' · Awaiting inputs: '+e(worklist["awaiting_inputs_occurrences"])+' · Blocked: '+e(worklist["blocked_occurrences"])+' · Unresolved: '+e(worklist["unresolved_occurrences"])+' · Non-OS occurrences outside source adapter: '+e(worklist["non_os_occurrences_outside_source_adapter"])+'</p>'
        html += '<p class="muted">Not executed. No additional fixes or publication authorization. Export JSON with the source-worklist CLI for reviewed offline lab preparation.</p>'
        html += '<div class="table-scroll"><table><thead><tr><th>Source / version</th><th>Occurrences</th><th>Advisories</th><th>Status</th><th>Reason</th></tr></thead><tbody>'
        for item in worklist["entries"]:
            html += '<tr>'+''.join('<td>'+e(v)+'</td>' for v in (item["source"]+' / '+item["source_version"],item["remaining_occurrences"],', '.join(item["advisories"]),item["status"],item["reason"]))+'</tr>'
        html += '</tbody></table></div>'
    elif worklist:
        html += '<p>Source worklist unavailable: '+e(worklist.get("reason"))+'</p>'
    reference = record.get("archive_reference") or {}
    if reference.get("status") not in (None, "disabled"):
        html += '<h3>Independent Debian source archive reference</h3><p class="muted">Source versions are research leads only: not signed binary availability, ABI compatibility, a mirror freshness verdict or remediation evidence. Raw counts remain unchanged.</p>'
        html += '<p>Status: '+e(reference.get("status"))+' · Sources selected: '+e(reference.get("selected_sources"))+' · Sources not queried: '+e(reference.get("unselected_sources"))+'</p>'
        html += '<div class="table-scroll"><table><thead><tr><th>Source</th><th>Installed source version</th><th>Remaining occurrences</th><th>Reference suite/version</th><th>Status</th><th>Evidence URL / SHA256</th></tr></thead><tbody>'
        for item in reference.get("rows") or []:
            versions = " · ".join(str(k)+": "+str(v) for k,v in sorted((item.get("newest_by_suite") or {}).items()))
            evidence = " · ".join(str(x) for x in (item.get("url"),item.get("sha256"),item.get("origin")) if x)
            html += '<tr>'+"".join('<td>'+e(x)+'</td>' for x in (item.get("source"),item.get("installed"),item.get("occurrences"),versions,item.get("status"),evidence))+'</tr>'
        html += '</tbody></table></div>'
    html += '<p>Still reported after binary upgrade: ' + e(record.get("still_reported_after_binary_upgrade_occurrences")) + ' · Still reported after '+e(version_label.lower())+' upgrade: ' + e(record.get("still_reported_after_source_upgrade_occurrences")) + ' (not verified fixed)</p>'
    html += '<p>Native inventory check: initial ' + e((record.get("original_native_inventory_check") or {}).get("package_identities")) + ' identities; final ' + e((record.get("candidate_native_inventory_check") or {}).get("package_identities")) + ' identities.</p>'
    html += '<table><thead><tr><th>Assessment</th><th>Package/advisory groups</th></tr></thead><tbody>'
    for status, count in sorted((record.get("assessment_counts") or {}).items()):
        html += '<tr><td>' + e(status) + '</td><td>' + e(count) + '</td></tr>'
    html += '</tbody></table><details><summary>Before/after package and advisory evidence</summary><div class="table-scroll"><table><thead><tr><th>Package</th><th>'+e(package_label)+'</th><th>Architecture</th><th>Advisory</th><th>Installed before</th><th>Installed after</th><th>'+e(version_label)+' after</th><th>Binary change</th><th>Occurrences before / after</th><th>DB thresholds by release</th><th>Assessment</th><th>Direct DB match</th><th>Fixed by DB</th><th>Vendor evidence</th><th>Remaining reason</th></tr></thead><tbody>'
    for row in record.get("rows") or []:
        before = row.get("before_identity") or [None, None, None, None]
        after = row.get("after_identity") or [None, None, None, None]
        thresholds = ", ".join(str(t["release"]) + ": " + str(t["fixed_source_version"] or "unknown") + (" (met)" if t["threshold_met"] is True else " (not met)" if t["threshold_met"] is False else " (unknown)") for t in row.get("thresholds") or [])
        ve = row.get("vendor_verification") or {}
        uv = ve.get("upstream") or {}
        advisory = uv.get("advisory") or {}
        scope_detail = "Upstream component: " + advisory["upstream_component_scope"] if advisory.get("upstream_component_scope") in ("tool","lib","both") else None
        severity_detail = "Upstream severity: " + advisory["upstream_severity"] if advisory.get("upstream_severity") else None
        commit_detail = "Upstream fix commits (research only): " + ", ".join(advisory["upstream_fix_commits"]) if advisory.get("upstream_fix_commits") else None
        detail = " · ".join(str(x) for x in (ve.get("status"), ve.get("reason"),
            ve.get("fixed_source_version"), ve.get("vendor_url"), ve.get("archive_sha256"),
            ve.get("vendor_snapshot_sha256"), uv.get("feed_sha256"),
            advisory.get("url"), scope_detail, severity_detail, commit_detail) if x)
        values = (row["package"], after[1] or before[1], after[3] or before[3], row["advisory_id"], before[0], after[0], after[2], row.get("binary_version_change"),
                  str(row["before_occurrences"]) + " / " + str(row["after_occurrences"]), thresholds, row["assessment"],
                  row.get("direct_db_match"), row.get("fixed_by_db"), detail or "—", row.get("residual_reason"))
        html += '<tr>' + "".join('<td>' + e(v) + '</td>' for v in values) + '</tr>'
    html += '</tbody></table></div></details>'
    review_only = [r for r in record.get("candidate_db_review_rows") or [] if not r.get("scanner_reported_name_match")]
    html += '<details><summary>Additional DB review leads (not confirmed findings): ' + e(len(review_only)) + '</summary><div class="table-scroll"><table><thead><tr><th>Package</th><th>Architecture</th><th>Version</th><th>Advisory</th></tr></thead><tbody>'
    for row in review_only:
        html += '<tr>' + "".join('<td>' + e(row.get(k)) + '</td>' for k in ("package", "architecture", "binary_version", "advisory_id")) + '</tr>'
    return html + '</tbody></table></div></details><p class="muted">Other release thresholds are leads only. Missing fixes or DB records do not establish security. All raw scanner counts remain unchanged.</p></section>'


def remediation_section(result):
    if result["status"] != "original_verified":
        return '<section><h2>Remediation coverage</h2><p class="muted">Verified original evidence unavailable; coverage cannot be measured.</p></section>'
    labels = {"os_known_fix": "OS — known fix", "os_no_reported_fix": "OS — no reported fix",
              "application_known_fix": "Application — known fix", "application_no_reported_fix": "Application — no reported fix",
              "other": "Other scope", "ambiguous": "Ambiguous identity"}
    items = []
    for key, label in labels.items():
        row = result["cohorts"][key]
        rate = row["disappearance_rate_pct"]
        items.append('<tr>' + ''.join('<td>' + e(x) + '</td>' for x in
            (label, row["original"], row["remaining"], row["no_longer_detected"],
             row["coverage_unknown"], str(rate) + "%" if rate is not None else None)) + '</tr>')
    expected = (result["expected_v2_input"] or {}).get("finding_count", 0)
    notes = ''.join('<li>' + e(w) + '</li>' for w in result["warnings"])
    scope_text="HIGH/CRITICAL only" if result.get("severity_scope")=="critical_high" else "All severities, including LOW"
    return ('<section><h2>Remediation coverage</h2><p>Expected OS backend input: ' + e(expected) +
            ' findings (legacy targeted baseline) · Recorded input: ' + e(result["input_status"]) + '</p>'
            '<p class="muted">Scope: ' + e(scope_text) + '; application fixes are not attempted by the current backend. '
            'A reported fix is not a guarantee that a compatible package is available.</p>'
            '<div class="table-scroll"><table><thead><tr><th>Scope</th><th>Initial</th><th>Still detected</th>'
            '<th>No longer detected</th><th>Coverage unknown</th><th>Disappearance rate</th>'
            '</tr></thead><tbody>' + ''.join(items) + '</tbody></table></div><ul class="muted">' + notes + '</ul></section>')


def plan_section(payload, verified_pair):
    plan = build_remediation_plan(payload, "residual" if verified_pair else "original")
    if plan["status"] != "planned":
        return ""
    rows = []
    for strategy, counts in sorted(plan["strategy_summary"].items()):
        label, readiness, requirement = STRATEGIES[strategy]
        rows.append("<tr>" + "".join("<td>" + e(x) + "</td>" for x in
                    (label, counts["package_groups"], counts["findings"], counts["reported_fix_findings"], readiness))
                    + "</tr>")
    return ('<section><h2>Suggested next actions</h2><p class="muted">Deterministic planning from '
            + e(plan["stage"]) + ' evidence. Counts are limited to the recorded scan scope and are not expected fixes; '
            'experimental strategies are not enabled for execution.</p><div class="table-scroll">'
            '<table><thead><tr><th>Strategy</th><th>Package groups</th><th>Findings</th>'
            '<th>Reported fixes</th><th>Readiness</th></tr></thead><tbody>' + "".join(rows)
            + '</tbody></table></div></section>')


def optimization_section(payload):
    run=payload.get("optimization") or {}
    result=run.get("result") or {}
    if run.get("state")!="completed" or result.get("comparison")!="frozen_db":
        return ""
    before=result.get("original_severity") or (result.get("base_severity") if run.get("stage")=="original" else None)
    after=result.get("candidate_severity") or {}
    a,b=result.get("original_findings"),result.get("overall_findings")
    focused=result.get("severity_scope")=="critical_high"
    scope_text="HIGH/CRITICAL" if focused else "all severities"
    rows="".join("<tr><td>"+e(s)+"</td><td>"+e((before or {}).get(s))+"</td><td>"+e(after.get(s))+"</td></tr>"
                 for s in (severity_scope.LEVELS if focused else ("CRITICAL","HIGH","MEDIUM","LOW","UNKNOWN")))
    html=('<section><h2>Final optimized candidate — frozen DB comparison</h2>'
          '<p>Original → final findings ('+e(scope_text)+'): <strong>'+e(a)+' → '+e(b)+'</strong></p>'
          '<p>Net reduction: '+e(a-b if isinstance(a,int) and isinstance(b,int) else None)+
          ' · Introduced: '+e(result.get("overall_introduced"))+
          ' · Unknown coverage: '+e(result.get("overall_coverage_unknown",result.get("coverage_unknown") if run.get("stage")=="original" else None))+'</p>'
          '<p>Local image: '+e(result.get("candidate"))+' · Image ID: '+e(result.get("candidate_image_id"))+'</p>'
          '<p>Security comparison blockers: '+e(", ".join(result.get("comparison_blockers") or []) or "None recorded")+
          '. Functional compatibility not verified; publication not authorized.</p>'
          '<table><thead><tr><th>Severity</th><th>Original</th><th>Final optimized</th></tr></thead><tbody>'+rows+'</tbody></table>')
    raw=result.get("frozen_reports") or []
    if len(raw)>=2:
        final=findings(raw[-1])
        html+='<details><summary>Final candidate findings ('+e(scope_text)+')</summary><table><thead><tr><th>CVE / ID</th><th>Severity</th><th>Package</th><th>Installed</th><th>Vendor fix</th></tr></thead><tbody>'
        html+="".join("<tr>"+"".join("<td>"+e(v.get(k))+"</td>" for k in ("cve","severity","package","installed","fixed"))+"</tr>" for v in final)
        html+='</tbody></table></details>'
    else:
        html+='<p class="muted">Historical candidate: aggregate scan evidence is available; individual candidate findings were not retained. A new scan is required for the full list.</p>'
    return html+'</section>'


def render(resource_id: str, payload: dict[str, Any]) -> str:
    p = dict(payload.get("pipeline") or {})
    scans = [dict(x) for x in (payload.get("scans") or [])]
    original, patched = phase(scans, "original"), phase(scans, "patched")
    diff = (payload.get("diffs") or [])
    latest_diff = dict(diff[-1]) if diff else None
    policies = (payload.get("policies") or [])
    final_policy = next((dict(x) for x in reversed(policies)
                         if patched and str(x.get("scan_id")) == str(patched.get("id"))), None)
    if not patched or patched.get("status") != "success":
        final_policy = None
    a = (original.get("raw_report") or {}).get("_appsec") or {} if original else {}
    b = (patched.get("raw_report") or {}).get("_appsec") or {} if patched else {}
    db_warnings="".join('<p class="muted">WARNING: '+e(label)+' scan used overdue Trivy DB (age hours: '+e(meta.get("age_hours"))+'; updated: '+e(meta.get("updated_at"))+'). Automatic publication blocked.</p>'
                       for label,meta in (("Original",a.get("trivy_db") or {}),("Patched",b.get("trivy_db") or {})) if meta.get("fresh") is False)
    remediation = analyze_remediation(payload)
    verified_pair = remediation["comparison"] == "observed"
    if not verified_pair:
        final_policy = None
        latest_diff = None
    elif latest_diff and (str(latest_diff.get("original_scan_id")) != str(original.get("id")) or
                          str(latest_diff.get("patched_scan_id")) != str(patched.get("id"))):
        latest_diff = None
    recommended = str(final_policy.get("status")) if final_policy else "pending"
    advisory = {
        "recommended": ("Recommended for publication", "good", "Post-patch findings meet the configured recommendation thresholds."),
        "not_recommended": ("Publication not recommended", "bad", "Post-patch findings exceed advisory thresholds. A human must review the risks."),
        "pending": ("Recommendation pending", "neutral", "Recommendation is calculated only after the patched scan completes."),
    }.get(recommended, ("Legacy policy status: " + recommended, "neutral", "Older workflow policy result; please review before publishing."))
    linked_patch=next((x for x in reversed(payload.get("patches") or [])
                       if patched and x.get("status")=="success"
                       and x.get("local_image_id")==b.get("image_id") and b.get("image_id")
                       and str(x.get("source_scan_id"))==str(original.get("id") if original else None)),{})
    local_evidence=linked_patch.get("execution_evidence") or {}
    if str(local_evidence.get("strategy") or "").startswith("fleet_native_"):
        advisory=("Local lab candidate — publication blocked","neutral",
                  "Scanner thresholds are advisory. V4 native candidates cannot be published; workload compatibility and security improvement are not established by installation alone.")
        if (local_evidence.get("native_candidate") or {}).get("contains_version_only_steps"):
            advisory=("Local version-only candidate — security improvement unverified","neutral",
                      "One or more upgrades had unchanged scanner findings or incomplete upstream review. All remaining findings remain in scope. Publication is blocked.")
    focused=severity_scope.focused((original or {}).get("raw_report"))
    scope_text="HIGH/CRITICAL only" if focused else "All severities, including LOW"
    original_metrics, patched_metrics = report_metrics(original), report_metrics(patched)
    original_total = original_metrics["total"] if original_metrics else None
    patched_total = patched_metrics["total"] if patched_metrics else None
    value = lambda x: str(x) if x is not None else "—"
    metric = lambda label,count,note: '<div class="metric"><span>' + e(label) + '</span><strong>' + e(value(count)) + '</strong><small>' + e(note) + "</small></div>"
    rows = compare_findings(original, patched, verified_pair, include_low=True)
    visible_rows = [row for row in rows if any(v and v["severity"]!="LOW" for v in row[:2])]
    low_rows = [row for row in rows if not any(v and v["severity"]!="LOW" for v in row[:2])]
    if verified_pair and (a.get("trivy_version") != b.get("trivy_version") or a.get("trivy_info") != b.get("trivy_info")):
        comparison_warning = '<p class="muted">Scanner or database evidence changed between scans; finding differences may include feed changes.</p>'
    else:
        comparison_warning = ""
    states = Counter(row[2] for row in rows)
    initial_rows = [old for old, new, state in rows if old] if original_metrics else []
    final_rows = findings(patched) if verified_pair else []
    initial_fixable = sum(bool(v["fixed"]) for v in initial_rows)
    from .scan_evidence import patch_eligibility
    eligibility = patch_eligibility(original)
    eligibility_html = ('<p>OS findings with known fix: ' + e(eligibility["os_fixable"]) +
                        ' · OS without known fix: ' + e(eligibility["os_no_known_fix"]) +
                        ' · Application findings with known fix: ' + e(eligibility["application_fixable"]) +
                        ' · Application without known fix: ' + e(eligibility["application_no_known_fix"]) +
                        '</p><p class="muted">' + e(eligibility["message"]) +
                        ' Eligibility scope: ' + e(scope_text) + '.</p>')
    removed_fixable = sum(bool(old["fixed"]) for old, new, state in rows if old and state == "Fixed")
    net = original_total-patched_total if verified_pair and original_total is not None and patched_total is not None else None
    pct = f"{100*net/original_total:.2f}%" if net is not None and original_total else "—"
    cards = (metric("Initial scan", original_total, scope_text)
             + metric("After patch", patched_total, scope_text + "; verified raw Trivy evidence")
             + metric("No longer detected", states["Fixed"] if verified_pair else None, "Observed disappearance, not proof of remediation")
             + metric("Introduced", states["Introduced"] if verified_pair else None, scope_text)
             + metric("Net count reduction", net, pct + " · initial minus final; coverage loss may affect this")
             + metric("Remaining matched", states["Remaining"] if verified_pair else None, "Occurrences matched in both scans")
             + metric("Unique advisory IDs before", original_metrics["unique_advisory_ids"] if original_metrics else None, "Distinct IDs, including non-CVE advisories")
             + metric("Unique advisory IDs after", patched_metrics["unique_advisory_ids"] if patched_metrics else None, "Distinct IDs, not package occurrences"))
    changes = ""
    if latest_diff:
        changes = ('<div class="changes">' +
                   metric("Coverage unknown", states["Coverage unknown"], "Not counted as no longer detected") +
                   metric("Reconciled final total", states["Remaining"]+states["Introduced"], "Matched remaining + introduced; " + scope_text) + "</div>")
    elif not patched:
        from .scan_evidence import patch_eligibility
        eligibility = patch_eligibility(original)
        changes = ('<p class="muted">No known targeted OS fixes. No completed patched scan exists; comprehensive remediation may still be attempted.</p>'
                   if eligibility["code"] == "NO_FIXABLE_OS" else
                   '<p class="muted">No patched scan. No finding is marked fixed without a verified rescan.</p>')
    violations = list(final_policy.get("violations") or []) if final_policy else []
    reasons = "".join("<li>" + e(v.get("severity")) + ": " + e(v.get("count")) +
                      " found; recommended maximum " + e(v.get("limit")) + "</li>" for v in violations)
    recommendation = ('<div class="recommend ' + advisory[1] + '"><strong>' + e(advisory[0]) +
                      '</strong><p>' + e(advisory[2]) + "</p>" +
                      ("<ul>" + reasons + "</ul>" if reasons else "") + "</div>")
    errors = []
    for label, row in (("Pipeline", p), ("Original scan", original), ("Patched scan", patched)):
        if row and row.get("error_message"):
            errors.append('<div class="issue"><strong>' + e(label) + "</strong><p>" +
                          e(row["error_message"]) + "</p></div>")
    for patch in payload.get("patches") or []:
        if patch.get("error_message"):
            errors.append('<div class="issue"><strong>Patch preparation</strong><p>' +
                          e(patch["error_message"]) + "</p></div>")
    banner = ('<div class="report-top"><div><div class="kicker">APPSEC · CONSOLIDATED IMAGE REPORT</div>'
              "<h1>" + e(p.get("requested_image")) + "</h1><p>Pipeline " + e(resource_id) +
              " · " + e(p.get("started_at")) + "</p></div>" +
              badge("Execution: " + (p.get("status") or "queued"), "neutral") + "</div>")
    patch = (payload.get("patches") or [{}])[-1]
    publication = '<section><h2>Image identity and publication</h2>'
    for label, scan in (("Original scan", original), ("Patched rescan", patched)):
        evidence = (scan.get("raw_report") or {}).get("_appsec") or {} if scan else {}
        publication += '<p><strong>' + e(label) + '</strong>: ' + e(scan.get("image_ref") if scan else None) + '<br>Scan ID: ' + e(scan.get("id") if scan else None) + '<br>Image ID: ' + e(evidence.get("image_id")) + '<br>Scanner version: ' + e(evidence.get("trivy_version")) + '<br>Scanner / DB evidence: ' + e(evidence.get("trivy_info")) + '<br>Scanner source: ' + e(evidence.get("scanner_image")) + '<br>Registry references: ' + e(", ".join((scan.get("raw_report") or {}).get("Metadata", {}).get("RepoDigests") or []) if scan else None) + '<br>OS packages inspected: ' + e(evidence.get("os_package_count")) + '<br>Application packages inspected: ' + e(evidence.get("application_package_count")) + '<br>Finished: ' + e(scan.get("finished_at") if scan else None) + '</p>'
    approval = payload.get("approval") or {}
    decisions = []
    for field, labels, actor, date in (
        ("decision", {"approve_patch": "Patch approved", "finish": "Workflow finished"}, "patch_approver", "approved_at"),
        ("publish_decision", {"approve_publish": "Registry push approved", "skip_publish": "Keep local"}, "publish_approver", "publish_approved_at"),
    ):
        label = labels.get(approval.get(field))
        if label:
            decisions.append(e(label) + " · " + e(approval.get(actor)) + " · " + e(approval.get(date)))
    if approval.get("risk_reason"):
        decisions.append("Risk acceptance reason: " + e(approval["risk_reason"]))
    if decisions:
        publication += "<p>" + "<br>".join(decisions) + "</p>"
    publication += '<p>Patch execution: ' + e(patch.get("status")) + ' · ' + e(patch.get("started_at")) + ' → ' + e(patch.get("finished_at")) + '<br>Rescan: ' + e(patched.get("status") if patched else None) + '<br>Security recommendation: ' + e(recommended) + '</p>'
    exec_evidence = patch.get("execution_evidence") or {}
    publication += '<p>Remediation strategy: ' + e(exec_evidence.get("strategy")) + '<br>Package mirror: ' + e((exec_evidence.get("package_repository") or {}).get("mirror")) + '</p>'
    publication += '<p>Copa: ' + e(exec_evidence.get("copa_version")) + '<br>BuildKit: ' + e(exec_evidence.get("buildkit_version")) + '<br>Helper sources: ' + e(", ".join(exec_evidence.get("helper_sources") or []) or None) + '<br>Published image identity verified by pull-by-digest: ' + e(exec_evidence.get("remote_identity_verified") if exec_evidence.get("remote_identity_verified") else "Not recorded / not verified") + '</p>'
    publication += '<p>Local patched image: ' + e(patch.get("local_image_ref")) + '</p>'
    publication += '<p>Publication status: ' + e(patch.get("publication_status") or "not published") + '</p>'
    if patch.get("publication_status") == "published":
        publication += '<p>Published image: <strong>' + e(patch.get("patched_image_ref")) + '</strong><br>Registry manifest digest: ' + e(patch.get("published_digest") or "not recorded (legacy)") + '<br>Published at: ' + e(patch.get("published_at")) + ' UTC</p>'
    publication += '<p class="muted">' + ("Scope: OS and application dependencies, all fix statuses; " + scope_text + ". Absence in scope is not proof of remediation or security." if verified_pair else "Legacy or incomplete scan evidence: comparison and recommendation are not verified. Run a new scan.") + '</p></section>'
    report = (
        banner + db_warnings + optimization_section(payload) + publication +
        '<div class="summary">' + cards + "</div>" +
        '<section><div class="section-title"><h2>What changed?</h2><p>Same image pipeline · initial scan vs patched rescan</p></div>'
        + bars(scans, original, patched) + changes + comparison_warning +
        ('<p class="muted">Coverage unknown: ' + e(states["Coverage unknown"]) + ' displayed original findings; do not treat them as fixed.</p>' if states["Coverage unknown"] else "") + "</section>" +
        '<section><div class="section-title"><h2>Post-fix recommendation</h2><p>Advisory only — never a pass/fail gate</p></div>'
        + recommendation + "</section>" +
        fleet_section(original, exec_evidence) + source_correlation_section(original, patched, verified_pair) + evidence_reconciliation_section(patched, verified_pair) + direct_db_section(original, patched, verified_pair) + independent_section(a,b) + remediation_section(remediation) + plan_section(payload, verified_pair) +
        ('<section><h2>Execution diagnostics</h2>' + "".join(errors) + "</section>" if errors else "") +
        '<section><div class="section-title"><h2>Evidence, without the clutter</h2>' +
        ('<p>Only HIGH and CRITICAL findings are included; historical reports retain their original scope.</p></div>' if focused else '<p>Full unified finding table. All summary counts include LOW; LOW-only rows are collapsed separately.</p></div>') +
        eligibility_html + '<p>Known fix before: ' + e(initial_fixable) + ' · No known fix before: ' + e(len(initial_rows)-initial_fixable) +
        ' · Known-fix findings no longer detected: ' + e(removed_fixable if verified_pair else None) +
        ' · Remaining with a known fix: ' + e(sum(bool(v["fixed"]) for v in final_rows) if verified_pair else None) +
        ' · Known-fix disappearance rate: ' + e(str(round(removed_fixable/initial_fixable*100, 2)) + "%" if verified_pair and initial_fixable and not states["Coverage unknown"] else None) + '</p>' +
        ('<p class="muted">Lower severities are outside this scan scope; out-of-scope does not mean safe. Coverage uncertainty and unknown fix versions remain meaningful.</p>' if focused else '<p class="muted">UNKNOWN means Trivy did not assign a severity, not that the finding is harmless. Review vendor ratings/CVSS and advisory IDs; no automatic downgrade.</p>') +
        comparison_table(visible_rows, verified_pair, patched, focused=focused) +
        ('<details><summary>LOW-only finding details ('+e(len(low_rows))+')</summary>'+comparison_table(low_rows, verified_pair, patched,low_only=True)+'</details>' if low_rows else "") + "</section>" +
        '<section><h2>Package Upgrade Summary</h2>' + package_upgrades(original, patched, verified_pair, rows) + '</section>' +
        '<footer>Based on persisted Trivy findings. An absent or failed rescan is never reported as zero vulnerabilities. '
        'A recommendation is not a guarantee of security. Generated by AppSec Control Center.</footer>'
    )
    css = """
:root{font-family:Inter,system-ui,-apple-system,Segoe UI,sans-serif;color:#18253d;background:#f3f7fc}
*{box-sizing:border-box}body{margin:0}main{max-width:1120px;margin:32px auto 80px;padding:0 24px}
.report-top{display:flex;justify-content:space-between;gap:16px;align-items:flex-start;background:linear-gradient(125deg,#172f57,#156a83);
color:white;border-radius:20px;padding:30px;margin-bottom:18px;box-shadow:0 18px 32px #1c426126}
.report-top h1{font-size:26px;overflow-wrap:anywhere;margin:9px 0}.report-top p{font-size:12px;color:#d0eaf4}
.kicker{font-size:11px;font-weight:800;letter-spacing:.16em;color:#8be9d0}
.badge{border-radius:999px;padding:9px 14px;background:#ffffff30;color:white;font-size:12px;font-weight:700}
.summary,.changes{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin:18px 0}
.changes{grid-template-columns:repeat(2,minmax(0,1fr))}
.metric{background:white;border:1px solid #e2ebf4;border-radius:14px;padding:20px;display:grid;gap:6px;box-shadow:0 8px 22px #243f5b0d}
.metric span{font-size:12px;color:#596d85}.metric strong{font-size:32px;line-height:1.15}.metric small{color:#758398;font-size:11px}
section{background:white;border:1px solid #e2ebf4;border-radius:17px;padding:26px;margin:18px 0}
.section-title{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;margin-bottom:20px}
.section-title p{font-size:12px;color:#62748a;max-width:380px}h2{font-size:19px;margin:0 0 12px}
.legend{display:flex;gap:22px;color:#62748a;font-size:12px;margin:12px 0 24px}
.legend-before{font-weight:800}.legend-after{font-weight:800;color:#147c93}
.severity-row{display:grid;grid-template-columns:100px 1fr 115px;gap:12px;align-items:center;padding:10px 0;border-bottom:1px solid #edf1f7}
.severity-label{font-size:12px;font-weight:800}.bar-pair{display:grid;gap:6px}.bar-lane{height:13px;background:#f0f4f9;border-radius:10px;overflow:hidden}
.bar{height:100%;border-radius:9px}.bar.before{opacity:.4}.bar.after{opacity:1}
.bar-count{text-align:right;font-weight:750;font-size:14px}.bar-count span{color:#95a3b3;margin:0 5px}
.recommend{border-radius:13px;padding:18px 20px;line-height:1.55}
.recommend.good{background:#e6f8f0;color:#116142;border:1px solid #b7e4d0}
.recommend.bad{background:#fff0e9;color:#9b4c29;border:1px solid #f5ccb9}
.recommend.neutral{background:#eef5fc;color:#315b84;border:1px solid #cedff0}
.recommend p{margin:6px 0}.recommend ul{margin:10px 0 0}.issue{padding:12px;border-left:4px solid #e24e68;background:#fff0f3;margin:10px 0;border-radius:8px}
.issue p{white-space:pre-wrap;overflow-wrap:anywhere}
details{border:1px solid #e2eaf3;border-radius:12px;margin:10px 0;padding:16px}
summary{cursor:pointer;font-weight:750}details[open] summary{margin-bottom:12px}
.table-scroll{overflow:auto}table{border-collapse:collapse;width:100%;font-size:12px}
th,td{padding:9px 11px;border-bottom:1px solid #edf1f5;text-align:left}th{background:#f6f9fc;white-space:nowrap}
.unknown-evidence{display:block;font-size:11px;color:#69788b;max-width:260px;overflow-wrap:anywhere;margin-top:4px}.finding-state{display:inline-block;padding:5px 9px;border-radius:5px;font-weight:750;white-space:nowrap}.finding-state.fixed{color:#116142;background:#e6f8f0;border:1px solid #8fcea9}.finding-state.pending-state{color:#934a13;background:#fff1dd;border:1px solid #eec98e}
.muted,footer{font-size:12px;color:#6a788e;line-height:1.65}footer{padding:18px 8px}
@media(max-width:750px){.summary{grid-template-columns:repeat(2,minmax(0,1fr))}.severity-row{grid-template-columns:75px 1fr 80px}.report-top{flex-direction:column}.section-title{display:block}}
@media print{body{background:white}main{margin:0;max-width:none}section,.metric{break-inside:avoid}}
"""
    return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AppSec · Consolidated Image Report</title><style>' + css + '</style></head><body><main>' + report + '</main></body></html>'
