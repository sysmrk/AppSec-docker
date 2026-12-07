"""V5 experimental direct Debian advisory comparison on a frozen DB.

This module produces evidence, never modifies raw scans or authorizes a fix.
Other-release thresholds are leads only. All scanner occurrences are retained.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import subprocess

from . import fix_discovery as vendor, scan_evidence, severity_scope

from . import alpine_db_identity as alpine, rpm_db_identity as rpm

ALPINE_BUCKET = re.compile(r"alpine ([0-9]+\.[0-9]+)", re.I)
BUCKET = re.compile(r"debian ([0-9]+)", re.I)
UBUNTU_BUCKET = re.compile(r"ubuntu ([0-9]+\.[0-9]+)", re.I)
RPM_BUCKETS = {"redhat":re.compile(r"Red Hat (9)"), "oracle":re.compile(r"oracle linux ([0-9]+)",re.I), "alma":re.compile(r"alma(?:linux| linux)? ([0-9]+)",re.I), "rocky":re.compile(r"rocky(?:linux| linux)? ([0-9]+)",re.I)}
DIGEST = re.compile(r"[a-f0-9]{64}")


def target(report):
    os = report.get("Metadata", {}).get("OS") or {}
    family = os.get("Family")
    version = str(os.get("Name", ""))
    release = version.split(".")[0] if family in ("debian",*rpm.FAMILIES) else ".".join(version.split(".")[:2])
    matches = [t for t in report["Results"] if t.get("Class") == "os-pkgs" and t.get("Type") == family]
    if os.get("Supplier") or os.get("extended") or os.get("Extended"):
        raise ValueError("Extended or third-party OS advisory namespace unsupported")
    if len(matches) != 1 or not ((family == "debian" and release in ("12", "13"))
                                 or (family == "ubuntu" and re.fullmatch(r"24\.04(?:\.[0-9]+)?", version))
                                 or (family == "alpine" and release in alpine.RELEASES and re.fullmatch(r"3\.(22|23|24)(?:\.[0-9]+)?",version) and severity_scope.focused(report))
                                 or (family in rpm.FAMILIES and re.fullmatch(r"9(?:\.[0-9]+)*",version) and severity_scope.focused(report))):
        raise ValueError("V5 direct lookup supports Debian 12/13, standard Ubuntu 24.04 and focused Alpine 3.22–3.24 or Alma/Rocky/Oracle/Red Hat 9")
    return release, matches[0]


def identity(index, name, version=None, *, family="debian"):
    if not isinstance(name, str) or not (rpm.NAME if family in rpm.FAMILIES else alpine.NAME if family=="alpine" else vendor.NAME).fullmatch(name):
        return None
    bare, _, arch = name.partition(":")
    rows = {p for p in index.get(bare, set()) if
            (version is None or p[0] == version) and (not arch or p[3] == arch)}
    return next(iter(rows)) if len(rows) == 1 else None


def package_index(t,family):
    if family in rpm.FAMILIES:
        return rpm.package_index(t)
    return alpine.package_index(t) if family=="alpine" else vendor.package_index(t)


def lookup_packages(original, final):
    # Include every identified source package in both inventories, not only
    # packages with a populated scanner FixedVersion.
    packages = set()
    for report in (original, final):
        _, t = target(report)
        family=report["Metadata"]["OS"]["Family"]
        index=package_index(t,family)
        if severity_scope.focused(report):
            for v in t.get("Vulnerabilities") or []:
                matched=identity(index,v["PkgName"],v["InstalledVersion"],family=family)
                if matched:
                    packages.add(matched[1])
        else:
            for entries in index.values():
                packages.update(p[1] for p in entries)
    if not packages:
        raise ValueError("No exact source package identities available")
    return sorted(packages)


def read_db(executable, db_path, packages, expected_hash, *, family="debian", repositories=(), nvrs=()):
    executable = str(Path(executable).resolve(strict=True))
    db_path = str(Path(db_path).resolve(strict=True))
    if not isinstance(expected_hash, str) or not DIGEST.fullmatch(expected_hash):
        raise ValueError("Frozen snapshot hash is required")
    if family not in ("debian","ubuntu","alpine",*rpm.FAMILIES):
        raise ValueError("Unsupported DB family")
    args = [executable, "--db", db_path, "--packages", ",".join(packages)]
    if family != "debian":
        args += ["--family", family]
    if family=="redhat":
        args += ["--repositories", ",".join(repositories), "--nvrs", ",".join(nvrs)]
    elif repositories or nvrs:
        raise ValueError("Red Hat context flags require Red Hat family")
    result = subprocess.run(args,
                            check=True, capture_output=True, timeout=180)
    data = json.loads(result.stdout)
    if data.get("db_schema") != 2 or data.get("db_sha256") != expected_hash or data.get("verdict") != "evidence_only":
        raise ValueError("Direct lookup DB identity/schema mismatch")
    return data


def assess(original, final, lookup, expected_hash):
    scan_evidence.validate_pair({"status": "success", "raw_report": original},
                                {"status": "success", "raw_report": final})
    severity_scope.validate(original)
    severity_scope.validate(final)
    release, a = target(original)
    final_release, b = target(final)
    family = original["Metadata"]["OS"]["Family"]
    if release != final_release or family != final["Metadata"]["OS"]["Family"]:
        raise ValueError("OS release or distribution changed")
    bucket = {"debian":BUCKET,"ubuntu":UBUNTU_BUCKET,"alpine":ALPINE_BUCKET,**RPM_BUCKETS}[family]
    if (not isinstance(expected_hash, str) or not DIGEST.fullmatch(expected_hash)
            or lookup.get("db_sha256") != expected_hash or lookup.get("db_schema") != 2
            or lookup.get("verdict") != "evidence_only"):
        raise ValueError("DB evidence does not match frozen scan snapshot")
    is_rpm=family in rpm.FAMILIES
    valid_version=rpm.VERSION if is_rpm else alpine.VERSION if family=="alpine" else vendor.VERSION
    ai, bi = package_index(a,family), package_index(b,family)
    records = defaultdict(list)
    source_advisories = defaultdict(set)
    for record in lookup["records"]:
        m = bucket.fullmatch(record["bucket"])
        if not m or not isinstance(record["raw_advisory"], dict):
            raise ValueError("Unexpected advisory record")
        records[(record["source_package"], record["advisory_id"])].append((m[1], record["raw_advisory"]))
        source_advisories[record["source_package"]].add(record["advisory_id"])

    def entries(source,advisory,arch,installed):
        for rel,raw in records.get((source,advisory),[]):
            for entry in (rpm.advisory_entries(raw,family,arch,installed) if is_rpm else [raw]):
                yield rel,entry

    def thresholds(source, version, advisory, arch=None):
        result = []
        for rel, raw in entries(source,advisory,arch,version):
            fixed = raw.get("FixedVersion", "")
            # Source-version thresholds are valid for standard Ubuntu and
            # Debian records, not alternate range/architecture formats.
            unsupported = any(raw.get(k) for k in ("Entries","Arches","OSes","AffectedVersion",
                               "VulnerableVersions","PatchedVersions","UnaffectedVersions","Custom","UnsupportedRPM"))
            if unsupported or not isinstance(fixed,str) or (fixed and (not valid_version.fullmatch(fixed) or fixed == "0")):
                met = None
            else:
                met = ge(version, fixed) if fixed else None
            result.append({"release": rel, "fixed_source_version": fixed,
                           "threshold_met": met, "same_release": rel == release,
                           "raw_status": raw.get("Status"),"unsupported_advisory_format":bool(unsupported)})
        return sorted(result, key=lambda x: (x["release"], str(x["fixed_source_version"])))

    # The reader returns package bucket coverage even for missing records.
    # Require the exact same-release bucket and consistent record counts
    # before claiming a negative applicability result.
    covered = set()
    for entry in lookup.get("coverage") or []:
        m = bucket.fullmatch(entry.get("bucket", ""))
        source = entry.get("source_package")
        if not m or m[1] != release or not entry.get("package_present"):
            continue
        actual = sum(len([v for rel, v in values if rel == release])
                     for (pkg, _), values in records.items() if pkg == source)
        if type(entry.get("records")) is int and entry["records"] == actual and actual > 0:
            covered.add(source)

    def group(t):
        out = defaultdict(list)
        for v in t.get("Vulnerabilities") or []:
            out[(v["PkgName"], v["VulnerabilityID"])].append(v["InstalledVersion"])
        return out

    af, bf = group(a), group(b)
    ge=vendor.ge
    if family=="alpine" or is_rpm:
        pairs=set()
        for name,advisory in af.keys() | bf.keys():
            old=identity(ai,name,family=family)
            new=identity(bi,name,family=family)
            if old and new:
                for n in (0,2):
                    pairs.update(((old[n],new[n]),(new[n],old[n])))
            for ident in (old,new):
                if ident:
                    for _,raw in entries(ident[1],advisory,ident[3],ident[2]):
                        fixed=raw.get("FixedVersion")
                        if isinstance(fixed,str) and valid_version.fullmatch(fixed) and fixed!="0":
                            pairs.add((ident[2],fixed))
        ge=(rpm.comparison if is_rpm else alpine.comparison)(final["_appsec"]["image_id"],pairs)
    rows = []
    for name, advisory in sorted(af.keys() | bf.keys()):
        old, new = af.get((name, advisory), []), bf.get((name, advisory), [])
        before = identity(ai, name,family=family)
        after = identity(bi, name,family=family)
        row = {"package": name, "advisory_id": advisory, "before_occurrences": len(old),
               "after_occurrences": len(new), "before_reported_versions": sorted(set(old)),
               "after_reported_versions": sorted(set(new)), "before_identity": before,
               "after_identity": after, "thresholds": [], "verified_fixed": False}
        row["scanner_state"] = ("newly_reported" if not old else "still_reported" if new else "no_longer_reported")
        row["source_version_change"] = "unknown"
        row["binary_version_change"] = "unknown"
        if (not before or not after or before[1] != after[1] or before[3] != after[3]
                or (family=="oracle" and rpm.flavor(before[0])!=rpm.flavor(after[0]))
                or (old and set(old) != {before[0]}) or (new and set(new) != {after[0]})):
            state = "identity_or_coverage_unknown"
        else:
            def version_change(old_version, new_version):
                if ge(new_version, old_version):
                    return "unchanged" if ge(old_version, new_version) else "upgraded"
                return "downgraded"
            row["source_version_change"] = version_change(before[2], after[2])
            row["binary_version_change"] = version_change(before[0], after[0])
            row["thresholds"] = thresholds(after[1], after[2], advisory, after[3])
            same = [t for t in row["thresholds"] if t["same_release"]]
            other = [t for t in row["thresholds"] if not t["same_release"]]
            if not old:
                state = "new_scanner_finding"
            elif not new:
                state = "no_longer_reported_not_verified_fixed"
            elif same and all(t["threshold_met"] is True for t in same):
                state = "scanner_disagrees_same_release_threshold"
            elif any(t["threshold_met"] is True for t in other):
                state = "other_release_fix_lead_only"
            elif not same:
                state = "same_release_record_missing"
            elif any(t["threshold_met"] is None for t in same):
                state = "same_release_fix_unknown"
            else:
                state = "same_release_threshold_not_met"
        row["assessment"] = state
        row["direct_db_match"] = "unknown"
        if state != "identity_or_coverage_unknown" and after and after[1] in covered:
            same = [t for t in row["thresholds"] if t["same_release"]]
            if same and all(t["threshold_met"] is True for t in same):
                row["direct_db_match"] = "no_match"
            elif same and any(t["threshold_met"] is False for t in same):
                row["direct_db_match"] = "vulnerable_match"
            elif same and all(t["fixed_source_version"] == "" and not t["unsupported_advisory_format"] for t in same):
                row["direct_db_match"] = "match_no_known_fix"
            # Missing advisory in the same DB that produced the initial
            # finding is an inconsistency, not evidence that a CVE is fixed.
        before_same = ([t for t in thresholds(before[1], before[2], advisory, before[3]) if t["same_release"]]
                       if before else [])
        row["fixed_by_db"] = (bool(old) and row["binary_version_change"] == "upgraded"
                              and row["source_version_change"] == "upgraded"
                              and row["direct_db_match"] == "no_match"
                              and any(t["threshold_met"] is False for t in before_same))
        row["db_scanner_disagreement"] = (row["direct_db_match"] == "no_match" and bool(new))
        rows.append(row)

    # Independently enumerate candidate source-package advisory matches, even
    # when the scanner did not report them. A threshold is not a verdict.
    candidate_db_rows = []
    reported_names = {(name.split(":")[0], vid) for name, vid in bf}
    for name, identities in sorted(bi.items()):
        for binary, source, sv, arch in sorted(identities):
            for advisory in sorted(source_advisories[source]):
                if severity_scope.focused(original):
                    # No unscoped DB-only CVEs in focused reports; severity
                    # comes from the actual original/final Trivy finding.
                    continue
                evidence = thresholds(source, sv, advisory, arch)
                same = [x for x in evidence if x["same_release"]]
                if not same or all(x["threshold_met"] is True for x in same):
                    continue
                candidate_db_rows.append({"package": name, "architecture": arch, "binary_version": binary,
                                          "source_package": source, "source_version": sv,
                                          "advisory_id": advisory, "thresholds": evidence,
                                          "scanner_reported_name_match": (name, advisory) in reported_names,
                                          "assessment": "review_only"})
    # Every initially vulnerable binary, not just changed packages.
    per_package = {}
    for row in rows:
        name = row["package"]
        before, after = row["before_identity"], row["after_identity"]
        item = per_package.setdefault(name, {
            "package": name, "before_version": before[0] if before else None,
            "after_version": after[0] if after else None,
            "source_package": after[1] if after else None,
            "source_version_after": after[2] if after else None,
            "version_change": row["binary_version_change"],
            "initial_occurrences": 0, "final_scanner_occurrences": 0,
            "fixed_by_db": 0, "db_vulnerable_match": 0,
            "db_match_no_known_fix": 0, "db_unknown": 0,
            "db_no_match_without_upgrade": 0})
        n = row["before_occurrences"]
        item["initial_occurrences"] += n
        item["final_scanner_occurrences"] += row["after_occurrences"]
        field = ("fixed_by_db" if row["fixed_by_db"] else
                 {"no_match": "db_no_match_without_upgrade",
                  "vulnerable_match": "db_vulnerable_match",
                  "match_no_known_fix": "db_match_no_known_fix",
                  "unknown": "db_unknown"}[row["direct_db_match"]])
        item[field] += n
    package_rows = [p for p in per_package.values() if p["initial_occurrences"]]
    fleet_plan = (original.get("_appsec") or {}).get("fleet_plan") or {}
    discovery = fleet_plan.get("binary_discovery") or {}
    catalogs = [discovery, *(discovery.get("additional_mirror_catalogs") or [])]
    available = {}
    for mirror in catalogs:
        catalog = mirror.get("official_repository_catalog") or {}
        for entry in catalog.get("packages") or []:
            available.setdefault(entry["package"].split(":")[0], []).append(
                {**entry, "mirror": mirror.get("mirror"), "catalog_status": catalog.get("status")})
    complete = family == "debian" and discovery.get("all_mirrors_completed", discovery.get("status")=="completed")
    attempts = (fleet_plan.get("backport_trial") or {}).get("attempts") or []
    group_reviews = (fleet_plan.get("backport_trial") or {}).get("candidate_group_review") or []
    for item in package_rows:
        candidates = available.get(item["package"].split(":")[0], [])
        by_suite = defaultdict(set)
        for candidate in candidates:
            for suite, versions in (candidate.get("newer_versions") or {}).items():
                by_suite[suite].update(versions)
        item["newer_versions_by_suite"] = {s: sorted(v) for s,v in by_suite.items()}
        item["repository_versions_by_mirror"] = [
            {"mirror": c.get("mirror"), "newer_versions": c.get("newer_versions", {}),
             "identity_observed": c.get("repository_identity_observed",
                                       any((c.get("available_versions") or {}).values()))}
            for c in candidates]
        item["repository_coverage_complete"] = bool(complete)
        related = [a for a in attempts if item["source_package"] == a.get("source")]
        item["trial_outcomes"] = [{"status": a.get("status"), "reason": a.get("message"),
                                   "version_rank": a.get("version_rank"), "mirror": a.get("mirror"),
                                   "blockers": a.get("blockers", [])} for a in related]
        item["candidate_group_review"] = [g for g in group_reviews if g.get("source")==item["source_package"]]
        if item["version_change"] == "upgraded":
            item["upgrade_status"] = "installed_newer_version"
        elif not any(c.get("has_newer_version") for c in candidates):
            identity_observed = bool(candidates) and all(c.get("catalog_status")=="completed"
                and c.get("repository_identity_observed",any((c.get("available_versions") or {}).values()))
                for c in candidates)
            item["upgrade_status"] = ("no_newer_version_in_checked_repositories"
                                     if complete and identity_observed else "repository_coverage_unknown")
        elif related:
            item["upgrade_status"] = "newer_version_trial_not_retained"
        else:
            item["upgrade_status"] = "newer_version_not_installed_review_required"
    return {"schema": "appsec.direct-db-review/v1", "db_sha256": expected_hash,
            "os_family":family,"os_release":release,
            "advisory_package_kind":"binary_module_evr" if is_rpm else "source_package_version",
            "package_version_review": package_rows,
            "repository_mirror_checks": discovery.get("mirror_checks", []),
            "repository_coverage_complete": bool(complete),
            "db_fixed_original_occurrences": sum(p["fixed_by_db"] for p in package_rows),
            "db_vulnerable_original_occurrences": sum(p["db_vulnerable_match"] + p["db_match_no_known_fix"] for p in package_rows),
            "db_unknown_original_occurrences": sum(p["db_unknown"] + p["db_no_match_without_upgrade"] for p in package_rows),
            "original_image_id": original["_appsec"]["image_id"],
            "candidate_image_id": final["_appsec"]["image_id"],
            "before_os_occurrences": sum(map(len, af.values())),
            "after_os_occurrences": sum(map(len, bf.values())),
            "assessment_counts": dict(Counter(r["assessment"] for r in rows)),
            "still_reported_after_binary_upgrade_occurrences": sum(
                r["after_occurrences"] for r in rows if r["before_occurrences"] and
                r["binary_version_change"] == "upgraded"),
            "still_reported_after_source_upgrade_occurrences": sum(
                r["after_occurrences"] for r in rows if r["before_occurrences"] and
                r["source_version_change"] == "upgraded"),
            "coverage": lookup["coverage"], "rows": rows,
            "candidate_db_review_rows": candidate_db_rows,
            "verified_fix_count": None, "publication_authorized": False,
            "limitations": ["Other releases are leads, not proof of fixes.",
                            "Package identity comes from scanner inventory; signed archive and native verification are separate.",
                            "Counts cover "+family+" OS findings only; full scan remains authoritative for other targets.",
                            "Missing DB records or findings are not proof of remediation."]}


def review(original, final, executable, db_path, expected_hash):
    family = original["Metadata"]["OS"]["Family"]
    if family == "redhat":
        from . import redhat_db_context
        packages=lookup_packages(original,final)
        a,b=(redhat_db_context.contexts(target(r)[1]) for r in (original,final))
        repos,nvrs=redhat_db_context.requested(a,b,packages)
        raw=read_db(executable,db_path,packages,expected_hash,family=family,repositories=repos,nvrs=nvrs)
        lookup=redhat_db_context.normalize(raw,a,b,packages)
        result=assess(original,final,lookup,expected_hash)
        result["redhat_context_review"]=lookup["redhat_context_review"]
        result["limitations"].append("Red Hat CPE unions use scanner BuildInfo or explicit scanner defaults. Individual unmapped keys remain visible; empty unions, changed unions or changed unmapped keys are unresolved. This is not independent vendor provenance.")
        return raw,result
    if family == "debian":
        lookup = read_db(executable, db_path, lookup_packages(original, final), expected_hash)
    else:
        lookup = read_db(executable, db_path, lookup_packages(original, final), expected_hash, family=family)
    return lookup, assess(original, final, lookup, expected_hash)

def native_inventory(image):
    from . import apt_optimization as apt, apt_provenance
    output = apt.container(image, 'export LC_ALL=C; dpkg-query -W -f="$1"', [apt_provenance.INSTALLED_FORMAT])
    rows = defaultdict(set)
    for line in output.splitlines():
        name, binary, arch, source, sv, state = line.split("\t")
        if state != "installed":
            continue
        if not (vendor.NAME.fullmatch(name) and vendor.NAME.fullmatch(source)
                and vendor.VERSION.fullmatch(binary) and vendor.VERSION.fullmatch(sv) and arch):
            raise ValueError("Invalid native Debian package identity")
        rows[name.split(":")[0]].add((binary, source, sv, arch))
    if not rows:
        raise ValueError("Empty native dpkg inventory")
    return rows


def verify_inventory(report):
    release, t = target(report)
    family=report["Metadata"]["OS"]["Family"]
    if family in rpm.FAMILIES:
        native=rpm.native_inventory(report["_appsec"]["image_id"],family)
        scanner=rpm.package_index(t)
    elif family=="alpine":
        native=alpine.native_inventory(report["_appsec"]["image_id"],release)
        scanner=alpine.package_index(t)
    else:
        native = native_inventory(report["_appsec"]["image_id"])
        scanner = vendor.package_index(t)
    if native != scanner:
        raise ValueError("Native package source/binary identity differs from Trivy inventory")
    return {"package_identities": sum(len(v) for v in native.values()), "matches": True}
