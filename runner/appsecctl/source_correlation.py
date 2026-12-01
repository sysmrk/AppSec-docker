"""Observational Debian source/binary correlation, never a CVE suppression gate."""
from collections import Counter, defaultdict
from . import fix_discovery as vendor


def index(report):
    targets = [t for t in report.get("Results", []) if t.get("Class") == "os-pkgs" and t.get("Type") == "debian"]
    if len(targets) != 1:
        raise ValueError("Expected one Debian target")
    target = targets[0]
    packages = vendor.package_index(target)
    groups = defaultdict(Counter)
    binary_ids = Counter()
    identities = defaultdict(set)
    unmapped = 0
    for name, entries in packages.items():
        for _, source, sv, _ in entries:
            identities[name].add((source, sv))
    for finding in target.get("Vulnerabilities") or []:
        name, vid = finding["PkgName"], finding["VulnerabilityID"]
        version = finding["InstalledVersion"]
        binary_ids[(name, vid)] += 1
        mapping = vendor.match_source(packages, name, version)
        if not mapping:
            unmapped += 1
            continue
        groups[(mapping[0], vid)][name] += 1
    return groups, binary_ids, identities, unmapped


def compare(before, after):
    """Compare exact advisory identifiers at three distinct granularities.

    Source grouping is based on scanner inventory; missing mappings remain
    visible, and disappearance/migration never establishes a security fix.
    """
    try:
        a, ab, ai, am = index(before)
        b, bb, bi, bm = index(after)
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"status": "unavailable", "reason": "Debian source identity unavailable"}
    sources = []
    for source in sorted({s for s, _ in a} | {s for s, _ in b}):
        left = {v: n for (s, v), n in a.items() if s == source}
        right = {v: n for (s, v), n in b.items() if s == source}
        sources.append({"source_package": source,
                        "before_occurrences": sum(sum(n.values()) for n in left.values()),
                        "after_occurrences": sum(sum(n.values()) for n in right.values()),
                        "before_advisory_ids": len(left), "after_advisory_ids": len(right),
                        "no_longer_observed_ids": sorted(left.keys()-right.keys()),
                        "newly_observed_ids": sorted(right.keys()-left.keys())})
    migrations = []
    for name in sorted(ai.keys() & bi.keys()):
        old, new = ai[name], bi[name]
        if len(old) == len(new) == 1 and next(iter(old))[0] != next(iter(new))[0]:
            migrations.append({"binary_package": name, "before_source": next(iter(old))[0],
                               "after_source": next(iter(new))[0],
                               "before_source_version": next(iter(old))[1],
                               "after_source_version": next(iter(new))[1]})
    before_ids, after_ids = {v for _, v in ab}, {v for _, v in bb}
    return {"schema": "appsec.source-correlation/v1",
            "status": "partial_source_mapping" if am or bm else "observed",
            "before_binary_occurrences": sum(ab.values()),
            "after_binary_occurrences": sum(bb.values()),
            "before_unique_advisory_ids": len(before_ids),
            "after_unique_advisory_ids": len(after_ids),
            "new_advisory_ids": sorted(after_ids-before_ids),
            "no_longer_observed_advisory_ids": sorted(before_ids-after_ids),
            "new_binary_occurrences_existing_advisory": sum(n for (_, v), n in (bb-ab).items() if v in before_ids),
            "before_source_advisory_pairs": len(a), "after_source_advisory_pairs": len(b),
            "before_unmapped_occurrences": am, "after_unmapped_occurrences": bm,
            "source_migrations": migrations, "sources": sources,
            "verified_fix_count": None, "publication_authorized": False}
