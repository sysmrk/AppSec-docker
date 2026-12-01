"""Read-only assessment of a simulated APT transaction.

An exact dependency closure is a research result, not an install approval.
"""
import re

MAX_CHANGES = 16
MAX_ADDITIONS = 4
MAX_BYTES = 512 * 1024 * 1024
DIGEST = re.compile(r"[a-f0-9]{64}")


def review(simulation, candidates, inventory, archive_metadata):
    changes = simulation.get("changes") or {}
    roots = {c["package"]: c for c in candidates}
    result = {"status": "blocked", "solver_status": simulation.get("status"),
              "changes": [], "blockers": [], "publication_authorized": False,
              "installation_authorized": False}
    blockers = result["blockers"]
    if simulation.get("status") not in ("existing_package_upgrades_only", "dependency_additions_not_authorized"):
        blockers.append("solver_not_verified")
        return result
    additions = sum(u["before"] is None for u in changes.values())
    if not changes or len(changes) > MAX_CHANGES or additions > MAX_ADDITIONS:
        blockers.append("dependency_budget_exceeded")
    if len({n.split(":")[0] for n in changes}) != len(changes):
        blockers.append("ambiguous_binary_identity")
    if any(n not in changes or changes[n]["after"] != c["candidate"] for n,c in roots.items()):
        blockers.append("root_pin_mismatch")
    for n,u in sorted(changes.items()):
        root = roots.get(n)
        old = inventory.get(n, {})
        record = archive_metadata.get(n) or {}
        row = {"package": n, "before": u["before"], "after": u["after"],
               "role": "root" if root else "dependency_addition" if u["before"] is None else "dependency_upgrade",
               "archive_metadata": record}
        result["changes"].append(row)
        if old.get("version") != u["before"] or (u["before"] is None and any(k.split(":")[0] == n.split(":")[0] for k in inventory)):
            blockers.append("baseline_mismatch:" + n)
        if not root and (old.get("essential") or old.get("protected")):
            blockers.append("protected_dependency_upgrade:" + n)
        if (not DIGEST.fullmatch(record.get("sha256") or "")
                or record.get("architecture") not in ("amd64", "all")
                or not isinstance(record.get("size"), int) or record["size"] <= 0):
            blockers.append("archive_metadata_missing:" + n)
        elif root and (root.get("status") != "signed_binary_found"
                       or root.get("sha256") != record["sha256"]
                       or root.get("source_package") != record.get("source_package")
                       or root.get("source_version") != record.get("source_version")):
            blockers.append("root_archive_mismatch:" + n)
    if set(archive_metadata) - set(changes):
        blockers.append("unexpected_archive_metadata")
    total = sum(r["archive_metadata"].get("size", 0) for r in result["changes"])
    if total > MAX_BYTES:
        blockers.append("archive_budget_exceeded")
    result.update(package_changes=len(changes), additions=additions, archive_bytes=total)
    if not blockers:
        result["status"] = "exact_closure_review_ready"
    return result
