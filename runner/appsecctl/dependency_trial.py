"""Exact dependency transactions for explicitly enabled official Backports labs.

The closure comes from authenticated same-release APT indexes and is checked
again at build time. It does not authorize publication or suppress findings.
"""
import os
from collections import Counter
from . import apt_optimization as apt, dependency_review as review, fix_discovery as vendor, native_apt


def enabled():
    # The explicitly local comprehensive V5 mode may resolve exact signed
    # dependency closures. The limits, archive hashes, no-removal policy
    # and final inventory checks below still apply.
    native = (os.getenv("APPSEC_V5_NATIVE_TEST","false").strip().lower()=="true"
              and os.getenv("APPSEC_V4_FLEET_TEST","false").strip().lower()=="true")
    return native or os.getenv("APPSEC_V4_BACKPORT_DEPENDENCIES","false").lower()=="true"


def transaction(plan, roots, simulation):
    """Validate the complete solver closure, including all archive pins."""
    if not enabled():
        raise ValueError("Dependency trials disabled")
    changes=simulation.get("changes") or {}
    closure=simulation.get("closure_review") or {}
    if (closure.get("status")!="exact_closure_review_ready" or closure.get("blockers")
            or simulation.get("status") not in ("existing_package_upgrades_only","dependency_additions_not_authorized")
            or simulation.get("removals")!=0):
        raise ValueError("Exact dependency closure unavailable")
    rows=closure.get("changes") or []
    if len(rows)!=len(changes) or len({r["package"] for r in rows})!=len(rows):
        raise ValueError("Ambiguous dependency closure")
    if len(changes)>review.MAX_CHANGES or not changes:
        raise ValueError("Dependency transaction limit exceeded")
    if any(changes.get(n)!=u for n,u in roots.items()):
        raise ValueError("Root version mismatch")
    pins={}
    total=0
    additions=0
    for row in rows:
        n=row["package"]
        old,new=row["before"],row["after"]
        meta=row.get("archive_metadata") or {}
        if changes.get(n)!={"before":old,"after":new}:
            raise ValueError("Dependency plan differs from simulation")
        if (not apt.PKG.fullmatch(n) or not native_apt.VERSION.fullmatch(new)
                or meta.get("architecture") not in ("all","amd64")
                or (":" in n and n.split(":")[1]!=meta["architecture"])
                or not review.DIGEST.fullmatch(meta.get("sha256") or "")
                or not isinstance(meta.get("size"),int) or meta["size"]<=0):
            raise ValueError("Invalid dependency archive identity")
        installed=plan["inventory"].get(n,{})
        if old is None:
            additions+=1
            if any(k.split(":")[0]==n.split(":")[0] for k in plan["inventory"]):
                raise ValueError("Dependency addition already installed")
        elif installed.get("version")!=old or vendor.ge(old,new):
            raise ValueError("Dependency downgrade or baseline mismatch")
        if n not in roots and (installed.get("essential") or installed.get("protected")):
            raise ValueError("Protected dependency upgrade")
        pins[n]=meta["sha256"]
        total+=meta["size"]
    if (additions>review.MAX_ADDITIONS or total>review.MAX_BYTES
            or additions!=simulation.get("additions")
            or len({n.split(":")[0] for n in changes})!=len(changes)):
        raise ValueError("Dependency transaction budget or identity mismatch")
    return changes,pins


def inventory_matches(before,after,additions):
    """Allow only exact planned additional Debian binary names."""
    if not additions:
        return before==after
    names=Counter(n.split(":")[0] for n in additions)
    if len(before)!=len(after):
        return False
    matched=False
    for a,b in zip(before,after):
        if a[:3]!=b[:3]:
            return False
        if a[:2]==("os-pkgs","debian"):
            if matched:
                return False
            matched=True
            if Counter(n.split(":")[0] for n in b[3])!=Counter(n.split(":")[0] for n in a[3])+names:
                return False
        elif a!=b:
            return False
    return matched


def independent_inventory_matches(before,after,additions):
    expected=dict(before or {})
    if additions:
        if "deb" not in expected:
            return False
        expected["deb"]+=len(additions)
    return expected==after
