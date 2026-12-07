"""Opt-in V5 worker evidence; compare only scans with identical DB bytes.

The cache mount is read-only in the worker. Never change the live database.
No automatic suppression, VEX, publication, or security verdict.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import tempfile

from . import direct_db_review as review


def enabled():
    return os.getenv("APPSEC_V5_NATIVE_TEST", "false").strip().lower() == "true"


def require_native():
    if enabled() and os.getenv("APPSEC_V4_FLEET_TEST", "false").strip().lower() != "true":
        raise RuntimeError("V5 requires APPSEC_V4_FLEET_TEST=true; Copa fallback forbidden")


def cache_root():
    return Path(os.getenv("APPSEC_V5_CACHE_MOUNT", "/v5-trivy-cache"))


def reader_path():
    return Path("/usr/local/bin/appsec-db-query")


def file_hash(path):
    if not path.is_file() or path.is_symlink():
        raise ValueError("Missing or unsupported Trivy DB file")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def capture():
    root = cache_root() / "db"
    return {"db_sha256": file_hash(root / "trivy.db"),
            "metadata_sha256": file_hash(root / "metadata.json")}


def capture_scan_cache(scanner, cache, cache_shell):
    # Hash the very mount passed to Trivy, not just a similarly named host directory.
    output = cache_shell(scanner, cache, 'sha256sum /cache/db/trivy.db /cache/db/metadata.json')
    lines = output.splitlines()
    expected = (("db_sha256", "/cache/db/trivy.db"), ("metadata_sha256", "/cache/db/metadata.json"))
    if len(lines) != len(expected):
        raise ValueError("Unexpected scanner cache checksum output")
    result = {}
    for line, (key, filename) in zip(lines, expected):
        digest, actual = line.split()
        if actual != filename or not review.DIGEST.fullmatch(digest):
            raise ValueError("Invalid scanner cache checksum")
        result[key] = digest
    return result


def scan_evidence(before, after, scanner_before, scanner_after):
    if before != after or scanner_before != scanner_after:
        raise ValueError("Trivy database or scanner changed during scan")
    return {"status": "observed", **before, "scanner_image_id": scanner_before}


def unavailable(reason):
    return {"status": "unavailable", "message": reason,
            "verified_fix_count": None, "publication_authorized": False}


def compare(original, patched):
    a, b = original["raw_report"], patched["raw_report"]
    families={(r.get("Metadata",{}).get("OS") or {}).get("Family") for r in (a,b)}
    if len(families)!=1 or not families<= {"debian","ubuntu","alpine","alma","rocky","oracle","redhat"}:
        return unavailable("Direct DB adapter supports Debian 12/13, standard Ubuntu 24.04, Alpine 3.22–3.24, AlmaLinux 9, Rocky Linux 9 Oracle Linux 9 and Red Hat UBI 9; scoped raw Trivy comparison remains available")
    try:
        review.target(a)
        review.target(b)
    except (ValueError,KeyError,TypeError):
        return unavailable("Unsupported OS release or missing target for direct DB review")
    ea, eb = a["_appsec"].get("direct_db_snapshot") or {}, b["_appsec"].get("direct_db_snapshot") or {}
    if ea.get("status") != "observed" or eb.get("status") != "observed":
        return unavailable("DB byte identity is missing for at least one scan")
    if ea != eb:
        return unavailable("Initial and final scans used different DB bytes or scanner images; rerun before comparing")
    expected = {key: ea[key] for key in ("db_sha256", "metadata_sha256")}
    if capture() != expected:
        return unavailable("Current cache changed since the scans; no comparable DB snapshot remains")
    # Keep immutable copies only during review; do not retain large DB files
    # per pipeline or persist them in PostgreSQL.
    with tempfile.TemporaryDirectory(prefix="appsec-v5-db-") as directory:
        root = Path(directory)
        for filename, key in (("trivy.db", "db_sha256"), ("metadata.json", "metadata_sha256")):
            shutil.copyfile(cache_root() / "db" / filename, root / filename)
            if file_hash(root / filename) != expected[key]:
                return unavailable("DB snapshot changed while copying")
        if capture() != expected:
            return unavailable("DB cache changed while copying")
        before_native = review.verify_inventory(a)
        after_native = review.verify_inventory(b)
        _, result = review.review(a, b, reader_path(), root / "trivy.db", expected["db_sha256"])
    from . import source_build_contracts, source_worklist
    contracts = source_build_contracts.from_verified_report(b, result, after_native)
    try:
        worklist=source_worklist.build(b,result,contracts)
    except (ValueError,TypeError,KeyError,RuntimeError):
        worklist=source_worklist.unavailable("Residual worklist did not reconcile; raw findings retained")
    return {**result, "source_build_contracts": contracts, "source_worklist":worklist, "status": "observed", "snapshot_scope": "identical_pre_post_scan_db_hashes",
            "scanner_image_id": ea["scanner_image_id"],
            "original_native_inventory_check": before_native,
            "candidate_native_inventory_check": after_native}
