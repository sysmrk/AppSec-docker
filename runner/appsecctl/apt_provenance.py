"""Exact archive-to-installed identity for native Debian-family transactions.

Record observed archive identity separately from origin or advisory claims.
A digest from an approved index is not by itself evidence that a CVE is fixed.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

NAME = re.compile(r"[a-z0-9][a-z0-9+.-]*")
VERSION = re.compile(r"[0-9][A-Za-z0-9.+:~\-]{0,191}")
DIGEST = re.compile(r"[a-f0-9]{64}")
SOURCE = re.compile(r"([a-z0-9][a-z0-9+.-]*)(?: \(([^()]+)\))?")
ARCHIVE_FORMAT = '${Package}\t${Version}\t${Architecture}\t${Source}\n'
INSTALLED_FORMAT = '${binary:Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t${db:Status-Status}\n'


def archive_manifest(directory, updates, hashes, run, required=None):
    """Match every archive to an exact planned binary, version and architecture."""
    required = required or {}
    if not set(required) <= set(updates):
        raise ValueError("Archive pin outside transaction")
    paths = sorted(Path(directory).iterdir())
    if (len(paths) != len(updates) or set(hashes) != {p.name for p in paths}
            or any(p.is_symlink() or not p.is_file() or p.suffix != ".deb" for p in paths)):
        raise ValueError("Archive manifest does not match planned transaction")
    records = {}
    for path in paths:
        digest = hashes[path.name]
        if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
            raise ValueError("Invalid archive digest")
        actual = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                actual.update(block)
        if actual.hexdigest() != digest:
            raise ValueError("Archive content digest mismatch")
        fields = run(["dpkg-deb", "--showformat="+ARCHIVE_FORMAT, "--show", str(path)], 30).rstrip("\n").split("\t")
        if len(fields) != 4:
            raise ValueError("Invalid archive control metadata")
        package, version, architecture, source = fields
        if not NAME.fullmatch(package) or not VERSION.fullmatch(version) or architecture not in ("amd64", "all"):
            raise ValueError("Unsupported archive identity")
        matches = [n for n, u in updates.items() if n.split(":")[0] == package
                   and (":" not in n or n.split(":")[1] == architecture)
                   and u["after"] == version]
        if len(matches) != 1 or matches[0] in records:
            raise ValueError("Archive package identity missing or ambiguous")
        key = matches[0]
        m = SOURCE.fullmatch(source or package)
        if not m or not VERSION.fullmatch(m[2] or version):
            raise ValueError("Invalid source package identity")
        if key in required and digest != required[key]:
            raise ValueError("Archive digest differs from exact approved package pin")
        records[key] = {"binary_package": package, "binary_version": version,
                        "architecture": architecture, "source_package": m[1],
                        "source_version": m[2] or version, "archive_sha256": digest,
                        "archive_filename": path.name, "archive_size": path.stat().st_size,
                        "approved_index_digest_matched": key in required,
                        "repository_origin_status": "not_independently_recorded",
                        "installed_identity_verified": False}
    if set(records) != set(updates):
        raise ValueError("Incomplete archive identity manifest")
    return records


def verify_installed(records, output):
    """Bind the archive metadata to the final dpkg database, not just filenames."""
    seen = set()
    for line in output.splitlines():
        fields = line.split("\t")
        if len(fields) != 6:
            raise ValueError("Invalid installed package identity")
        name, version, arch, source, sv, status = fields
        matches = [k for k, r in records.items() if k.split(":")[0] == name.split(":")[0]
                   and r["architecture"] == arch]
        if len(matches) != 1 or matches[0] in seen:
            raise ValueError("Unexpected or ambiguous installed package")
        key = matches[0]
        r = records[key]
        if (version, source, sv, status) != (r["binary_version"], r["source_package"], r["source_version"], "installed"):
            raise ValueError("Installed identity differs from archive")
        seen.add(key)
    if seen != set(records):
        raise ValueError("Installed archive identity incomplete")
    return {k: {**v, "installed_identity_verified": True} for k, v in records.items()}
