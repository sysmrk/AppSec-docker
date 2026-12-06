"""Read-only source comparison; no installed-binary verdict or publication credit.

Compare operator-authenticated upstream release and unpacked, quilt-applied
Debian source trees. Never execute source code or fetch network resources.
The caller must independently authenticate both trees and fix commit ancestry.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat

MAX_FILE = 16 * 1024 * 1024
MAX_PATHS = 256


def read_digest(root, name):
    rel = PurePosixPath(name)
    if (rel.is_absolute() or not rel.parts or ".." in rel.parts or
            any(not re.fullmatch(r"[A-Za-z0-9_.+/-]+", p) for p in rel.parts)):
        raise ValueError("Invalid source path")
    path = root
    for part in rel.parts:
        path = path / part
        if path.is_symlink():
            raise ValueError("Symlink source path")
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE:
        raise ValueError("Unsupported source file")
    with path.open("rb") as f:
        data = f.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ValueError("Source file exceeds limit")
    return hashlib.sha256(data).hexdigest()


def compare(upstream, downstream, paths):
    """An exact match is strong file-level evidence, not semantic proof."""
    upstream, downstream = Path(upstream).resolve(strict=True), Path(downstream).resolve(strict=True)
    if not upstream.is_dir() or not downstream.is_dir() or upstream == downstream:
        raise ValueError("Two distinct source directories are required")
    if (not isinstance(paths, list) or not 0 < len(paths) <= MAX_PATHS
            or any(not isinstance(p, str) for p in paths) or len(set(paths)) != len(paths)):
        raise ValueError("Invalid affected-file list")
    rows = []
    for name in sorted(paths):
        try:
            a, b = read_digest(upstream, name), read_digest(downstream, name)
            row = {"path": name, "upstream_sha256": a, "distribution_sha256": b,
                   "status": "identical" if a == b else "different_review_required"}
        except (OSError, ValueError):
            row = {"path": name, "status": "unavailable"}
        rows.append(row)
    identical = sum(row["status"] == "identical" for row in rows)
    return {"schema": "appsec.source-file-comparison/v1", "files": rows,
            "file_count": len(rows), "identical_count": identical,
            "status": "all_selected_files_identical" if identical == len(rows) else "review_required",
            "source_authentication_verified": False, "fix_commit_ancestry_verified": False,
            "binary_provenance_verified": False, "verified_fix_count": None,
            "publication_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--distribution", required=True)
    parser.add_argument("--paths", required=True, type=Path, help="JSON array of reviewed relative paths")
    args = parser.parse_args()
    if args.paths.stat().st_size > 65536:
        parser.error("Path list exceeds size limit")
    paths = json.loads(args.paths.read_text(encoding="utf-8"))
    print(json.dumps(compare(args.upstream, args.distribution, paths), indent=2))


if __name__ == "__main__":
    main()
